"""Proxy firewall application for agent-guard."""

from __future__ import annotations

from contextlib import asynccontextmanager
import json
import os
from typing import Any, AsyncGenerator

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
import httpx

from src.filters.loop_detector import LoopDetector
from src.filters.redactor import SecretRedactor


class ProxyState:
    """Shared process state for proxy configuration and aggregate metrics."""

    def __init__(self, upstream_url: str = "https://api.openai.com") -> None:
        self.upstream_url = upstream_url
        self.redactor = SecretRedactor()
        self.loop_detector = LoopDetector(max_repeats=3)
        self.client: httpx.AsyncClient | None = None
        self.requests_total = 0
        self.secrets_redacted_total = 0

    @property
    def loops_killed(self) -> int:
        return self.loop_detector.loops_detected


state = ProxyState(upstream_url=os.getenv("UPSTREAM_URL", "https://api.openai.com"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Create and close the shared upstream HTTP client with the app lifecycle."""
    if state.client is None:
        state.client = httpx.AsyncClient(timeout=60.0)
    try:
        yield
    finally:
        if state.client is not None:
            await state.client.aclose()
            state.client = None


app = FastAPI(
    title="agent-guard",
    description="Local lightweight proxy-firewall for AI agents",
    version="0.2.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health_check() -> dict[str, Any]:
    return {
        "status": "healthy",
        "upstream": state.upstream_url,
        "loops_killed": state.loops_killed,
        "secrets_redacted": state.secrets_redacted_total,
        "requests_total": state.requests_total,
    }


@app.get("/stats")
async def stats() -> dict[str, Any]:
    return {
        "upstream_url": state.upstream_url,
        "active_filters": ["SecretRedactor", "LoopDetector"],
        "loop_threshold": state.loop_detector.max_repeats,
        "session_header": "X-AgentGuard-Session-ID",
        "loops_killed": state.loops_killed,
        "secrets_redacted": state.secrets_redacted_total,
        "requests_total": state.requests_total,
    }


def _clean_headers(headers: dict[str, str]) -> dict[str, str]:
    """Remove hop-by-hop and AgentGuard-only headers before proxying."""
    excluded = {
        "connection", "content-encoding", "content-length", "host", "keep-alive",
        "proxy-authenticate", "proxy-authorization", "te", "trailer",
        "transfer-encoding", "upgrade", "x-agentguard-session-id",
    }
    connection_value = next(
        (value for key, value in headers.items() if key.lower() == "connection"),
        "",
    )
    connection_tokens = {
        token.strip().lower() for token in connection_value.split(",") if token.strip()
    }
    excluded.update(connection_tokens)
    return {key: value for key, value in headers.items() if key.lower() not in excluded}


def _restore_json_value(value: Any, mapping: dict[str, str]) -> Any:
    """Restore placeholders recursively in parsed JSON without corrupting escaping."""
    if isinstance(value, str):
        restored = value
        for token in sorted(mapping, key=len, reverse=True):
            restored = restored.replace(token, mapping[token])
        return restored
    if isinstance(value, list):
        return [_restore_json_value(item, mapping) for item in value]
    if isinstance(value, dict):
        return {key: _restore_json_value(item, mapping) for key, item in value.items()}
    return value


async def _stream_and_restore(
    upstream_resp: httpx.Response,
    mapping: dict[str, str],
) -> AsyncGenerator[str, None]:
    """Restore redacted values in SSE JSON events while preserving valid JSON."""
    buffer = ""
    pending_delta_prefix = ""
    try:
        async for chunk in upstream_resp.aiter_text():
            if not mapping:
                yield chunk
                continue

            buffer += chunk.replace("\r\n", "\n")
            while "\n\n" in buffer:
                event_str, buffer = buffer.split("\n\n", 1)
                lines = event_str.split("\n")
                data_lines = [line[5:].lstrip() for line in lines if line.startswith("data:")]

                if not data_lines:
                    yield f"{event_str}\n\n"
                    continue

                raw_data = "\n".join(data_lines)
                if raw_data.strip() == "[DONE]":
                    if pending_delta_prefix:
                        tail_payload = {"choices": [{"delta": {"content": pending_delta_prefix}}]}
                        yield f"data: {json.dumps(tail_payload)}\n\n"
                        pending_delta_prefix = ""
                    yield f"{event_str}\n\n"
                    continue

                try:
                    payload = json.loads(raw_data)
                except (TypeError, ValueError):
                    # Do not perform raw substitutions in malformed JSON: they can
                    # introduce quotes or backslashes and make the event even less safe.
                    yield f"{event_str}\n\n"
                    continue

                payload = _restore_json_value(payload, mapping)
                choices = payload.get("choices", []) if isinstance(payload, dict) else []
                if isinstance(choices, list):
                    for choice in choices:
                        if not isinstance(choice, dict):
                            continue
                        delta = choice.get("delta", {})
                        if not isinstance(delta, dict) or not isinstance(delta.get("content"), str):
                            continue

                        content = delta["content"]
                        if pending_delta_prefix:
                            content = pending_delta_prefix + content
                            pending_delta_prefix = ""
                        for token in sorted(mapping, key=len, reverse=True):
                            content = content.replace(token, mapping[token])

                        # A placeholder may be split across successive SSE delta events.
                        for token in mapping:
                            for length in range(len(token) - 1, 0, -1):
                                prefix = token[:length]
                                if content.endswith(prefix):
                                    pending_delta_prefix = prefix
                                    content = content[:-length]
                                    break
                            if pending_delta_prefix:
                                break
                        delta["content"] = content

                yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"

        if buffer.strip():
            # A final unterminated SSE frame is uncommon, but process it without
            # dropping data. Keep malformed frames unchanged.
            if mapping:
                try:
                    raw_data = "\n".join(
                        line[5:].lstrip() for line in buffer.split("\n") if line.startswith("data:")
                    )
                    payload = json.loads(raw_data)
                    payload = _restore_json_value(payload, mapping)
                    if pending_delta_prefix and isinstance(payload, dict):
                        choices = payload.get("choices", [])
                        if choices and isinstance(choices[0], dict):
                            delta = choices[0].get("delta", {})
                            if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                                delta["content"] = pending_delta_prefix + delta["content"]
                                pending_delta_prefix = ""
                    yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
                except (TypeError, ValueError, KeyError, IndexError):
                    yield buffer
            else:
                yield buffer

        if pending_delta_prefix:
            tail_payload = {"choices": [{"delta": {"content": pending_delta_prefix}}]}
            yield f"data: {json.dumps(tail_payload)}\n\n"
    finally:
        await upstream_resp.aclose()


@app.post("/v1/chat/completions")
async def chat_completions(request: Request) -> Response:
    """Proxy chat completions, applying loop detection and secret redaction."""
    state.requests_total += 1
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="JSON payload must be an object")

    messages = body.get("messages", [])
    if not isinstance(messages, list):
        raise HTTPException(status_code=400, detail="'messages' must be a JSON array")
    if any(not isinstance(message, dict) for message in messages):
        raise HTTPException(status_code=400, detail="Each message must be a JSON object")

    session_id = request.headers.get("x-agentguard-session-id")
    if state.loop_detector.check_loop(messages, session_id=session_id):
        return JSONResponse(
            status_code=429,
            content={"error": "AgentGuard: loop detected, request killed to save tokens"},
        )

    sanitized_body, mapping = state.redactor.sanitize_object(body)
    if mapping:
        state.secrets_redacted_total += len(mapping)

    client = state.client
    if client is None:
        return JSONResponse(
            status_code=503,
            content={"error": "AgentGuard upstream client is not initialized"},
        )

    upstream_target = f"{state.upstream_url.rstrip('/')}/v1/chat/completions"
    headers = _clean_headers(dict(request.headers))
    is_stream = bool(sanitized_body.get("stream", False))

    try:
        req = client.build_request(
            method="POST",
            url=upstream_target,
            json=sanitized_body,
            headers=headers,
        )
        if is_stream:
            upstream_resp = await client.send(req, stream=True)
            if upstream_resp.status_code >= 400:
                error_body = await upstream_resp.aread()
                content_type = upstream_resp.headers.get("content-type", "application/json")
                await upstream_resp.aclose()
                return Response(
                    content=error_body,
                    status_code=upstream_resp.status_code,
                    headers={"content-type": content_type},
                )
            return StreamingResponse(
                _stream_and_restore(upstream_resp, mapping),
                media_type="text/event-stream",
                headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
            )

        upstream_resp = await client.send(req)
        try:
            response_text = upstream_resp.text
            if mapping:
                try:
                    parsed_response = json.loads(response_text)
                    restored_response = _restore_json_value(parsed_response, mapping)
                    response_text = json.dumps(restored_response, ensure_ascii=False)
                except (TypeError, ValueError):
                    response_text = state.redactor.restore(response_text, mapping)
            content_type = upstream_resp.headers.get("content-type", "application/json")
            return Response(
                content=response_text.encode("utf-8"),
                status_code=upstream_resp.status_code,
                headers={"content-type": content_type},
            )
        finally:
            await upstream_resp.aclose()
    except httpx.RequestError as exc:
        return JSONResponse(
            status_code=502,
            content={"error": "Upstream connection error", "type": exc.__class__.__name__},
        )
