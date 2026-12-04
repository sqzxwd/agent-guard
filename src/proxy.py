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


async def _stream_and_restore(
    upstream_resp: httpx.Response,
    mapping: dict[str, str],
) -> AsyncGenerator[str, None]:
    """Restore redacted values in JSON/SSE chunks without breaking split tokens."""
    buffer = ""
    pending_delta_prefix = ""
    try:
        async for chunk in upstream_resp.aiter_text():
            if not mapping:
                yield chunk
                continue
            buffer += chunk
            while "\n\n" in buffer:
                event_str, buffer = buffer.split("\n\n", 1)
                event_stripped = event_str.strip()
                if not event_stripped:
                    yield "\n\n"
                    continue
                if event_stripped == "data: [DONE]":
                    yield f"{event_str}\n\n"
                    continue

                for token in sorted(mapping, key=len, reverse=True):
                    event_str = event_str.replace(token, mapping[token])

                if event_stripped.startswith("data: "):
                    try:
                        payload = json.loads(event_stripped[6:].strip())
                        choices = payload.get("choices", [])
                        if choices and isinstance(choices, list):
                            delta = choices[0].get("delta", {})
                            if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                                content = delta["content"]
                                if pending_delta_prefix:
                                    content = pending_delta_prefix + content
                                    pending_delta_prefix = ""
                                for token in sorted(mapping, key=len, reverse=True):
                                    content = content.replace(token, mapping[token])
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
                                event_str = f"data: {json.dumps(payload)}"
                    except (TypeError, ValueError, KeyError, IndexError):
                        pass
                yield f"{event_str}\n\n"

        if buffer or pending_delta_prefix:
            tail = pending_delta_prefix + buffer
            for token in sorted(mapping, key=len, reverse=True):
                tail = tail.replace(token, mapping[token])
            if tail:
                yield tail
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
