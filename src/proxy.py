"""Proxy firewall application for agent-guard."""

from __future__ import annotations

from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import os
from typing import Any, AsyncGenerator

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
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
        self.recent_events: deque[dict[str, Any]] = deque(maxlen=100)
        self.event_sequence = 0

    def record_event(
        self,
        kind: str,
        model: Any = None,
        status_code: int | None = None,
        redactions: int = 0,
    ) -> None:
        """Store bounded, non-sensitive event metadata for the local dashboard."""
        self.event_sequence += 1
        model_name = str(model)[:80] if model is not None else "unknown"
        self.recent_events.append({
            "id": self.event_sequence,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "kind": kind,
            "model": model_name,
            "status_code": status_code,
            "redactions": max(0, int(redactions)),
        })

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


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>AgentGuard — Control Center</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #090d16; --panel: #111827; --panel-2: #151f30;
      --line: #263246; --text: #edf3fc; --muted: #91a0b7;
      --blue: #70a5ff; --green: #67d6a0; --amber: #f0bf68; --red: #ff8282;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; min-height: 100vh; color: var(--text);
      background: radial-gradient(ellipse at 15% 0%, #14213a 0, transparent 38%), var(--bg);
      font: 14px/1.5 Inter, ui-sans-serif, system-ui, -apple-system, sans-serif;
    }
    main { max-width: 1120px; margin: 0 auto; padding: 38px 24px 60px; }
    header { display:flex; align-items:center; justify-content:space-between; gap:20px; margin-bottom:30px; }
    .brand { display:flex; align-items:center; gap:14px; }
    .logo {
      width:44px; height:44px; display:grid; place-items:center; border-radius:14px;
      background:linear-gradient(145deg,#244b85,#162846); border:1px solid #41649a;
      font-size:22px;
    }
    h1 { margin:0; font-size:21px; letter-spacing:-.04em; }
    .subtitle { color:var(--muted); font-size:12px; margin-top:3px; }
    .live { display:flex; align-items:center; gap:8px; color:var(--green); font-size:12px; }
    .dot { width:7px; height:7px; background:var(--green); border-radius:50%; box-shadow:0 0 12px #67d6a0a0; }
    .section-title { margin:28px 0 12px; font-size:13px; font-weight:650; color:#c8d3e4; }
    .grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:13px; }
    .card,.panel {
      background:linear-gradient(180deg,#121c2c,#101724); border:1px solid var(--line);
      border-radius:15px; box-shadow:0 12px 30px #00000018;
    }
    .card { padding:18px; min-height:120px; }
    .label { color:var(--muted); font-size:12px; }
    .value { font-size:30px; font-weight:720; letter-spacing:-.05em; margin-top:9px; font-variant-numeric:tabular-nums; }
    .hint { color:var(--muted); font-size:11px; margin-top:3px; }
    .panel { padding:18px; }
    .panel-head { display:flex; justify-content:space-between; align-items:center; margin-bottom:14px; }
    .panel-head h2 { font-size:14px; margin:0; }
    .muted { color:var(--muted); font-size:11px; }
    .filters { display:flex; flex-wrap:wrap; gap:8px; }
    .tag { border:1px solid var(--line); background:var(--panel-2); padding:7px 10px; border-radius:9px; color:#bdcbe0; font-size:12px; }
    .tag::before { content:""; display:inline-block; width:6px; height:6px; background:var(--green); border-radius:50%; margin:0 8px 1px 0; }
    .events { display:grid; gap:0; }
    .event { display:grid; grid-template-columns:112px 1fr auto; align-items:center; gap:14px; padding:12px 0; border-top:1px solid #202c3e; }
    .event:first-child { border-top:0; }
    .event-time { color:var(--muted); font-size:11px; font-variant-numeric:tabular-nums; }
    .event-name { font-weight:600; font-size:12px; }
    .event-model { color:var(--muted); font-size:11px; margin-top:2px; }
    .status { border:1px solid var(--line); border-radius:999px; padding:4px 8px; color:#cbd6e5; font-size:10px; }
    .status.blocked { color:var(--amber); border-color:#6b542d; background:#392b171f; }
    .status.error { color:var(--red); border-color:#68383d; background:#3d1e241f; }
    .empty { color:var(--muted); text-align:center; padding:26px 8px; }
    footer { display:flex; justify-content:space-between; gap:20px; margin-top:18px; color:var(--muted); font-size:11px; }
    @media (max-width:760px) { .grid { grid-template-columns:repeat(2,minmax(0,1fr)); } }
    @media (max-width:480px) {
      main { padding:25px 15px 40px; } header { align-items:flex-start; }
      .grid { gap:9px; } .card { padding:14px; min-height:108px; }
      .value { font-size:25px; } .event { grid-template-columns:1fr auto; gap:5px 10px; }
      .event-time { grid-column:1 / -1; } .event-meta { grid-column:1; }
    }
  </style>
</head>
<body>
<main>
  <header>
    <div class="brand">
      <div class="logo">🛡️</div>
      <div><h1>AgentGuard</h1><div class="subtitle">local agent firewall · control center</div></div>
    </div>
    <div class="live"><span class="dot"></span><span id="connection">connecting</span></div>
  </header>

  <div class="section-title">Overview</div>
  <section class="grid" aria-label="AgentGuard metrics">
    <article class="card"><div class="label">Total requests</div><div class="value" id="requests">—</div><div class="hint">Requests seen by the proxy</div></article>
    <article class="card"><div class="label">Loops blocked</div><div class="value" id="loops">—</div><div class="hint">Repeated action cycles stopped</div></article>
    <article class="card"><div class="label">Secrets masked</div><div class="value" id="secrets">—</div><div class="hint">Redaction placeholders created</div></article>
    <article class="card"><div class="label">Recent events</div><div class="value" id="event-count">—</div><div class="hint">Bounded local event history</div></article>
  </section>

  <div class="section-title">Protection modules</div>
  <section class="panel"><div class="filters" id="filters"><span class="tag">loading modules</span></div></section>

  <div class="section-title">Recent activity</div>
  <section class="panel">
    <div class="panel-head"><h2>Event log</h2><span class="muted">refreshes automatically</span></div>
    <div class="events" id="events"><div class="empty">Waiting for proxy activity…</div></div>
  </section>
  <footer><span>AgentGuard v0.2 · metadata only</span><span id="updated">Waiting for first update</span></footer>
</main>
<script>
  const byId = (id) => document.getElementById(id);
  const number = (value) => Number(value || 0).toLocaleString();
  const labels = {
    request_proxied: "Request forwarded",
    stream_proxied: "Stream forwarded",
    loop_blocked: "Loop blocked",
    upstream_rejected: "Upstream rejected request",
    upstream_unavailable: "Upstream unavailable",
    upstream_error: "Upstream connection error"
  };
  function addText(parent, tag, className, value) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.textContent = value == null ? "" : String(value);
    parent.appendChild(node);
    return node;
  }
  async function refresh() {
    try {
      const [statsResponse, eventsResponse] = await Promise.all([
        fetch("/stats", {cache:"no-store"}),
        fetch("/events", {cache:"no-store"})
      ]);
      if (!statsResponse.ok || !eventsResponse.ok) throw new Error("api unavailable");
      const stats = await statsResponse.json();
      const items = (await eventsResponse.json()).events || [];
      byId("requests").textContent = number(stats.requests_total);
      byId("loops").textContent = number(stats.loops_killed);
      byId("secrets").textContent = number(stats.secrets_redacted);
      byId("event-count").textContent = number(stats.recent_events);
      byId("connection").textContent = "proxy connected";
      const filters = byId("filters");
      filters.replaceChildren();
      (stats.active_filters || []).forEach(name => addText(filters,"span","tag",name));
      const list = byId("events");
      list.replaceChildren();
      if (!items.length) {
        addText(list,"div","empty","No activity yet. Connect an OpenAI-compatible client to start monitoring.");
      } else {
        items.slice(0,20).forEach(item => {
          const row = document.createElement("div");
          row.className = "event";
          const time = new Date(item.timestamp);
          addText(row,"div","event-time",Number.isNaN(time.getTime()) ? item.timestamp : time.toLocaleTimeString());
          const meta = document.createElement("div");
          meta.className = "event-meta";
          addText(meta,"div","event-name",labels[item.kind] || item.kind);
          addText(meta,"div","event-model",item.model + " · " + (item.redactions || 0) + " redactions");
          row.appendChild(meta);
          const status = addText(row,"span","status",item.status_code == null ? "—" : "HTTP " + item.status_code);
          if (item.kind === "loop_blocked") status.classList.add("blocked");
          if (item.kind === "upstream_error" || item.kind === "upstream_unavailable" || item.status_code >= 500) status.classList.add("error");
          list.appendChild(row);
        });
      }
      byId("updated").textContent = "Updated " + new Date().toLocaleTimeString();
    } catch (error) {
      byId("connection").textContent = "api unavailable";
    }
  }
  refresh();
  setInterval(refresh, 4000);
</script>
</body>
</html>
"""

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
        "recent_events": len(state.recent_events),
    }


@app.get("/events")
async def events() -> dict[str, Any]:
    """Return recent metadata-only events, newest first."""
    return {"events": list(reversed(state.recent_events))}


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    """Serve the local live metrics dashboard."""
    return HTMLResponse(
        content=DASHBOARD_HTML,
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        },
    )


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
        state.record_event("loop_blocked", model=body.get("model"), status_code=429)
        return JSONResponse(
            status_code=429,
            content={"error": "AgentGuard: loop detected, request killed to save tokens"},
        )

    sanitized_body, mapping = state.redactor.sanitize_object(body)
    if mapping:
        state.secrets_redacted_total += len(mapping)

    client = state.client
    if client is None:
        state.record_event("upstream_unavailable", model=body.get("model"), status_code=503, redactions=len(mapping))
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
                state.record_event(
                    "upstream_rejected",
                    model=body.get("model"),
                    status_code=upstream_resp.status_code,
                    redactions=len(mapping),
                )
                return Response(
                    content=error_body,
                    status_code=upstream_resp.status_code,
                    headers={"content-type": content_type},
                )
            state.record_event("stream_proxied", model=body.get("model"), status_code=upstream_resp.status_code, redactions=len(mapping))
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
            state.record_event(
                "request_proxied" if upstream_resp.status_code < 400 else "upstream_rejected",
                model=body.get("model"),
                status_code=upstream_resp.status_code,
                redactions=len(mapping),
            )
            return Response(
                content=response_text.encode("utf-8"),
                status_code=upstream_resp.status_code,
                headers={"content-type": content_type},
            )
        finally:
            await upstream_resp.aclose()
    except httpx.RequestError as exc:
        state.record_event("upstream_error", model=body.get("model"), status_code=502, redactions=len(mapping))
        return JSONResponse(
            status_code=502,
            content={"error": "Upstream connection error", "type": exc.__class__.__name__},
        )
