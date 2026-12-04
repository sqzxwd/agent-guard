# 🛡️ AgentGuard
### AI Agent Firewall & Loop Guard

A lightweight local HTTP proxy that adds loop detection and pattern-based secret redaction to OpenAI-compatible chat-completion traffic.

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-powered-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## What it does

- Detects repeated tool calls, tool outputs, user prompts and assistant responses in the supplied conversation history.
- Optionally detects identical requests repeated across calls within one session.
- Masks recognized provider keys, cloud credentials, JWTs, GitHub tokens, Slack tokens, Stripe keys, PEM private-key blocks and values under sensitive JSON keys before forwarding request bodies.
- Restores placeholders in model responses for local-client compatibility.
- Exposes health and aggregate metrics endpoints.
- Supports streamed Server-Sent Events (SSE) responses.

AgentGuard currently supports the OpenAI-compatible /v1/chat/completions route. It is not a universal firewall for every agent protocol or tool-execution path.

## Install

Requirements: Python 3.10+ and an OpenAI-compatible upstream API.

~~~bash
git clone https://github.com/sqzxwd/agent-guard.git
cd agent-guard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
~~~

## Start

~~~bash
agent-guard start --port 8085 --upstream https://api.openai.com
~~~

Or run from the source checkout:

~~~bash
python -m src.cli start --port 8085 --upstream https://api.openai.com
~~~

The local proxy listens on http://127.0.0.1:8085. Open http://127.0.0.1:8085/dashboard for live metrics and recent activity. Configure an OpenAI-compatible client to use http://127.0.0.1:8085/v1 as its API base URL.

## Session-aware loop detection

For clients that can send custom HTTP headers, provide a stable ID for each independent agent conversation:

~~~text
X-AgentGuard-Session-ID: my-local-agent-session
~~~

Cross-request detection is enabled only when this header is present. The ID is hashed before being stored, session history is held in process memory, and the number of remembered sessions is bounded. Use a different ID for each independent conversation. If the header is omitted, loop detection only inspects the messages present in the current request.

## API endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | /v1/chat/completions | Detect loops, redact request secrets and proxy upstream |
| GET | /health | Basic health and aggregate counters |
| GET | /stats | Active filters, repeat threshold and aggregate counters |
| GET | /events | Recent event metadata (no prompts or secret values) |
| GET | /dashboard | Local live metrics dashboard |

## Security notes and limitations

- Secret detection is pattern-based. It cannot guarantee identification of every credential format or every secret embedded in arbitrary data.
- Sensitive JSON keys cause their string values to be masked even when the value does not match a known token format.
- Placeholders are restored in the model response. This preserves local-client compatibility, but it means the local agent can receive the original secret. AgentGuard should not be treated as a control that prevents local tools from accessing that secret.
- The dashboard event feed stores only event type, model name, HTTP status, timestamp and redaction count; it does not store prompts or secret values.
- The proxy only protects traffic routed through it. It currently does not intercept tool execution itself, provide a human approval queue, or secure every agent protocol.
- Keep the proxy bound to localhost. The dashboard and metrics endpoints do not include authentication; do not expose them directly to an untrusted network.
- AgentGuard is an early-stage developer tool, not a certified security product. Do not rely on it as the only control protecting production credentials.

## Development

~~~bash
python -m pytest
~~~

## License

MIT
