"""Tests for agent-guard: SecretRedactor, LoopDetector, and FastAPI Proxy."""

from __future__ import annotations

import json
from typing import AsyncIterator

from fastapi.testclient import TestClient
import httpx
import pytest

from src.filters.loop_detector import LoopDetector
from src.filters.redactor import SecretRedactor
from src.proxy import _clean_headers, app, state


# ============================================================================
# 1. Tests for SecretRedactor
# ============================================================================

def test_redact_openai_key():
    redactor = SecretRedactor()
    raw = "My OpenAI key is sk-proj-1234567890abcdef1234567890abcdef."
    sanitized, mapping = redactor.sanitize(raw)

    assert "sk-proj-" not in sanitized
    assert "[REDACTED_SECRET_1]" in sanitized
    assert mapping["[REDACTED_SECRET_1]"] == "sk-proj-1234567890abcdef1234567890abcdef"

    restored = redactor.restore(sanitized, mapping)
    assert restored == raw


def test_redact_anthropic_key():
    redactor = SecretRedactor()
    raw = "Bearer sk-ant-api03-abcdef12345678901234567890"
    sanitized, mapping = redactor.sanitize(raw)

    assert "sk-ant-" not in sanitized
    assert "[REDACTED_SECRET_1]" in sanitized
    assert mapping["[REDACTED_SECRET_1]"] == "sk-ant-api03-abcdef12345678901234567890"

    restored = redactor.restore(sanitized, mapping)
    assert restored == raw


def test_redact_google_ai_key():
    redactor = SecretRedactor()
    raw = "Google API Key: AIzaSyD1234567890123456789012345678901"
    sanitized, mapping = redactor.sanitize(raw)

    assert "AIza" not in sanitized
    assert "[REDACTED_SECRET_1]" in sanitized
    assert mapping["[REDACTED_SECRET_1]"] == "AIzaSyD1234567890123456789012345678901"

    restored = redactor.restore(sanitized, mapping)
    assert restored == raw


def test_redact_aws_keys():
    redactor = SecretRedactor()
    raw = "Access: AKIAIOSFODNN7EXAMPLE and aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    sanitized, mapping = redactor.sanitize(raw)

    assert "AKIAIOSFODNN7EXAMPLE" not in sanitized
    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in sanitized
    assert len(mapping) == 2

    restored = redactor.restore(sanitized, mapping)
    assert restored == raw


def test_redact_jwt_token():
    redactor = SecretRedactor()
    token = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    raw = f"Authorization: Bearer {token}"
    sanitized, mapping = redactor.sanitize(raw)

    assert token not in sanitized
    assert "[REDACTED_SECRET_1]" in sanitized
    assert mapping["[REDACTED_SECRET_1]"] == token

    restored = redactor.restore(sanitized, mapping)
    assert restored == raw


def test_redact_env_format():
    redactor = SecretRedactor()
    env_content = (
        "DB_PASS=super_secret_database_password_999\n"
        'export API_TOKEN="ghp_1234567890abcdefghijklmnopqrstuvwxyz"\n'
        "EMPTY_KEY=\n"
    )
    sanitized, mapping = redactor.sanitize(env_content)

    assert "super_secret_database_password_999" not in sanitized
    assert "ghp_1234567890abcdefghijklmnopqrstuvwxyz" not in sanitized
    assert "DB_PASS=[REDACTED_SECRET_" in sanitized
    assert 'export API_TOKEN="[REDACTED_SECRET_' in sanitized

    restored = redactor.restore(sanitized, mapping)
    assert restored == env_content


def test_redact_multiple_and_repeated_secrets():
    redactor = SecretRedactor()
    key1 = "sk-proj-1111111111111111111111111111"
    key2 = "AIzaSyD9999999999999999999999999999999"
    raw = f"Key1: {key1}, Key2: {key2}, Repeat Key1: {key1}"

    sanitized, mapping = redactor.sanitize(raw)
    assert key1 not in sanitized
    assert key2 not in sanitized
    # Same secret gets the same token
    assert sanitized.count("[REDACTED_SECRET_1]") == 2
    assert sanitized.count("[REDACTED_SECRET_2]") == 1

    restored = redactor.restore(sanitized, mapping)
    assert restored == raw


def test_sanitize_object():
    redactor = SecretRedactor()
    data = {
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "You are a helpful assistant."},
            {
                "role": "user",
                "content": "Here is my key sk-proj-1234567890abcdef1234567890abcdef",
            },
        ],
    }

    sanitized, mapping = redactor.sanitize_object(data)
    assert "[REDACTED_SECRET_1]" in sanitized["messages"][1]["content"]
    assert "sk-proj-" not in sanitized["messages"][1]["content"]
    assert len(mapping) == 1


# ============================================================================
# 2. Tests for LoopDetector
# ============================================================================

def test_loop_detector_tool_calls_loop_3_consecutive():
    detector = LoopDetector(max_repeats=3)
    tool_call = {
        "role": "assistant",
        "tool_calls": [
            {
                "id": "call_1",
                "type": "function",
                "function": {"name": "run_terminal", "arguments": '{"command": "pytest"}'},
            }
        ],
    }

    # 1st call -> False
    assert detector.check_loop([tool_call]) is False
    # 2nd consecutive -> False
    assert detector.check_loop([tool_call, tool_call]) is False
    # 3rd consecutive -> True (Loop detected!)
    assert detector.check_loop([tool_call, tool_call, tool_call]) is True
    assert detector.loops_detected == 1


def test_loop_detector_tool_calls_no_loop_when_args_differ():
    detector = LoopDetector(max_repeats=3)
    tc1 = {
        "role": "assistant",
        "tool_calls": [
            {"type": "function", "function": {"name": "run", "arguments": '{"cmd": "ls"}'}}
        ],
    }
    tc2 = {
        "role": "assistant",
        "tool_calls": [
            {"type": "function", "function": {"name": "run", "arguments": '{"cmd": "pwd"}'}}
        ],
    }
    tc3 = {
        "role": "assistant",
        "tool_calls": [
            {"type": "function", "function": {"name": "run", "arguments": '{"cmd": "whoami"}'}}
        ],
    }
    assert detector.check_loop([tc1, tc2, tc3]) is False
    assert detector.loops_detected == 0


def test_loop_detector_repeated_terminal_errors():
    detector = LoopDetector(max_repeats=3)
    error_msg = {
        "role": "tool",
        "content": "SyntaxError: invalid syntax in file.py at line 14: unexpected EOF",
    }

    messages = [
        {"role": "user", "content": "fix this error"},
        error_msg,
        {"role": "assistant", "content": "trying to fix"},
        error_msg,
        {"role": "assistant", "content": "trying again"},
        error_msg,
    ]

    assert detector.check_loop(messages) is True
    assert detector.loops_detected == 1


def test_loop_detector_repeated_user_prompts():
    detector = LoopDetector(max_repeats=3)
    user_msg = {"role": "user", "content": "Please retry step 1"}
    messages = [
        user_msg,
        {"role": "assistant", "content": "step 1 failed"},
        user_msg,
        {"role": "assistant", "content": "step 1 failed again"},
        user_msg,
    ]
    assert detector.check_loop(messages) is True
    assert detector.loops_detected == 1


def test_loop_detector_healthy_flow():
    detector = LoopDetector(max_repeats=3)
    messages = [
        {"role": "system", "content": "You are an assistant."},
        {"role": "user", "content": "List files"},
        {
            "role": "assistant",
            "tool_calls": [
                {"type": "function", "function": {"name": "ls", "arguments": "{}"}}
            ],
        },
        {"role": "tool", "content": "file1.txt file2.txt"},
        {"role": "assistant", "content": "Found 2 files."},
    ]
    assert detector.check_loop(messages) is False


# ============================================================================
# 3. Tests for Proxy /v1/chat/completions (TestClient / AsyncClient)
# ============================================================================

@pytest.fixture(autouse=True)
def reset_proxy_state():
    """Reset global proxy state between test runs."""
    state.loop_detector.reset()
    state.requests_total = 0
    state.secrets_redacted_total = 0
    state.upstream_url = "http://mock-upstream"
    state.client = None
    state.recent_events.clear()
    state.event_sequence = 0


def test_proxy_loop_killer_triggers_429():
    tool_call = {
        "role": "assistant",
        "tool_calls": [
            {
                "type": "function",
                "function": {"name": "bash", "arguments": '{"cmd": "make test"}'},
            }
        ],
    }

    payload = {
        "model": "gpt-4o",
        "messages": [tool_call, tool_call, tool_call],
    }

    client = TestClient(app)
    response = client.post("/v1/chat/completions", json=payload)

    assert response.status_code == 429
    assert response.json() == {
        "error": "AgentGuard: loop detected, request killed to save tokens"
    }
    assert state.loops_killed == 1
    event_response = TestClient(app).get("/events")
    assert event_response.status_code == 200
    assert event_response.json()["events"][0]["kind"] == "loop_blocked"


def test_proxy_non_streaming_secret_redaction_and_restoration():
    secret_key = "sk-proj-123456789012345678901234567890"
    user_prompt = f"Use this token: {secret_key}"

    # Mock upstream handler to verify masking before upstream and echo back masked token
    def mock_upstream_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        # Upstream must NOT receive the raw secret!
        assert secret_key not in json.dumps(body)
        assert "[REDACTED_SECRET_1]" in json.dumps(body)

        # Upstream responds referencing the masked token
        resp_data = {
            "id": "chatcmpl-123",
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "Acknowledged token [REDACTED_SECRET_1] successfully.",
                    }
                }
            ],
        }
        return httpx.Response(200, json=resp_data)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_upstream_handler))
    state.client = mock_client

    client = TestClient(app)
    payload = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": user_prompt}],
        "stream": False,
    }

    response = client.post("/v1/chat/completions", json=payload)
    assert response.status_code == 200

    resp_json = response.json()
    reply_content = resp_json["choices"][0]["message"]["content"]
    # The client response must have the secret restored!
    assert secret_key in reply_content
    assert "[REDACTED_SECRET_1]" not in reply_content
    assert reply_content == f"Acknowledged token {secret_key} successfully."


@pytest.mark.anyio
async def test_proxy_streaming_sse_restoration():
    secret_key = "sk-ant-api03-abcdef12345678901234567890"

    # Async generator stream where the masked token is split across chunks
    class AsyncSSEStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            # Chunk 1: partial token
            yield b'data: {"choices":[{"delta":{"content":"Secret is [REDACTED_"}}]}\n\n'
            # Chunk 2: completing the token
            yield b'data: {"choices":[{"delta":{"content":"SECRET_1]!"}}]}\n\n'
            # Chunk 3: end of stream
            yield b"data: [DONE]\n\n"

        async def aclose(self) -> None:
            pass

    def mock_stream_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert secret_key not in json.dumps(body)
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=AsyncSSEStream(),
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_stream_handler))
    state.client = mock_client

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as ac:
        req_payload = {
            "model": "claude-3-5-sonnet",
            "messages": [{"role": "user", "content": f"My Anthropic key is {secret_key}"}],
            "stream": True,
        }
        resp = await ac.post("/v1/chat/completions", json=req_payload)
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers["content-type"]

        full_stream_text = resp.text
        # The secret must be restored in the SSE stream
        assert secret_key in full_stream_text
        assert "[REDACTED_SECRET_1]" not in full_stream_text


def test_proxy_health_and_stats():
    client = TestClient(app)
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "healthy"

    stats_resp = client.get("/stats")
    assert stats_resp.status_code == 200
    data = stats_resp.json()
    assert "active_filters" in data
    assert "SecretRedactor" in data["active_filters"]
    assert "LoopDetector" in data["active_filters"]


# ============================================================================
# AgentGuard v0.2 regression tests
# ============================================================================

def test_redact_env_only_masks_sensitive_assignments():
    redactor = SecretRedactor()
    content = (
        "PORT=8080\n"
        "DEBUG=true\n"
        "DB_PASS=private-database-value\n"
        'export API_TOKEN="private-api-token-value"\n'
        "EMPTY_KEY=\n"
    )
    sanitized, mapping = redactor.sanitize(content)
    assert "PORT=8080" in sanitized
    assert "DEBUG=true" in sanitized
    assert "private-database-value" not in sanitized
    assert "private-api-token-value" not in sanitized
    assert "EMPTY_KEY=" in sanitized
    assert redactor.restore(sanitized, mapping) == content


def test_redact_additional_provider_token_formats():
    redactor = SecretRedactor()
    github_token = "ghp_" + ("Z" * 30)
    slack_token = "xoxb-" + ("Y" * 30)
    stripe_token = "sk_live_" + ("X" * 24)
    raw = " ".join((github_token, slack_token, stripe_token))
    sanitized, mapping = redactor.sanitize(raw)
    assert github_token not in sanitized
    assert slack_token not in sanitized
    assert stripe_token not in sanitized
    assert len(mapping) == 3
    assert redactor.restore(sanitized, mapping) == raw


def test_redact_private_key_block():
    redactor = SecretRedactor()
    private_key = (
        "-----BEGIN PRIVATE KEY-----\n"
        "synthetic-private-key-material\n"
        "-----END PRIVATE KEY-----"
    )
    sanitized, mapping = redactor.sanitize(private_key)
    assert private_key not in sanitized
    assert len(mapping) == 1
    assert redactor.restore(sanitized, mapping) == private_key


def test_sensitive_json_keys_are_redacted_even_for_unusual_values():
    redactor = SecretRedactor()
    payload = {
        "model": "gpt-4o",
        "credentials": {"custom_auth": "private-value-not-matching-known-token"},
        "messages": [{"role": "user", "content": "hello"}],
    }
    sanitized, mapping = redactor.sanitize_object(payload)
    assert sanitized["credentials"]["custom_auth"].startswith("[REDACTED_SECRET_")
    assert "private-value-not-matching-known-token" not in json.dumps(sanitized)
    assert len(mapping) == 1


def test_cross_request_detection_is_scoped_to_session():
    detector = LoopDetector(max_repeats=3)
    messages = [{"role": "user", "content": "run this task"}]
    assert detector.check_loop(messages, session_id="agent-a") is False
    assert detector.check_loop(messages, session_id="agent-b") is False
    assert detector.check_loop(messages, session_id="agent-a") is False
    assert detector.check_loop(messages, session_id="agent-a") is True
    assert detector.check_loop(messages, session_id="agent-b") is False
    assert detector.loops_detected == 1


def test_cross_request_detection_is_disabled_without_session_id():
    detector = LoopDetector(max_repeats=3)
    messages = [{"role": "user", "content": "repeat this request"}]
    for _ in range(5):
        assert detector.check_loop(messages) is False
    assert detector.loops_detected == 0


def test_session_history_is_bounded():
    detector = LoopDetector(max_repeats=3, max_sessions=2)
    messages = [{"role": "user", "content": "hello"}]
    detector.check_loop(messages, session_id="session-1")
    detector.check_loop(messages, session_id="session-2")
    detector.check_loop(messages, session_id="session-3")
    assert len(detector._request_history) == 2
    assert detector.check_loop(messages, session_id="session-1") is False


def test_clean_headers_removes_hop_by_hop_and_internal_headers():
    cleaned = _clean_headers({
        "Host": "localhost",
        "Content-Length": "10",
        "Authorization": "Bearer upstream-key",
        "Connection": "keep-alive, x-private-hop",
        "X-Private-Hop": "do-not-forward",
        "X-AgentGuard-Session-ID": "local-session-1",
        "Content-Type": "application/json",
    })
    assert "Host" not in cleaned
    assert "Content-Length" not in cleaned
    assert "Connection" not in cleaned
    assert "X-Private-Hop" not in cleaned
    assert "X-AgentGuard-Session-ID" not in cleaned
    assert cleaned["Authorization"] == "Bearer upstream-key"
    assert cleaned["Content-Type"] == "application/json"


def test_proxy_rejects_non_object_json():
    response = TestClient(app).post("/v1/chat/completions", json=[])
    assert response.status_code == 400
    assert response.json()["detail"] == "JSON payload must be an object"


def test_proxy_rejects_non_array_messages():
    response = TestClient(app).post(
        "/v1/chat/completions",
        json={"model": "gpt-4o", "messages": "not-an-array"},
    )
    assert response.status_code == 400
    assert response.json()["detail"] == "'messages' must be a JSON array"


@pytest.mark.anyio
async def test_proxy_returns_503_without_initialized_client():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hello"}]},
        )
    assert response.status_code == 503


def test_json_response_restores_quoted_secret_without_breaking_json():
    secret = 'credential with "quotes" and \\ backslash'
    placeholder = "[REDACTED_SECRET_1]"

    def mock_upstream_handler(request: httpx.Request) -> httpx.Response:
        outgoing = json.loads(request.content.decode("utf-8"))
        assert secret not in json.dumps(outgoing)
        assert placeholder in json.dumps(outgoing)
        return httpx.Response(
            200,
            json={
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": f"echo {placeholder}",
                    }
                }]
            },
        )

    state.client = httpx.AsyncClient(transport=httpx.MockTransport(mock_upstream_handler))
    response = TestClient(app).post(
        "/v1/chat/completions",
        json={
            "model": "gpt-4o",
            "api_key": secret,
            "messages": [{"role": "user", "content": "hello"}],
        },
    )
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == f"echo {secret}"


def test_dashboard_returns_local_control_center_html():
    response = TestClient(app).get("/dashboard")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "AgentGuard" in response.text
    assert "/stats" in response.text
    assert "/events" in response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_event_log_contains_metadata_not_request_payloads():
    state.record_event(
        "request_proxied",
        model="gpt-4o",
        status_code=200,
        redactions=2,
    )
    response = TestClient(app).get("/events")
    assert response.status_code == 200
    event = response.json()["events"][0]
    assert event["kind"] == "request_proxied"
    assert event["model"] == "gpt-4o"
    assert event["status_code"] == 200
    assert event["redactions"] == 2
    assert "prompt" not in event
    assert "secret" not in event
