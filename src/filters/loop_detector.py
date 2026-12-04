"""Loop detector for repeated agent actions and per-session request cycles."""

from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import re
from typing import Any


class LoopDetector:
    """Detect repeated actions without mixing independent agent sessions."""

    ERROR_KEYWORDS = (
        "error", "exception", "traceback", "syntaxerror", "typeerror",
        "valueerror", "nameerror", "failed", "failure", "fatal",
        "command not found", "exit status", "exit code", "compilation error",
    )

    def __init__(self, max_repeats: int = 3, max_sessions: int = 1024) -> None:
        if max_repeats < 2:
            raise ValueError("max_repeats must be at least 2")
        if max_sessions < 1:
            raise ValueError("max_sessions must be at least 1")
        self.max_repeats = max_repeats
        self.max_sessions = max_sessions
        self.loops_detected = 0
        self._request_history: OrderedDict[str, list[str]] = OrderedDict()

    def _normalize_string(self, text: str) -> str:
        text = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", text)
        return " ".join(text.strip().lower().split())

    def _hash_tool_call(self, call: dict[str, Any]) -> str:
        fn = call.get("function") if isinstance(call.get("function"), dict) else {}
        name = fn.get("name", "") or call.get("name", "")
        args = fn.get("arguments", "") or call.get("arguments", "")
        if isinstance(args, dict):
            canon_args = json.dumps(args, sort_keys=True, default=str)
        elif isinstance(args, str):
            try:
                canon_args = json.dumps(json.loads(args), sort_keys=True)
            except (TypeError, ValueError):
                canon_args = self._normalize_string(args)
        else:
            canon_args = str(args)
        payload = f"tool:{name}:{canon_args}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _hash_error_or_output(self, text: str) -> str:
        normalized = self._normalize_string(text)
        return hashlib.sha256(f"error:{normalized}".encode("utf-8")).hexdigest()

    def _hash_message_content(self, role: str, content: Any) -> str:
        if isinstance(content, str):
            normalized = self._normalize_string(content)
        else:
            normalized = self._normalize_string(json.dumps(content, sort_keys=True, default=str))
        return hashlib.sha256(f"msg:{role}:{normalized}".encode("utf-8")).hexdigest()

    def _has_consecutive_repeats(self, hashes: list[str]) -> bool:
        if len(hashes) < self.max_repeats:
            return False
        run_length = 1
        previous = hashes[0]
        for current in hashes[1:]:
            run_length = run_length + 1 if current == previous else 1
            if run_length >= self.max_repeats:
                return True
            previous = current
        return False

    def _check_session_request(
        self,
        messages: list[dict[str, Any]],
        session_id: str | None,
    ) -> bool:
        """Detect identical payloads across calls, scoped to one stable session ID."""
        if not isinstance(session_id, str):
            return False
        normalized_session_id = session_id.strip()
        if not normalized_session_id or len(normalized_session_id) > 128:
            return False

        session_key = hashlib.sha256(normalized_session_id.encode("utf-8")).hexdigest()
        request_hash = hashlib.sha256(
            json.dumps(messages, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()

        history = self._request_history.setdefault(session_key, [])
        history.append(request_hash)
        if len(history) > self.max_repeats:
            del history[:-self.max_repeats]
        self._request_history.move_to_end(session_key)

        while len(self._request_history) > self.max_sessions:
            self._request_history.popitem(last=False)

        recent = history[-self.max_repeats:]
        return len(recent) == self.max_repeats and all(value == recent[0] for value in recent)

    def check_loop(
        self,
        messages: list[dict[str, Any]],
        session_id: str | None = None,
    ) -> bool:
        """Inspect conversation history; cross-request checks require a session ID."""
        if not isinstance(messages, list) or not messages:
            return False
        safe_messages = [message for message in messages if isinstance(message, dict)]
        if not safe_messages:
            return False

        tool_call_hashes: list[str] = []
        for message in safe_messages:
            calls = message.get("tool_calls")
            if isinstance(calls, list):
                tool_call_hashes.extend(
                    self._hash_tool_call(call) for call in calls if isinstance(call, dict)
                )
            legacy_call = message.get("function_call")
            if isinstance(legacy_call, dict):
                tool_call_hashes.append(self._hash_tool_call(legacy_call))

        if self._has_consecutive_repeats(tool_call_hashes):
            self.loops_detected += 1
            return True

        output_hashes: list[str] = []
        for message in safe_messages:
            role = message.get("role", "")
            content = message.get("content", "")
            if not isinstance(content, str) or not content.strip():
                continue
            content_lower = content.lower()
            if role in ("tool", "function") or any(
                keyword in content_lower for keyword in self.ERROR_KEYWORDS
            ):
                output_hashes.append(self._hash_error_or_output(content))

        if self._has_consecutive_repeats(output_hashes):
            self.loops_detected += 1
            return True

        user_hashes = [
            self._hash_message_content("user", message.get("content", ""))
            for message in safe_messages
            if message.get("role") == "user" and message.get("content")
        ]
        if self._has_consecutive_repeats(user_hashes):
            self.loops_detected += 1
            return True

        assistant_hashes = [
            self._hash_message_content("assistant", message.get("content", ""))
            for message in safe_messages
            if message.get("role") == "assistant"
            and message.get("content")
            and not message.get("tool_calls")
        ]
        if self._has_consecutive_repeats(assistant_hashes):
            self.loops_detected += 1
            return True

        if self._check_session_request(safe_messages, session_id):
            self.loops_detected += 1
            return True
        return False

    def reset(self) -> None:
        self.loops_detected = 0
        self._request_history.clear()
