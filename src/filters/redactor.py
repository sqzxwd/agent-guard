"""Secret detection and reversible redaction for outbound model payloads."""

from __future__ import annotations

import re
from typing import Any


class SecretRedactor:
    """Mask common credentials and values stored under sensitive JSON keys.

    Detection is pattern-based and intentionally conservative. It cannot
    guarantee identification of every secret format.
    """

    OPENAI_PATTERN = re.compile(r"\bsk-(?!ant-)[A-Za-z0-9_\-]{20,}\b")
    ANTHROPIC_PATTERN = re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")
    GOOGLE_AI_PATTERN = re.compile(r"\bAIza[0-9A-Za-z\-_]{32,40}\b")
    AWS_ACCESS_KEY_PATTERN = re.compile(r"\b(?:AKIA|ASIA|AROA|AIPA)[0-9A-Z]{16}\b")
    AWS_SECRET_KEY_PATTERN = re.compile(
        r"""(?i)\b(?:aws_secret_access_key|aws_secret|aws_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?"""
    )
    JWT_PATTERN = re.compile(
        r"\beyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\b"
    )
    GITHUB_TOKEN_PATTERN = re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
    )
    SLACK_TOKEN_PATTERN = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
    STRIPE_KEY_PATTERN = re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")
    PRIVATE_KEY_PATTERN = re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    )

    ENV_LINE_PATTERN = re.compile(
        r"""(?m)^[ \t]*((?:export[ \t]+)?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(["']?)(.+?)\3[ \t]*(?:\r?\n|$)"""
    )
    INLINE_ENV_PATTERN = re.compile(
        r"""(?:\b|(?<=[\s,;]))([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(["']?)(.+?)\2(?=[\s,;]|$)"""
    )
    SENSITIVE_NAME_PATTERN = re.compile(
        r"(?:SECRET|TOKEN|PASSWORD|PASS|AUTH|CREDENTIAL|PRIVATE|(?:^|_)KEY(?:_|$))",
        re.IGNORECASE,
    )
    PLACEHOLDER_PATTERN = re.compile(r"^\[REDACTED_SECRET_\d+\]$")

    @classmethod
    def _is_sensitive_name(cls, name: str) -> bool:
        return bool(cls.SENSITIVE_NAME_PATTERN.search(name))

    def sanitize(self, text: str) -> tuple[str, dict[str, str]]:
        """Replace recognized secrets with stable placeholders and return a restore map."""
        if not text:
            return text, {}

        mapping: dict[str, str] = {}
        secret_to_token: dict[str, str] = {}
        counter = 1

        def get_token(secret: str) -> str:
            nonlocal counter
            if secret in secret_to_token:
                return secret_to_token[secret]
            token = f"[REDACTED_SECRET_{counter}]"
            counter += 1
            secret_to_token[secret] = token
            mapping[token] = secret
            return token

        def replace_env_line(match: re.Match[str]) -> str:
            prefix, key, quote, value = match.groups()
            if not self._is_sensitive_name(key) or self.PLACEHOLDER_PATTERN.fullmatch(value):
                return match.group(0)
            token = get_token(value)
            newline = "\n" if match.group(0).endswith("\n") else ""
            return f"{prefix}{key}={quote}{token}{quote}{newline}"

        result = self.ENV_LINE_PATTERN.sub(replace_env_line, text)

        def replace_inline_env(match: re.Match[str]) -> str:
            key, quote, value = match.groups()
            if not self._is_sensitive_name(key) or self.PLACEHOLDER_PATTERN.fullmatch(value):
                return match.group(0)
            return f"{key}={quote}{get_token(value)}{quote}"

        result = self.INLINE_ENV_PATTERN.sub(replace_inline_env, result)

        def replace_aws_secret(match: re.Match[str]) -> str:
            secret = match.group(1)
            if self.PLACEHOLDER_PATTERN.fullmatch(secret):
                return match.group(0)
            return match.group(0).replace(secret, get_token(secret))

        result = self.AWS_SECRET_KEY_PATTERN.sub(replace_aws_secret, result)

        patterns = (
            self.OPENAI_PATTERN,
            self.ANTHROPIC_PATTERN,
            self.GOOGLE_AI_PATTERN,
            self.AWS_ACCESS_KEY_PATTERN,
            self.JWT_PATTERN,
            self.GITHUB_TOKEN_PATTERN,
            self.SLACK_TOKEN_PATTERN,
            self.STRIPE_KEY_PATTERN,
            self.PRIVATE_KEY_PATTERN,
        )
        for pattern in patterns:
            result = pattern.sub(
                lambda match: (
                    match.group(0)
                    if self.PLACEHOLDER_PATTERN.fullmatch(match.group(0))
                    else get_token(match.group(0))
                ),
                result,
            )

        return result, mapping

    def restore(self, text: str, mapping: dict[str, str]) -> str:
        """Restore placeholders, longest first to avoid partial-index collisions."""
        if not text or not mapping:
            return text
        restored = text
        for token in sorted(mapping, key=len, reverse=True):
            restored = restored.replace(token, mapping[token])
        return restored

    def sanitize_object(self, obj: Any) -> tuple[Any, dict[str, str]]:
        """Recursively redact recognized patterns and all values under sensitive keys."""
        combined_mapping: dict[str, str] = {}
        secret_to_token: dict[str, str] = {}
        counter = 1

        def get_token(secret: str) -> str:
            nonlocal counter
            if secret in secret_to_token:
                return secret_to_token[secret]
            token = f"[REDACTED_SECRET_{counter}]"
            counter += 1
            secret_to_token[secret] = token
            combined_mapping[token] = secret
            return token

        def walk(value: Any, sensitive_context: bool = False) -> Any:
            if isinstance(value, str):
                if sensitive_context and value and not self.PLACEHOLDER_PATTERN.fullmatch(value):
                    return get_token(value)
                sanitized, local_mapping = self.sanitize(value)
                for local_token, secret in local_mapping.items():
                    global_token = get_token(secret)
                    if local_token != global_token:
                        sanitized = sanitized.replace(local_token, global_token)
                return sanitized
            if isinstance(value, dict):
                cleaned: dict[str, Any] = {}
                for key, child in value.items():
                    key_sensitive = isinstance(key, str) and self._is_sensitive_name(key)
                    cleaned[key] = walk(child, sensitive_context or key_sensitive)
                return cleaned
            if isinstance(value, list):
                return [walk(item, sensitive_context) for item in value]
            return value

        return walk(obj), combined_mapping
