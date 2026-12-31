"""Finding secret literals, and hiding them before text leaves the process."""

from __future__ import annotations

import re

SECRET_NAME = re.compile(
    r"(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key|credentials?)$"
)
# Names that end like a secret but hold a reference or a setting.
_NOT_SECRET_NAME = re.compile(r"(?i)(http_tokens?|_name|_arn|_id)$")

_KNOWN = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{36,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{40,}\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"
)
_ASSIGNED = re.compile(
    r"""(?ix)
    \b[\w.-]{0,64}(?:password|passwd|secret|token|api_?key|access_?key|private_?key|credentials?)
    ["']?\s*[:=]\s*
    (?: "(?P<dq>[^"\n]{4,})" | '(?P<sq>[^'\n]{4,})' | (?P<bare>[^\s"'#,{}\[\]]{4,}) )
    """
)
# Kubernetes env entries put the name and the value on separate lines.
_ENV_PAIR = re.compile(
    r"""(?ix) name:\s*["']?[\w-]{0,64}(?:password|passwd|secret|token|api_?key|access_?key|private_?key)["']?
    \s*\n\s*value:\s*(?: "(?P<dq>[^"\n]+)" | '(?P<sq>[^'\n]+)' | (?P<bare>[^\s"'#]+) )"""
)
_REFERENCE = re.compile(r"\$\{|\$\(|\{\{|^\$|^(?:var|local|data|module|random_\w+|aws_\w+)\.|^<.*>$")
_SETTINGS = {"true", "false", "null", "none", "required", "optional", "read", "write"}


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME.search(name)) and not _NOT_SECRET_NAME.search(name)


def is_literal_secret(value: object) -> bool:
    """True for a hardcoded value; false for references, templates and empty strings."""
    if not isinstance(value, str) or not value.strip():
        return False
    value = value.strip()
    return value.lower() not in _SETTINGS and not _REFERENCE.search(value)


class Redactor:
    """Swaps secret literals for placeholders, and can put them back."""

    def __init__(self) -> None:
        self._by_value: dict[str, str] = {}

    def _placeholder(self, value: str) -> str:
        return self._by_value.setdefault(value, f"__VSHIELD_SECRET_{len(self._by_value) + 1}__")

    def redact(self, text: str) -> str:
        for m in _KNOWN.finditer(text):
            self._placeholder(m.group())
        for pattern in (_ASSIGNED, _ENV_PAIR):
            for m in pattern.finditer(text):
                value = m["dq"] or m["sq"] or m["bare"]
                if is_literal_secret(value) and not value.startswith("__VSHIELD_SECRET_"):
                    self._placeholder(value)
        for value in sorted(self._by_value, key=len, reverse=True):
            text = text.replace(value, self._by_value[value])
        return text

    def restore(self, text: str) -> str:
        # Highest number first, so SECRET_1 never matches inside SECRET_10.
        for value, placeholder in reversed(self._by_value.items()):
            text = text.replace(placeholder, value)
        return text


def redact(text: str) -> str:
    return Redactor().redact(text)
