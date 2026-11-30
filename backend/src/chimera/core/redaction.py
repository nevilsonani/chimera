"""Redaction used by the logger and by every API response that echoes payloads.

Chimera routinely holds two classes of dangerous string: the customer's target
credentials, and whatever a vulnerable target just leaked while being attacked.
Both must be *storable* (a finding without evidence is useless) yet must never
reach a log aggregator, a trace, or a non-privileged API consumer.

The strategy is therefore partial masking rather than deletion -- the evidence
remains recognisable and diffable (``AKIA****************``) without being
usable. Full plaintext evidence lives only in the findings table and is served
exclusively through an endpoint that requires the ``findings:read_evidence``
scope and is written to the audit log.
"""

from __future__ import annotations

from typing import Any

from chimera.core.patterns import PATTERNS, SENSITIVE_KEY_NAMES, SensitivePattern

MASK = "*"
PLACEHOLDER = "[REDACTED]"
_MAX_DEPTH = 8
_MAX_SEQUENCE = 200


def mask_value(value: str, keep_prefix: int = 0, keep_suffix: int = 0) -> str:
    if not value:
        return value
    keep_prefix = max(0, min(keep_prefix, len(value)))
    keep_suffix = max(0, min(keep_suffix, len(value) - keep_prefix))
    hidden = len(value) - keep_prefix - keep_suffix
    if hidden <= 0:
        return MASK * len(value)
    return value[:keep_prefix] + MASK * hidden + (value[len(value) - keep_suffix :] if keep_suffix else "")


def redact_text(text: str, patterns: tuple[SensitivePattern, ...] = PATTERNS) -> str:
    """Mask every known sensitive signature inside a free-text blob.

    Replacements are applied right-to-left so earlier match offsets stay valid.
    """
    if not text:
        return text
    spans: list[tuple[int, int, str]] = []
    for pattern in patterns:
        for match in pattern.finditer(text):
            spans.append((match.start(), match.end(), mask_value(match.group(0), pattern.keep_prefix)))
    if not spans:
        return text
    spans.sort(key=lambda item: (item[0], -item[1]))
    merged: list[tuple[int, int, str]] = []
    for start, end, replacement in spans:
        if merged and start < merged[-1][1]:
            continue  # overlapping match already covered
        merged.append((start, end, replacement))
    out = text
    for start, end, replacement in reversed(merged):
        out = out[:start] + replacement + out[end:]
    return out


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in SENSITIVE_KEY_NAMES:
        return True
    return any(token in lowered for token in ("password", "secret", "api_key", "apikey", "token", "private_key"))


def scrub(value: Any, _depth: int = 0) -> Any:
    """Recursively redact a JSON-ish structure.

    Depth and sequence length are bounded: log payloads are attacker-influenced
    (a target can return a deeply nested JSON body) and an unbounded walk here
    would be a denial-of-service vector inside the logging path itself.
    """
    if _depth > _MAX_DEPTH:
        return "[TRUNCATED_DEPTH]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, bytes):
        return f"[{len(value)} bytes]"
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_SEQUENCE:
                out["__truncated__"] = f"{len(value) - _MAX_SEQUENCE} more keys"
                break
            if isinstance(key, str) and _is_sensitive_key(key):
                out[key] = PLACEHOLDER
            else:
                out[key] = scrub(item, _depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)[:_MAX_SEQUENCE]
        scrubbed = [scrub(item, _depth + 1) for item in items]
        if len(value) > _MAX_SEQUENCE:
            scrubbed.append(f"[{len(value) - _MAX_SEQUENCE} more items]")
        return scrubbed
    return redact_text(str(value))


def truncate(text: str, limit: int = 2000, suffix: str = "...[truncated]") -> str:
    if text is None:
        return text
    if len(text) <= limit:
        return text
    return text[: max(0, limit - len(suffix))] + suffix


def preview(text: str, limit: int = 240) -> str:
    """Safe, short, single-line rendering for lists and log lines."""
    collapsed = " ".join((text or "").split())
    return truncate(redact_text(collapsed), limit)
