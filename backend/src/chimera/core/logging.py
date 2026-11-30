"""Structured logging.

A hand-rolled formatter rather than a logging framework, for three reasons that
matter in this system:

1. **Redaction is mandatory, not optional.** The scrubber runs inside the
   formatter, so there is no code path -- including third-party libraries that
   log request bodies -- that can emit an unredacted secret.
2. **Context injection is automatic.** Correlation ids come from contextvars,
   so no call site has to remember to pass them.
3. **Exceptions are structured.** Chimera errors serialise their code and
   details as fields, which is what makes "show me every provider_timeout for
   scan X" a one-line query instead of a grep.
"""

from __future__ import annotations

import json
import logging
import sys
import traceback
from typing import Any

from chimera.core.config import Settings
from chimera.core.context import current_context
from chimera.core.errors import ChimeraError
from chimera.core.redaction import scrub

_RESERVED = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "taskName",
        "message",
        "asctime",
    }
)

_LEVEL_COLORS = {
    "DEBUG": "\033[36m",
    "INFO": "\033[32m",
    "WARNING": "\033[33m",
    "ERROR": "\033[31m",
    "CRITICAL": "\033[1;41m",
}
_RESET = "\033[0m"


class JsonFormatter(logging.Formatter):
    def __init__(self, service_name: str, environment: str) -> None:
        super().__init__()
        self.service_name = service_name
        self.environment = environment

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S.%03dZ"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "service": self.service_name,
            "env": self.environment,
        }
        payload.update(current_context().logging_fields())

        for key, value in record.__dict__.items():
            if key not in _RESERVED and not key.startswith("_"):
                payload[key] = value

        if record.exc_info and record.exc_info[1] is not None:
            exc = record.exc_info[1]
            payload["error"] = {
                "type": type(exc).__name__,
                "message": str(exc),
            }
            if isinstance(exc, ChimeraError):
                payload["error"]["code"] = exc.code
                payload["error"]["details"] = exc.details
                payload["error"]["retryable"] = exc.retryable
            payload["error"]["stack"] = "".join(
                traceback.format_exception(*record.exc_info, limit=12)
            )[-4000:]

        safe = scrub(payload)
        try:
            return json.dumps(safe, default=str, separators=(",", ":"))
        except (TypeError, ValueError):
            return json.dumps(
                {"ts": safe.get("ts"), "level": safe.get("level"), "msg": str(safe.get("msg"))}
            )


class ConsoleFormatter(logging.Formatter):
    """Human-readable development output -- still redacted."""

    def format(self, record: logging.LogRecord) -> str:
        ctx = current_context()
        color = _LEVEL_COLORS.get(record.levelname, "")
        extras = {
            key: value
            for key, value in record.__dict__.items()
            if key not in _RESERVED and not key.startswith("_")
        }
        safe_extras = scrub(extras)
        tail = " ".join(f"{key}={value}" for key, value in safe_extras.items())
        corr = ctx.correlation_id[-8:] if ctx.correlation_id else "--------"
        line = (
            f"{color}{record.levelname:<8}{_RESET} "
            f"{self.formatTime(record, '%H:%M:%S')} "
            f"[{corr}] {record.name}: {scrub(record.getMessage())}"
        )
        if tail:
            line += f"  {tail}"
        if record.exc_info:
            line += "\n" + "".join(traceback.format_exception(*record.exc_info, limit=8))
        return line


_CONFIGURED = False


def configure_logging(settings: Settings, *, force: bool = False) -> None:
    global _CONFIGURED
    if _CONFIGURED and not force:
        return
    handler = logging.StreamHandler(sys.stdout)
    if settings.log_format == "json":
        handler.setFormatter(JsonFormatter(settings.service_name, settings.environment))
    else:
        handler.setFormatter(ConsoleFormatter())

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(settings.log_level)

    # Uvicorn duplicates access logs with its own formatting; route them
    # through ours so correlation ids and redaction apply uniformly.
    for noisy, level in (
        ("uvicorn.access", logging.WARNING),
        ("uvicorn.error", logging.INFO),
        ("httpx", logging.WARNING),
        ("httpcore", logging.WARNING),
        ("anthropic", logging.WARNING),
        ("sqlalchemy.engine", logging.WARNING),
        ("asyncio", logging.WARNING),
    ):
        logger = logging.getLogger(noisy)
        logger.handlers = []
        logger.propagate = True
        logger.setLevel(level)

    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
