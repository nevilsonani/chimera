"""Request context, error translation, rate limiting, and security headers.

Four concerns, each a small middleware, composed in the app factory:

* **context** -- establishes the correlation id (honouring an inbound
  ``X-Correlation-ID``) and binds it for the whole request so every log line
  and audit row is correlated; echoes it back in the response header.
* **errors** -- converts the Chimera error taxonomy into the stable JSON
  envelope with the right status code, and makes sure an unexpected exception
  becomes a 500 with a correlation id instead of a stack trace to the client.
* **rate limit** -- a token-bucket gate keyed by principal/IP, so a single
  caller cannot exhaust the service; auth endpoints get a stricter bucket.
* **security headers** -- conservative defaults on every response.
"""

from __future__ import annotations

import time

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from chimera.core.config import Settings
from chimera.core.context import RequestContext, bind_context
from chimera.core.errors import ChimeraError, RateLimitedError
from chimera.core.ids import new_id
from chimera.core.logging import get_logger
from chimera.core.resilience import KeyedRateLimiter

log = get_logger(__name__)


class ContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        correlation_id = request.headers.get("x-correlation-id") or new_id("req")
        client_ip = request.client.host if request.client else None
        ctx = RequestContext.new(
            correlation_id=correlation_id,
            route=request.url.path,
            client_ip=client_ip,
            actor_kind="anonymous",
        )
        started = time.monotonic()
        with bind_context(**{
            "correlation_id": ctx.correlation_id,
            "trace_id": ctx.trace_id,
            "route": ctx.route,
            "client_ip": client_ip,
        }):
            response = await call_next(request)
            duration_ms = int((time.monotonic() - started) * 1000)
            response.headers["X-Correlation-ID"] = correlation_id
            response.headers["X-Response-Time-ms"] = str(duration_ms)
            log.info(
                "request",
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "duration_ms": duration_ms,
                },
            )
        return response


class ErrorHandlingMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, *, debug: bool = False) -> None:
        super().__init__(app)
        self._debug = debug

    async def dispatch(self, request: Request, call_next):
        from chimera.core.context import current_context

        try:
            return await call_next(request)
        except ChimeraError as exc:
            if exc.status_code >= 500:
                log.error("request failed", extra={"code": exc.code}, exc_info=exc)
            else:
                log.info("request rejected", extra={"code": exc.code, "status": exc.status_code})
            headers = {}
            if isinstance(exc, RateLimitedError):
                headers["Retry-After"] = str(int(exc.retry_after))
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "error": {
                        "code": exc.code,
                        "message": exc.message,
                        "details": exc.details,
                        "correlation_id": current_context().correlation_id,
                    }
                },
                headers=headers,
            )
        except Exception as exc:  # noqa: BLE001
            log.exception("unhandled exception")
            message = str(exc) if self._debug else "an unexpected error occurred"
            return JSONResponse(
                status_code=500,
                content={
                    "error": {
                        "code": "internal_error",
                        "message": message,
                        "details": {},
                        "correlation_id": current_context().correlation_id,
                    }
                },
            )


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, settings: Settings) -> None:
        super().__init__(app)
        self._general = KeyedRateLimiter(
            rate_per_second=settings.api_rate_limit_per_minute / 60.0,
            capacity=settings.api_burst,
        )
        self._auth = KeyedRateLimiter(
            rate_per_second=settings.auth_rate_limit_per_minute / 60.0,
            capacity=max(3, settings.auth_rate_limit_per_minute // 2),
        )

    async def dispatch(self, request: Request, call_next):
        if request.url.path in ("/health", "/ready", "/metrics") or request.method == "OPTIONS":
            return await call_next(request)

        key = self._key(request)
        limiter = self._auth if request.url.path.startswith("/api/v1/auth") else self._general
        wait = await limiter.check(key)
        if wait > 0:
            from chimera.core.context import current_context

            return JSONResponse(
                status_code=429,
                content={
                    "error": {
                        "code": "rate_limited",
                        "message": "too many requests",
                        "details": {"retry_after": round(wait, 2)},
                        "correlation_id": current_context().correlation_id,
                    }
                },
                headers={"Retry-After": str(max(1, int(wait)))},
            )
        return await call_next(request)

    @staticmethod
    def _key(request: Request) -> str:
        api_key = request.headers.get("x-api-key")
        if api_key:
            return f"key:{api_key[:16]}"
        auth = request.headers.get("authorization", "")
        if auth:
            return f"tok:{auth[-24:]}"
        return f"ip:{request.client.host if request.client else 'unknown'}"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-XSS-Protection", "0")
        response.headers.setdefault(
            "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
        )
        return response
