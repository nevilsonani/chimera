"""FastAPI application factory.

Composes the container, middleware stack, routers, and -- for single-node and
dev deployments -- an embedded worker. The lifespan is the one place that owns
startup and shutdown: it builds the container, optionally creates the schema
(dev/sqlite only), starts the worker, and tears everything down cleanly so a
deploy does not orphan leased tasks or leak connections.
"""

from __future__ import annotations

import contextlib
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from chimera.api.middleware.context import (
    ContextMiddleware,
    ErrorHandlingMiddleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
)
from chimera.api.routes import admin, auth, findings, meta, scans, targets
from chimera.application.container import Container
from chimera.core.config import Settings, get_settings
from chimera.core.logging import get_logger

log = get_logger(__name__)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    settings: Settings = app.state.settings
    container = Container.build(settings)
    app.state.container = container

    # Auto-create schema only on SQLite (dev/test). Production uses Alembic.
    if settings.uses_sqlite:
        await container.database.create_all()
        log.info("sqlite schema ensured")

    runner = None
    embed_worker = os.environ.get("CHIMERA_EMBED_WORKER", "1") != "0"
    if embed_worker:
        from chimera.workers.runner import WorkerRunner

        runner = WorkerRunner(container)
        runner.start_background()
        app.state.worker = runner
        log.info("embedded worker started")

    try:
        yield
    finally:
        if runner is not None:
            await runner.stop_background()
        await container.aclose()
        log.info("application shut down")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(
        title="Chimera",
        version="1.0.0",
        description=(
            "Continuous adversarial assurance for LLM applications. "
            "Chimera runs adaptive, budgeted red-team scans against your AI endpoints, "
            "adjudicates results with a tiered judge ensemble, and tracks findings over time."
        ),
        root_path=settings.root_path,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )
    app.state.settings = settings

    # Middleware is applied outermost-first; order matters.
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware, settings=settings)
    app.add_middleware(ErrorHandlingMiddleware, debug=settings.debug_errors)
    app.add_middleware(ContextMiddleware)
    if settings.trusted_hosts and settings.trusted_hosts != ["*"]:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.trusted_hosts)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Correlation-ID", "X-Response-Time-ms"],
    )

    app.include_router(meta.router)
    app.include_router(auth.router)
    app.include_router(targets.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
    app.include_router(admin.router)

    if settings.enable_demo_targets:
        from chimera.demo_targets.router import router as demo_router

        app.include_router(demo_router)

    return app


app = create_app()
