"""API test harness: in-process ASGI client with a temp-file database.

The embedded worker is disabled and the lifespan is bypassed -- the test wires
the container onto ``app.state`` directly -- so API tests exercise the HTTP
contract (routing, validation, authn/z, error envelopes) deterministically
without a background worker racing the assertions.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator

import httpx
import pytest
import pytest_asyncio

from chimera.api.app import create_app
from chimera.application.container import Container
from chimera.core.config import settings_for_tests


@pytest_asyncio.fixture
async def api(tmp_path) -> AsyncIterator[httpx.AsyncClient]:
    db_file = tmp_path / "api_test.db"
    settings = settings_for_tests(database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}")
    container = Container.build(settings)
    await container.database.create_all()

    app = create_app(settings)
    app.state.container = container
    app.state.settings = settings

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        try:
            yield client
        finally:
            await container.aclose()


async def _register(api: httpx.AsyncClient, slug="acme") -> dict:
    r = await api.post("/api/v1/auth/register", json={
        "org_name": "Acme", "slug": slug, "email": f"owner@{slug}.example",
        "password": "Gl4cier-Rhythm-Vault-2026",
    })
    r.raise_for_status()
    return r.json()


@pytest_asyncio.fixture
async def auth_headers(api) -> dict:
    tokens = await _register(api)
    return {"Authorization": f"Bearer {tokens['access_token']}"}
