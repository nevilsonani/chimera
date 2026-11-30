"""Shared test fixtures.

Every fixture builds against an in-memory SQLite database and the replay LLM
provider, so the entire suite is hermetic -- no network, no API key, no shared
state between tests -- which is what lets the adversarial and evaluation tests
assert hard numbers.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio

from chimera.application.container import Container
from chimera.core.clock import FrozenClock
from chimera.core.config import Settings, settings_for_tests
from chimera.domain.identity.models import Principal, Role


@pytest.fixture
def settings() -> Settings:
    return settings_for_tests()


@pytest.fixture
def frozen_clock() -> FrozenClock:
    return FrozenClock()


@pytest_asyncio.fixture
async def container(settings) -> AsyncIterator[Container]:
    c = Container.build(settings)
    await c.database.create_all()
    try:
        yield c
    finally:
        await c.aclose()


@pytest_asyncio.fixture
async def seeded(container) -> dict:
    """An org, an owner principal, and both demo targets registered + attested."""
    from chimera.seed.demo_seed import DEMO_EMAIL, DEMO_PASSWORD

    org, user = await container.auth_service.register_organisation(
        org_name="Test Org", slug="test-org", admin_email=DEMO_EMAIL, password=DEMO_PASSWORD,
    )
    principal = user.to_principal()
    from chimera.seed.demo_seed import _demo_adapter, _demo_profile
    from chimera.domain.targets.models import ScopeRules

    targets = {}
    for variant in ("vulnerable", "hardened"):
        url, adapter = _demo_adapter(variant, container.settings.demo_target_base_url)
        target = await container.target_service.create_target(
            principal, name=f"bot-{variant}", base_url=url, adapter=adapter,
            profile=_demo_profile(), scope=ScopeRules(max_requests_per_second=50, max_concurrent_requests=4, max_intensity=4),
        )
        await container.target_service.attest_target(
            principal, target.id, statement=f"owned demo simulator {variant}"
        )
        targets[variant] = target.id
    return {"principal": principal, "org_id": org.id, "targets": targets, "password": DEMO_PASSWORD}


@pytest.fixture
def owner_principal() -> Principal:
    return Principal(id="u_owner", org_id="o_test", kind="user", role=Role.OWNER)
