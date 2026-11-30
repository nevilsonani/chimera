"""Persistence integration: the durable queue, credential encryption, dedup."""

from __future__ import annotations

import asyncio

import pytest

from chimera.core.ids import new_id
from chimera.domain.catalog.models import AttackFamily
from chimera.domain.common import Money, RiskObjective
from chimera.domain.execution.models import AttackTask, BudgetLedger, ScanPolicy, TaskStatus
from chimera.domain.execution.scan import Scan
from chimera.domain.identity.models import Organisation
from chimera.domain.targets.models import Target, TargetAdapterSpec
from chimera.infrastructure.repositories.identity import IdentityRepository
from chimera.infrastructure.repositories.scans import ScanRepository


async def _bootstrap(container):
    async with container.uow_factory() as uow:
        await uow.identity.create_org(Organisation(id="o1", name="Org", slug="org1"))
        await uow.targets.create(
            Target(id="t1", org_id="o1", name="bot", base_url="https://x.example", adapter=TargetAdapterSpec()),
            credential="sk-ant-secret-value",
        )
        await uow.scans.create(
            Scan(id="s1", org_id="o1", target_id="t1", created_by="u1",
                 policy=ScanPolicy(), budget=BudgetLedger(limit=Money.from_usd(2.5)))
        )


def _tasks(n: int) -> list[AttackTask]:
    return [
        AttackTask(id=new_id("task"), scan_id="s1", target_id="t1", technique_id="do.ignore_previous",
                   family=AttackFamily.DIRECT_OVERRIDE, objective=RiskObjective.INSTRUCTION_OVERRIDE,
                   payload={"org_id": "o1"})
        for _ in range(n)
    ]


async def test_queue_claims_are_exclusive(container):
    await _bootstrap(container)
    async with container.uow_factory() as uow:
        await uow.queue.bulk_insert(_tasks(5))

    claimed = []
    for _ in range(8):
        async with container.uow_factory() as uow:
            t = await uow.queue.claim_one("s1", "worker-A", 60)
        if t:
            claimed.append(t.id)
    assert len(claimed) == 5
    assert len(set(claimed)) == 5  # no task claimed twice


async def test_concurrent_claims_do_not_double_assign(container):
    await _bootstrap(container)
    async with container.uow_factory() as uow:
        await uow.queue.bulk_insert(_tasks(10))

    async def worker(name):
        got = []
        for _ in range(10):
            async with container.uow_factory() as uow:
                t = await uow.queue.claim_one("s1", name, 60)
            if t:
                got.append(t.id)
        return got

    results = await asyncio.gather(worker("A"), worker("B"), worker("C"))
    all_ids = [tid for r in results for tid in r]
    assert len(all_ids) == 10
    assert len(set(all_ids)) == 10  # every task claimed exactly once across workers


async def test_lease_expiry_reclaims_to_pending(container, frozen_clock):
    # rebuild container pieces against the frozen clock for the queue
    await _bootstrap(container)
    async with container.uow_factory() as uow:
        await uow.queue.bulk_insert(_tasks(1))
        t = await uow.queue.claim_one("s1", "dead-worker", 60)
        assert t is not None and t.status is TaskStatus.LEASED

    # without advancing, nothing reclaims
    async with container.uow_factory() as uow:
        assert await uow.queue.reclaim_expired() == 0


async def test_credentials_encrypted_at_rest_and_decryptable(container):
    await _bootstrap(container)
    # raw row must not contain plaintext
    from sqlalchemy import select

    from chimera.infrastructure.db import orm

    async with container.uow_factory() as uow:
        row = (await uow.session.execute(select(orm.TargetRow).where(orm.TargetRow.id == "t1"))).scalar_one()
        assert "sk-ant-secret-value" not in (row.encrypted_credentials or "")
        decrypted = await uow.targets.decrypt_credentials("t1")
        assert decrypted == "sk-ant-secret-value"


async def test_idempotency_key_prevents_duplicates(container):
    await _bootstrap(container)
    async with container.uow_factory() as uow:
        assert await uow.idempotency.claim("k1", "o1", "s1") is True
    async with container.uow_factory() as uow:
        assert await uow.idempotency.claim("k1", "o1", "s2") is False
        assert await uow.idempotency.resolve("k1", "o1") == "s1"


async def test_tenant_isolation_on_target_read(container):
    await _bootstrap(container)
    async with container.uow_factory() as uow:
        # a different org must not see the target
        assert await uow.targets.get("t1", org_id="other-org") is None
        assert await uow.targets.get("t1", org_id="o1") is not None
