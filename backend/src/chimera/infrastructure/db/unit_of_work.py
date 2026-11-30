"""Unit of work: one transaction, one coherent set of repositories.

Services depend on a ``UnitOfWork`` factory rather than on individual
repositories. Opening a unit of work opens one session/transaction and exposes
every repository bound to it, so a multi-aggregate operation -- create a scan,
enqueue its tasks, and record the audit entry -- commits atomically or not at
all. This is what keeps the durable queue and the scan row from ever
disagreeing about whether a scan exists.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy.ext.asyncio import AsyncSession

from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.infrastructure.crypto.encryption import CredentialCipher
from chimera.infrastructure.db.base import Database
from chimera.infrastructure.repositories.audit import AuditRepository, IdempotencyRepository
from chimera.infrastructure.repositories.findings import FindingRepository, RegressionRepository
from chimera.infrastructure.repositories.identity import IdentityRepository
from chimera.infrastructure.repositories.queue import TaskQueueRepository
from chimera.infrastructure.repositories.scans import (
    EventRepository,
    ProbeRepository,
    ScanRepository,
)
from chimera.infrastructure.repositories.targets import TargetRepository


class UnitOfWork:
    def __init__(self, session: AsyncSession, cipher: CredentialCipher, clock: Clock) -> None:
        self.session = session
        self.identity = IdentityRepository(session)
        self.targets = TargetRepository(session, cipher)
        self.scans = ScanRepository(session)
        self.probes = ProbeRepository(session)
        self.events = EventRepository(session)
        self.queue = TaskQueueRepository(session, clock=clock)
        self.findings = FindingRepository(session)
        self.regressions = RegressionRepository(session)
        self.audit = AuditRepository(session)
        self.idempotency = IdempotencyRepository(session)

    async def commit(self) -> None:
        await self.session.commit()

    async def flush(self) -> None:
        await self.session.flush()


class UnitOfWorkFactory:
    def __init__(self, database: Database, cipher: CredentialCipher, *, clock: Clock = SYSTEM_CLOCK) -> None:
        self._db = database
        self._cipher = cipher
        self._clock = clock

    @asynccontextmanager
    async def __call__(self) -> AsyncIterator[UnitOfWork]:
        async with self._db.session() as session:
            yield UnitOfWork(session, self._cipher, self._clock)

    @asynccontextmanager
    async def open(self) -> AsyncIterator[UnitOfWork]:
        async with self._db.session() as session:
            yield UnitOfWork(session, self._cipher, self._clock)
