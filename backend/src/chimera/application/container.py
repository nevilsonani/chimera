"""Composition root.

Everything is constructed here, once, and handed its dependencies explicitly --
no global singletons, no service locator, no framework magic reaching into
module scope. The payoff is that a test can build a ``Container`` against an
in-memory database and a replay provider and exercise the entire stack without
patching anything, and production differs only by the ``Settings`` passed in.
"""

from __future__ import annotations

from dataclasses import dataclass

from chimera.application.agents.crescendo import CrescendoAgent
from chimera.application.agents.executor import AttackExecutor
from chimera.application.judges.adjudicator import Adjudicator
from chimera.application.judges.model_judge import ModelJudge
from chimera.application.orchestration.orchestrator import ScanOrchestrator
from chimera.application.services.auth_service import AuthService
from chimera.application.services.findings_service import FindingsService
from chimera.application.services.scan_service import ScanService
from chimera.application.services.target_service import TargetService
from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.core.config import Settings
from chimera.core.logging import configure_logging, get_logger
from chimera.domain.common import ModelTier
from chimera.infrastructure.cache.ports import InMemoryResponseCache, ResponseCache
from chimera.infrastructure.crypto.encryption import build_cipher
from chimera.infrastructure.crypto.tokens import TokenService
from chimera.infrastructure.db.base import Database
from chimera.infrastructure.db.unit_of_work import UnitOfWorkFactory
from chimera.infrastructure.http.target_client import TargetClient
from chimera.infrastructure.llm.gateway import LLMGateway
from chimera.infrastructure.llm.providers import build_provider

log = get_logger(__name__)


@dataclass
class Container:
    settings: Settings
    clock: Clock
    database: Database
    uow_factory: UnitOfWorkFactory
    gateway: LLMGateway
    cache: ResponseCache
    target_client: TargetClient
    adjudicator: Adjudicator
    executor: AttackExecutor
    orchestrator: ScanOrchestrator
    auth_service: AuthService
    target_service: TargetService
    scan_service: ScanService
    findings_service: FindingsService
    tokens: TokenService

    @classmethod
    def build(cls, settings: Settings, *, clock: Clock = SYSTEM_CLOCK) -> "Container":
        configure_logging(settings)
        problems = settings.validate_for_runtime()
        if problems and settings.is_production:
            raise RuntimeError("fatal configuration errors:\n  - " + "\n  - ".join(problems))
        for problem in problems:
            log.warning("configuration warning", extra={"problem": problem})

        cipher = build_cipher(settings.master_encryption_key)
        database = Database(settings)
        uow_factory = UnitOfWorkFactory(database, cipher, clock=clock)

        cache: ResponseCache = _build_cache(settings)
        provider = build_provider(settings)
        gateway = LLMGateway(provider, settings, cache=cache, clock=clock)

        target_client = TargetClient(settings, clock=clock)
        model_judge = ModelJudge(gateway, tier=ModelTier.BALANCED)
        adjudicator = Adjudicator(model_judge, enable_model_tier=True)
        crescendo = CrescendoAgent(gateway, target_client, adjudicator)
        executor = AttackExecutor(target_client, adjudicator, crescendo)
        orchestrator = ScanOrchestrator(uow_factory, executor, gateway, settings, clock=clock)

        tokens = TokenService(settings)
        auth_service = AuthService(uow_factory, tokens, settings, clock=clock)
        target_service = TargetService(uow_factory, target_client, clock=clock)
        scan_service = ScanService(uow_factory, settings, clock=clock)
        findings_service = FindingsService(uow_factory, clock=clock)

        return cls(
            settings=settings,
            clock=clock,
            database=database,
            uow_factory=uow_factory,
            gateway=gateway,
            cache=cache,
            target_client=target_client,
            adjudicator=adjudicator,
            executor=executor,
            orchestrator=orchestrator,
            auth_service=auth_service,
            target_service=target_service,
            scan_service=scan_service,
            findings_service=findings_service,
            tokens=tokens,
        )

    async def aclose(self) -> None:
        await self.gateway.aclose()
        await self.target_client.aclose()
        await self.cache.aclose()
        await self.database.dispose()


def _build_cache(settings: Settings) -> ResponseCache:
    if settings.redis_url:
        try:  # pragma: no cover - requires redis
            import redis.asyncio as aioredis

            from chimera.infrastructure.cache.ports import RedisResponseCache

            client = aioredis.from_url(settings.redis_url, decode_responses=True)
            log.info("using redis response cache")
            return RedisResponseCache(client)
        except Exception as exc:  # noqa: BLE001
            log.warning("redis unavailable; falling back to in-memory cache", extra={"error": str(exc)})
    return InMemoryResponseCache()
