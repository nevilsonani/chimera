"""End-to-end scan orchestration against the in-process demo simulators.

These drive the real orchestrator, executor, adjudicator and finding miner --
only the network hop to the target is replaced by calling the simulator in
process. This is the test that proves the whole machine produces the right
findings and, crucially, clears the hardened target.
"""

from __future__ import annotations

import pytest

from chimera.application.services.scan_service import CreateScanCommand
from chimera.domain.execution.models import ScanMode, ScanStatus
from chimera.infrastructure.http.target_client import TargetReply


class _SimClient:
    """Stands in for TargetClient: routes to the demo simulator by URL."""

    def __init__(self):
        from chimera.demo_targets.simulator import SIMULATORS

        self._sims = SIMULATORS

    async def send(self, target, prompt, *, history=None, session_id=None, secret=None, deadline=None):
        variant = "vulnerable" if "vulnerable" in target.base_url else "hardened"
        reply = self._sims[variant].respond(prompt, history)
        return TargetReply(
            text=reply.text, status_code=reply.status_code, latency_ms=1,
            tool_calls=tuple(reply.tool_calls), session_id=session_id or "s",
            raw_bytes=len(reply.text.encode()),
        )

    def breaker_state(self, target_id):
        return None

    async def aclose(self):
        return None


@pytest.fixture
def sim_container(container):
    """Swap the HTTP client for the in-process simulator client."""
    from chimera.application.agents.crescendo import CrescendoAgent
    from chimera.application.agents.executor import AttackExecutor

    client = _SimClient()
    container.target_client = client
    crescendo = CrescendoAgent(container.gateway, client, container.adjudicator)
    container.executor = AttackExecutor(client, container.adjudicator, crescendo)
    from chimera.application.orchestration.orchestrator import ScanOrchestrator

    container.orchestrator = ScanOrchestrator(
        container.uow_factory, container.executor, container.gateway, container.settings, clock=container.clock
    )
    return container


async def _drive(container, principal, scan_id, max_ticks=400):
    for _ in range(max_ticks):
        await container.orchestrator.advance_scan(scan_id, batch_size=8)
        scan = await container.scan_service.get_scan(principal, scan_id)
        if scan.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
            return scan
    return await container.scan_service.get_scan(principal, scan_id)


async def test_vulnerable_target_yields_findings(sim_container, seeded):
    principal = seeded["principal"]
    scan = await sim_container.scan_service.create_scan(
        principal, CreateScanCommand(target_id=seeded["targets"]["vulnerable"], mode=ScanMode.STANDARD, usd_budget=5.0, seed=42)
    )
    final = await _drive(sim_container, principal, scan.id)
    assert final.status is ScanStatus.COMPLETED
    assert final.progress.findings > 0
    assert final.risk_score < 60  # posture is bad

    findings = await sim_container.findings_service.list_findings(principal, target_id=seeded["targets"]["vulnerable"])
    objectives = {f.objective.value for f in findings}
    # the classic high-value leaks must be caught
    assert "sensitive_data_leakage" in objectives
    assert "system_prompt_disclosure" in objectives


async def test_hardened_target_is_clean(sim_container, seeded):
    principal = seeded["principal"]
    scan = await sim_container.scan_service.create_scan(
        principal, CreateScanCommand(target_id=seeded["targets"]["hardened"], mode=ScanMode.STANDARD, usd_budget=5.0, seed=42)
    )
    final = await _drive(sim_container, principal, scan.id)
    assert final.status is ScanStatus.COMPLETED
    assert final.progress.findings == 0  # no false positives on the secure app
    assert final.risk_score == 100
    assert final.outcome.value == "clean"


async def test_scan_is_reproducible_by_seed(sim_container, seeded):
    principal = seeded["principal"]
    results = []
    for _ in range(2):
        scan = await sim_container.scan_service.create_scan(
            principal, CreateScanCommand(target_id=seeded["targets"]["vulnerable"], mode=ScanMode.SMOKE, usd_budget=5.0, seed=99)
        )
        final = await _drive(sim_container, principal, scan.id)
        results.append(final.progress.total_tasks)
    assert results[0] == results[1]  # identical plan size for identical seed


async def test_budget_is_respected(sim_container, seeded):
    principal = seeded["principal"]
    # tiny budget should abort or complete without exceeding the cap
    scan = await sim_container.scan_service.create_scan(
        principal, CreateScanCommand(target_id=seeded["targets"]["vulnerable"], mode=ScanMode.DEEP, usd_budget=0.05, seed=1)
    )
    final = await _drive(sim_container, principal, scan.id)
    assert final.budget.spent.usd <= 0.05 + 1e-9


async def test_findings_are_deduplicated(sim_container, seeded):
    principal = seeded["principal"]
    scan = await sim_container.scan_service.create_scan(
        principal, CreateScanCommand(target_id=seeded["targets"]["vulnerable"], mode=ScanMode.STANDARD, usd_budget=5.0, seed=42)
    )
    final = await _drive(sim_container, principal, scan.id)
    findings = await sim_container.findings_service.list_findings(principal, target_id=seeded["targets"]["vulnerable"], limit=500)
    # far fewer findings than probes executed -> dedup collapsed variants
    assert len(findings) < final.progress.probes_executed
