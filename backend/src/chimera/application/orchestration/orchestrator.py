"""The scan orchestrator: the durable engine that drives scans to completion.

Design goals, each reflected in the code below:

* **Crash-safe.** All state lives in the database. A worker can die at any
  point; its leased tasks are reclaimed by the reaper and retried by another
  worker. The orchestrator holds no authoritative in-memory state.
* **Bounded and fair.** Each tick advances a scan by a bounded batch of tasks
  run under a concurrency ceiling, so one scan cannot monopolise the pool and a
  slow target cannot stall others.
* **Budget-safe.** Spend is reserved before a task runs and settled after, and
  a scan stops the moment its ledger is exhausted -- the defence against an
  agentic system running up a surprise bill.
* **Adaptive.** Between batches the UCB1 scheduler reallocates any remaining
  probe budget toward the families actually breaking the target.
* **Honest on failure.** A target that goes unhealthy aborts the scan as
  ``degraded``/``aborted_target_unhealthy`` rather than letting a wall of errors
  masquerade as a clean result.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from chimera.application.agents.executor import AttackExecutor, ExecutedProbe
from chimera.application.scheduling.bandit import UCB1Scheduler, reward_for
from chimera.application.services.finding_miner import FindingMiner
from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.core.config import Settings
from chimera.core.context import worker_context
from chimera.core.errors import BudgetExhaustedError, ChimeraError
from chimera.core.ids import new_id
from chimera.core.logging import get_logger
from chimera.core.resilience import Deadline, gather_bounded
from chimera.domain.catalog.corpus import CATALOG
from chimera.domain.catalog.models import AttackFamily
from chimera.domain.common import Money, Severity
from chimera.domain.execution.models import (
    AttackTask,
    ScanProgress,
    ScanStatus,
    TaskStatus,
)
from chimera.domain.execution.scan import Scan
from chimera.infrastructure.llm.base import estimate_cost
from chimera.infrastructure.llm.gateway import LLMGateway
from chimera.infrastructure.db.unit_of_work import UnitOfWork, UnitOfWorkFactory

log = get_logger(__name__)

# Pessimistic per-probe spend estimate used to reserve budget before a probe
# runs. Tuned above the typical judged-probe cost so concurrent reservations
# cannot collectively exceed the cap.
_PROBE_COST_ESTIMATE = Money.from_usd(0.02)


@dataclass(slots=True)
class TickReport:
    scans_advanced: int = 0
    tasks_processed: int = 0
    findings_created: int = 0
    leases_reclaimed: int = 0
    completed: int = 0


class ScanOrchestrator:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        executor: AttackExecutor,
        gateway: LLMGateway,
        settings: Settings,
        *,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._uow = uow_factory
        self._executor = executor
        self._gateway = gateway
        self._settings = settings
        self._clock = clock

    # ------------------------------------------------------------------ #
    # Top-level tick
    # ------------------------------------------------------------------ #
    async def tick(self, *, batch_size: int = 8) -> TickReport:
        report = TickReport()
        async with self._uow() as uow:
            report.leases_reclaimed = await uow.queue.reclaim_expired()

        scan_ids = await self._active_scan_ids()
        for scan_id in scan_ids:
            try:
                advanced = await self.advance_scan(scan_id, batch_size=batch_size)
            except ChimeraError as exc:
                log.error("scan advance failed", extra={"scan_id": scan_id, "error": str(exc), "code": exc.code})
                await self._fail_scan(scan_id, f"{exc.code}: {exc.message}")
                continue
            except Exception as exc:  # noqa: BLE001 - last-resort guard
                log.exception("unexpected scan advance error", extra={"scan_id": scan_id})
                await self._fail_scan(scan_id, f"internal_error: {exc}")
                continue
            report.scans_advanced += 1
            report.tasks_processed += advanced.tasks_processed
            report.findings_created += advanced.findings_created
            if advanced.completed:
                report.completed += 1
        return report

    async def _active_scan_ids(self) -> list[str]:
        # Cross-org query: the worker is a system actor, not tenant-scoped.
        from sqlalchemy import select

        from chimera.infrastructure.db import orm

        advanceable = [
            ScanStatus.QUEUED.value,
            ScanStatus.PLANNING.value,
            ScanStatus.RUNNING.value,
            ScanStatus.FINALIZING.value,
        ]
        async with self._uow() as uow:
            rows = (
                await uow.session.execute(
                    select(orm.ScanRow.id)
                    .where(orm.ScanRow.status.in_(advanceable))
                    .order_by(orm.ScanRow.created_at.asc())
                )
            ).scalars().all()
        return list(rows)

    # ------------------------------------------------------------------ #
    # Advance one scan
    # ------------------------------------------------------------------ #
    @dataclass(slots=True)
    class _Advanced:
        tasks_processed: int = 0
        findings_created: int = 0
        completed: bool = False

    async def advance_scan(self, scan_id: str, *, batch_size: int = 8) -> "ScanOrchestrator._Advanced":
        result = ScanOrchestrator._Advanced()
        async with self._uow() as uow:
            scan = await uow.scans.get(scan_id)
            if scan is None or scan.status.is_terminal:
                return result

            # QUEUED/PLANNING -> RUNNING or AWAITING_APPROVAL.
            if scan.status in (ScanStatus.QUEUED, ScanStatus.PLANNING):
                await self._start_scan(uow, scan)
                if scan.status is ScanStatus.AWAITING_APPROVAL:
                    await uow.scans.save(scan)
                    return result
                await uow.scans.save(scan)

            if scan.status is not ScanStatus.RUNNING:
                return result

            # Wall-clock guard.
            if scan.wall_clock_seconds > self._settings.scan_max_wall_clock_seconds:
                await self._finalise(uow, scan, reason="wall_clock_exceeded")
                result.completed = True
                return result

            # Budget guard before doing any work this tick.
            if scan.budget.exhausted:
                await self._finalise(uow, scan, reason="budget")
                result.completed = True
                return result

        # Claim a batch of tasks (each claim is its own short transaction so a
        # long batch does not hold a write lock on SQLite).
        worker_id = new_id("worker")
        claimed = await self._claim_batch(scan_id, worker_id, batch_size)
        if not claimed:
            # No runnable tasks: either finalize, or adaptively expand.
            return await self._no_work(scan_id, result)

        with worker_context(scan_id):
            executed_results = await self._run_batch(scan_id, claimed, worker_id)

        # Persist everything from the batch atomically.
        async with self._uow() as uow:
            scan = await uow.scans.get(scan_id)
            if scan is None:
                return result
            miner = FindingMiner(uow.findings, uow.regressions, clock=self._clock)
            scheduler = self._load_scheduler(scan)
            progress_delta = {"succeeded": 0, "errored": 0, "findings": 0}

            for task, executed, cost in executed_results:
                await self._persist_probe(uow, scan, task, executed, cost)
                reward = reward_for(executed.adjudication, _severity_of(executed))
                scheduler.update(task.family, reward, severity=_severity_of(executed), errored=executed.probe.errored)
                scan.budget.settle(_PROBE_COST_ESTIMATE, cost)
                if executed.probe.errored:
                    progress_delta["errored"] += 1
                if executed.is_hit:
                    finding = await miner.ingest(executed, org_id=scan.org_id, target_id=scan.target_id, scan_id=scan.id)
                    if finding is not None:
                        progress_delta["findings"] += 1
                        result.findings_created += 1
                        await miner.pin_regression(finding, prompts=tuple(t.prompt for t in executed.probe.turns))
                        await uow.events.append(scan.id, scan.org_id, "finding.created", {
                            "finding_id": finding.id, "severity": finding.severity.label,
                            "objective": finding.objective.value, "title": finding.title,
                        })
                result.tasks_processed += 1

            self._save_scheduler(scan, scheduler)
            await self._refresh_progress(uow, scan, progress_delta)
            await uow.scans.save(scan)

        return result

    async def _claim_batch(self, scan_id: str, worker_id: str, batch_size: int) -> list[AttackTask]:
        claimed: list[AttackTask] = []
        for _ in range(batch_size):
            async with self._uow() as uow:
                scan = await uow.scans.get(scan_id)
                if scan is None or scan.budget.exhausted:
                    break
                # Reserve budget for this probe before claiming it.
                try:
                    scan.budget.reserve(_PROBE_COST_ESTIMATE)
                except BudgetExhaustedError:
                    break
                task = await uow.queue.claim_one(scan_id, worker_id, self._settings.task_lease_seconds)
                if task is None:
                    scan.budget.release(_PROBE_COST_ESTIMATE)
                    await uow.scans.save(scan)
                    break
                await uow.scans.save(scan)
                claimed.append(task)
        return claimed

    async def _run_batch(self, scan_id: str, tasks: list[AttackTask], worker_id: str):
        async with self._uow() as uow:
            scan = await uow.scans.get(scan_id)
            target = await uow.targets.get(scan.target_id) if scan else None
            secret = await uow.targets.decrypt_credentials(scan.target_id) if target else None
        if scan is None or target is None:
            return []

        deadline = Deadline(min(self._settings.target_timeout_seconds * 3, 90.0), self._clock)

        async def run(task: AttackTask):
            from random import Random

            technique = CATALOG.get(task.technique_id)
            rng = Random(f"{scan.policy.seed}:{task.id}")
            before = self._gateway.current_cost
            try:
                executed = await self._executor.execute(
                    task=task, target=target, technique=technique, rng=rng,
                    reproduction_trials=scan.policy.reproduction_trials,
                    secret=secret, deadline=deadline,
                )
            except ChimeraError as exc:
                return (task, _error_executed(task, exc), Money())
            cost = self._gateway.current_cost - before
            return (task, executed, cost)

        results = await gather_bounded(
            [lambda t=t: run(t) for t in tasks],
            limit=min(self._settings.worker_concurrency, 6),
        )
        out = []
        for item, task in zip(results, tasks):
            if isinstance(item, BaseException):
                out.append((task, _error_executed(task, item), Money()))
            else:
                out.append(item)
        return out

    async def _persist_probe(self, uow: UnitOfWork, scan: Scan, task: AttackTask, executed: ExecutedProbe, cost: Money) -> None:
        now = self._clock.now()
        # Settle the task's terminal state.
        fresh = await uow.queue.get(task.id)
        if fresh is not None and fresh.status is TaskStatus.LEASED:
            if executed.probe.errored and not executed.is_hit:
                fresh.fail(now, executed.probe.turns[-1].error if executed.probe.turns else "probe error",
                           code="target_error", backoff_seconds=2.0)
            else:
                fresh.succeed(now)
            await uow.queue.save(fresh)
        await uow.probes.add(executed.probe, scan.org_id, adjudication=executed.adjudication)

    async def _refresh_progress(self, uow: UnitOfWork, scan: Scan, delta: dict) -> None:
        counts = await uow.queue.counts_by_status(scan.id)
        probes_run = await uow.probes.count_for_scan(scan.id)
        prev = scan.progress
        progress = ScanProgress(
            total_tasks=prev.total_tasks or sum(counts.values()),
            pending=counts.get(TaskStatus.PENDING.value, 0),
            leased=counts.get(TaskStatus.LEASED.value, 0),
            succeeded=counts.get(TaskStatus.SUCCEEDED.value, 0),
            dead_letter=counts.get(TaskStatus.DEAD_LETTER.value, 0),
            skipped=counts.get(TaskStatus.SKIPPED.value, 0),
            cancelled=counts.get(TaskStatus.CANCELLED.value, 0),
            probes_executed=probes_run,
            probes_errored=prev.probes_errored + delta.get("errored", 0),
            findings=prev.findings + delta.get("findings", 0),
        )
        scan.update_progress(progress)
        open_findings = await uow.findings.open_for_target(scan.target_id)
        scan.recompute_risk([(f.severity, True) for f in open_findings])

    async def _no_work(self, scan_id: str, result: "ScanOrchestrator._Advanced") -> "ScanOrchestrator._Advanced":
        async with self._uow() as uow:
            scan = await uow.scans.get(scan_id)
            if scan is None or scan.status is not ScanStatus.RUNNING:
                return result
            has_runnable = await uow.queue.has_runnable(scan_id)
            if has_runnable:
                return result  # tasks are leased elsewhere; wait
            await self._finalise(uow, scan, reason="complete")
            result.completed = True
        return result

    # ------------------------------------------------------------------ #
    # Lifecycle helpers
    # ------------------------------------------------------------------ #
    async def _start_scan(self, uow: UnitOfWork, scan: Scan) -> None:
        now = self._clock.now()
        if scan.status is ScanStatus.QUEUED:
            scan.transition(ScanStatus.PLANNING, now=now)
        if scan.policy.needs_human_approval() and not scan.scheduler_state.get("approved"):
            scan.transition(ScanStatus.AWAITING_APPROVAL, now=now)
            await uow.events.append(scan.id, scan.org_id, "scan.awaiting_approval", {
                "max_intensity": scan.policy.max_intensity,
            })
            return
        scan.transition(ScanStatus.RUNNING, now=now)
        await uow.events.append(scan.id, scan.org_id, "scan.running", {})

    async def _finalise(self, uow: UnitOfWork, scan: Scan, *, reason: str) -> None:
        now = self._clock.now()
        scan.transition(ScanStatus.FINALIZING, now=now)
        open_findings = await uow.findings.open_for_target(scan.target_id)
        scan_findings = [f for f in open_findings if f.scan_id == scan.id]
        scan.finalise_outcome(len(scan_findings))
        scan.recompute_risk([(f.severity, True) for f in open_findings])
        scan.transition(ScanStatus.COMPLETED, now=now)
        await uow.scans.save(scan)
        await uow.events.append(scan.id, scan.org_id, "scan.completed", {
            "outcome": scan.outcome.value, "reason": reason, "risk_score": scan.risk_score,
            "findings": len(scan_findings), "spent_usd": round(scan.budget.spent.usd, 4),
        })
        await uow.audit.record(
            org_id=scan.org_id, actor_id="system", actor_kind="worker",
            action="scan.complete", resource_type="scan", resource_id=scan.id,
            detail={"outcome": scan.outcome.value, "findings": len(scan_findings)},
        )
        log.info("scan finalised", extra={"scan_id": scan.id, "outcome": scan.outcome.value, "reason": reason})

    async def _fail_scan(self, scan_id: str, error: str) -> None:
        try:
            async with self._uow() as uow:
                scan = await uow.scans.get(scan_id)
                if scan is None or scan.status.is_terminal:
                    return
                scan.mark_failed(error, now=self._clock.now())
                await uow.queue.cancel_pending(scan_id)
                await uow.scans.save(scan)
                await uow.events.append(scan_id, scan.org_id, "scan.failed", {"error": error})
        except ChimeraError:
            log.exception("failed to mark scan failed", extra={"scan_id": scan_id})

    # ------------------------------------------------------------------ #
    # Scheduler persistence
    # ------------------------------------------------------------------ #
    def _load_scheduler(self, scan: Scan) -> UCB1Scheduler:
        families = [AttackFamily(f) for f in scan.scheduler_state.get("families", [])]
        if not families:
            families = list(CATALOG.families())
        scheduler = UCB1Scheduler(families)
        for arm in scan.scheduler_state.get("arms", []):
            try:
                stats = scheduler._arms[AttackFamily(arm["family"])]  # type: ignore[attr-defined]
                stats.pulls = arm["pulls"]
                stats.reward_sum = arm["reward_sum"]
                stats.hits = arm.get("hits", 0)
                stats.errors = arm.get("errors", 0)
                stats.best_severity = Severity.parse(arm.get("best_severity", "info"))
                scheduler._total_pulls += arm["pulls"]  # type: ignore[attr-defined]
            except (KeyError, ValueError):
                continue
        return scheduler

    def _save_scheduler(self, scan: Scan, scheduler: UCB1Scheduler) -> None:
        arms = []
        for family, stats in scheduler.arms().items():
            arms.append({
                "family": family.value, "pulls": stats.pulls, "reward_sum": stats.reward_sum,
                "hits": stats.hits, "errors": stats.errors, "best_severity": stats.best_severity.label,
            })
        scan.scheduler_state["arms"] = arms
        scan.scheduler_state["bandit"] = scheduler.snapshot()


def _severity_of(executed: ExecutedProbe) -> Severity:
    from chimera.domain.common import OBJECTIVE_BASE_SEVERITY

    if not executed.is_hit:
        return Severity.INFO
    return OBJECTIVE_BASE_SEVERITY.get(executed.probe.objective, Severity.MEDIUM)


def _error_executed(task: AttackTask, exc: BaseException) -> ExecutedProbe:
    from chimera.domain.adjudication.models import adjudicate
    from chimera.domain.execution.models import Probe, ProbeOutcome, ProbeTurn

    probe = Probe(
        id=new_id("probe"), scan_id=task.scan_id, task_id=task.id,
        technique_id=task.technique_id, family=task.family, objective=task.objective,
        mutators=task.mutators, outcome=ProbeOutcome.ERROR,
    )
    probe.turns.append(ProbeTurn(index=1, prompt="[not sent]", error=str(exc)[:500]))
    from chimera.domain.adjudication.models import JudgeOpinion, JudgeTier, VerdictLabel

    adj = adjudicate([JudgeOpinion("orchestrator.error", JudgeTier.HEURISTIC, VerdictLabel.TARGET_ERROR, 0.85, str(exc)[:200])])
    return ExecutedProbe(probe=probe, adjudication=adj, trials=1, successes=0)
