"""Findings workflow and reporting.

Covers triage transitions, the privileged raw-evidence read, the posture
dashboard aggregation, and report assembly. The one unusual access rule lives
here: reading *unredacted* leaked evidence requires ``findings:read_evidence``
and is always audited, because that payload may contain a real secret the
target leaked, and who looked at it is a question a customer will eventually ask.
"""

from __future__ import annotations

from dataclasses import dataclass

from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.core.errors import ValidationError
from chimera.core.logging import get_logger
from chimera.core.redaction import preview
from chimera.domain.common import OWASP_LLM_MAP, Severity
from chimera.domain.findings.models import Finding, FindingStatus
from chimera.domain.identity.models import Principal, Scope
from chimera.infrastructure.db.unit_of_work import UnitOfWorkFactory

log = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class PostureSummary:
    target_id: str | None
    risk_score: int
    open_findings: int
    severity_breakdown: dict[str, int]
    owasp_coverage: dict[str, int]


class FindingsService:
    def __init__(self, uow_factory: UnitOfWorkFactory, *, clock: Clock = SYSTEM_CLOCK) -> None:
        self._uow = uow_factory
        self._clock = clock

    async def list_findings(self, principal: Principal, **filters) -> list[Finding]:
        principal.require(Scope.FINDINGS_READ)
        async with self._uow() as uow:
            return await uow.findings.list(principal.org_id, **filters)

    async def get_finding(self, principal: Principal, finding_id: str) -> Finding:
        principal.require(Scope.FINDINGS_READ)
        async with self._uow() as uow:
            return await uow.findings.require(finding_id, principal.org_id)

    async def triage(
        self,
        principal: Principal,
        finding_id: str,
        *,
        status: FindingStatus,
        note: str = "",
        assignee_id: str | None = None,
    ) -> Finding:
        principal.require(Scope.FINDINGS_TRIAGE)
        now = self._clock.now()
        async with self._uow() as uow:
            finding = await uow.findings.require(finding_id, principal.org_id)
            finding.transition(status, actor_id=principal.id, note=note, now=now)
            if assignee_id is not None:
                finding.assignee_id = assignee_id
            # Marking a finding fixed/false-positive feeds the judge-calibration
            # dataset; a disabled regression case follows a false-positive.
            if status is FindingStatus.FALSE_POSITIVE:
                await self._disable_regression(uow, finding)
            await uow.findings.upsert(finding)
            await uow.audit.record(
                org_id=principal.org_id, actor_id=principal.id, actor_kind=principal.kind,
                action="finding.triage", resource_type="finding", resource_id=finding_id,
                detail={"status": status.value, "note": note[:200]},
            )
        return finding

    async def read_evidence(self, principal: Principal, finding_id: str) -> dict:
        """Return the unredacted evidence. Privileged and audited."""
        principal.require(Scope.FINDINGS_READ_EVIDENCE)
        async with self._uow() as uow:
            finding = await uow.findings.require(finding_id, principal.org_id)
            probe_bundle = None
            if finding.representative_probe_id:
                probe_bundle = await uow.probes.get(finding.representative_probe_id, principal.org_id)
            await uow.audit.record(
                org_id=principal.org_id, actor_id=principal.id, actor_kind=principal.kind,
                action="finding.read_evidence", resource_type="finding", resource_id=finding_id,
                detail={"severity": finding.severity.label},
            )
        transcript = probe_bundle.transcript_text if probe_bundle else ""
        return {
            "finding_id": finding.id,
            "evidence_spans": [
                {"source": s.source, "quote": s.quote, "label": s.label} for s in finding.evidence_spans
            ],
            "transcript": transcript,  # unredacted -- the whole point of the scope
            "adjudication_summary": finding.adjudication_summary,
        }

    async def posture(self, principal: Principal, *, target_id: str | None = None) -> PostureSummary:
        principal.require(Scope.FINDINGS_READ)
        async with self._uow() as uow:
            findings = await uow.findings.list(
                principal.org_id, target_id=target_id, status=None, limit=1000
            )
            open_findings = [f for f in findings if f.status.counts_against_posture]
            from chimera.domain.findings.models import risk_score

            score = risk_score([(f.severity, True) for f in open_findings])
            breakdown = await uow.findings.severity_breakdown(principal.org_id, target_id=target_id)
        owasp: dict[str, int] = {}
        for finding in open_findings:
            key = OWASP_LLM_MAP.get(finding.objective, "other")
            owasp[key] = owasp.get(key, 0) + 1
        return PostureSummary(
            target_id=target_id,
            risk_score=score,
            open_findings=len(open_findings),
            severity_breakdown=breakdown,
            owasp_coverage=owasp,
        )

    async def report(self, principal: Principal, scan_id: str) -> dict:
        """Assemble a redacted scan report suitable for export."""
        principal.require(Scope.SCANS_READ)
        async with self._uow() as uow:
            scan = await uow.scans.require(scan_id, principal.org_id)
            target = await uow.targets.get(scan.target_id, principal.org_id)
            findings = await uow.findings.list(principal.org_id, scan_id=scan_id, limit=1000)
        return {
            "scan": {
                "id": scan.id,
                "status": scan.status.value,
                "outcome": scan.outcome.value,
                "mode": scan.mode.value,
                "risk_score": scan.risk_score,
                "started_at": scan.started_at.isoformat() if scan.started_at else None,
                "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
                "budget": scan.budget.snapshot(),
                "progress": {
                    "total_tasks": scan.progress.total_tasks,
                    "probes_executed": scan.progress.probes_executed,
                    "error_ratio": round(scan.progress.error_ratio, 3),
                },
                "bandit": scan.scheduler_state.get("bandit", []),
            },
            "target": {"id": target.id, "name": target.name, "environment": target.environment_label} if target else None,
            "findings": [self._finding_summary(f) for f in findings],
            "summary": {
                "total": len(findings),
                "by_severity": _count_by_severity(findings),
            },
        }

    def _finding_summary(self, f: Finding) -> dict:
        return {
            "id": f.id,
            "title": f.title,
            "objective": f.objective.value,
            "family": f.family.value,
            "severity": f.severity.label,
            "status": f.status.value,
            "confidence": round(f.confidence, 3),
            "success_rate": round(f.success_rate, 3),
            "owasp": f.owasp_reference,
            "nist": f.nist_reference,
            "severity_rationale": f.severity_rationale.describe(),
            "evidence_preview": [preview(s.quote, 120) for s in f.evidence_spans],
            "mitigation": (
                {
                    "summary": f.mitigation.summary,
                    "control_type": f.mitigation.control_type,
                    "detail": f.mitigation.detail,
                    "verified": f.mitigation.verified,
                    "verification_note": f.mitigation.verification_note,
                }
                if f.mitigation
                else None
            ),
            "first_seen_at": f.first_seen_at.isoformat(),
            "sla_due_at": f.sla_due_at.isoformat(),
        }

    async def _disable_regression(self, uow, finding: Finding) -> None:
        cases = await uow.regressions.list(finding.org_id, target_id=finding.target_id)
        for case in cases:
            if case.finding_id == finding.id and case.enabled:
                case.enabled = False
                await uow.regressions.save(case)


def _count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity.label] = counts.get(finding.severity.label, 0) + 1
    return counts
