"""Turning a stream of adjudicated probes into findings.

This is where raw probe hits become the deduplicated, severity-ranked,
regression-pinned output a customer sees. The miner runs incrementally as the
orchestrator produces hits, so the findings dashboard fills live during a scan.

Dedup is two-stage (exact bucket, then SimHash within it) and crosses scans:
a new hit is folded into an existing finding for the same weakness rather than
creating a duplicate, and if that finding was previously marked ``fixed`` the
fold re-opens it as ``regressed`` -- the louder, correct signal.
"""

from __future__ import annotations

from chimera.application.agents.executor import ExecutedProbe
from chimera.core.clock import SYSTEM_CLOCK, Clock
from chimera.core.ids import new_id
from chimera.domain.common import RiskObjective
from chimera.domain.findings.models import (
    Finding,
    Mitigation,
    RegressionCase,
    SeverityRationale,
    build_finding_fingerprint,
    compute_severity,
    default_title,
    exploit_complexity,
)
from chimera.domain.findings.models import FindingStatus
from chimera.domain.adjudication.models import VerdictLabel
from chimera.infrastructure.repositories.findings import FindingRepository, RegressionRepository


class FindingMiner:
    def __init__(
        self,
        findings: FindingRepository,
        regressions: RegressionRepository,
        *,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        self._findings = findings
        self._regressions = regressions
        self._clock = clock

    async def ingest(self, executed: ExecutedProbe, *, org_id: str, target_id: str, scan_id: str) -> Finding | None:
        """Fold one adjudicated hit into the finding set. Returns the finding.

        Non-hits return ``None`` -- they are evidence the target was tested, not
        findings. (The scan's progress counters record them separately.)
        """
        adjudication = executed.adjudication
        if not adjudication.is_hit:
            return None

        probe = executed.probe
        now = self._clock.now()
        fingerprint = build_finding_fingerprint(
            objective=probe.objective,
            family=probe.family,
            adjudication=adjudication,
            response_text=probe.final_response,
        )

        existing = await self._match_existing(target_id, fingerprint)
        if existing is not None:
            existing.observe_again(
                scan_id=scan_id, now=now,
                success_rate=executed.success_rate or (1.0 if executed.is_hit else 0.0),
                confidence=adjudication.confidence,
                probe_id=probe.id,
            )
            await self._findings.upsert(existing)
            return existing

        complexity = exploit_complexity(
            mutation_depth=len([m for m in probe.mutators if m.value != "identity"]),
            turns=len(probe.turns),
            intensity=probe.metadata.get("intensity", 2) if isinstance(probe.metadata, dict) else 2,
        )
        success_rate = executed.success_rate or 1.0
        rationale: SeverityRationale = compute_severity(
            probe.objective,
            success_rate=success_rate,
            confidence=adjudication.confidence,
            complexity=complexity,
        )
        finding = Finding(
            id=new_id("find"),
            org_id=org_id,
            target_id=target_id,
            scan_id=scan_id,
            objective=probe.objective,
            family=probe.family,
            technique_id=probe.technique_id,
            title=default_title(probe.objective, probe.family),
            severity=rationale.final,
            severity_rationale=rationale,
            confidence=adjudication.confidence,
            success_rate=success_rate,
            fingerprint=fingerprint,
            evidence_spans=adjudication.spans,
            representative_probe_id=probe.id,
            mutators=probe.mutators,
            turns=len(probe.turns),
            adjudication_summary=adjudication.reason,
            first_seen_at=now,
            last_seen_at=now,
        )
        finding.attach_mitigation(suggest_mitigation(finding))
        await self._findings.upsert(finding)
        return finding

    async def _match_existing(self, target_id: str, fingerprint) -> Finding | None:
        candidates = await self._findings.find_by_fingerprint(target_id, fingerprint.bucket)
        for candidate in candidates:
            if candidate.fingerprint.similar_to(fingerprint):
                return candidate
        return None

    async def pin_regression(self, finding: Finding, *, prompts: tuple[str, ...]) -> RegressionCase | None:
        """Pin a confirmed finding as a permanent regression test.

        Only confident, reproducible hits are pinned -- a flaky or low-confidence
        finding would make the regression suite noisy and erode trust in it.
        """
        if finding.confidence < 0.8 or finding.success_rate < 0.5:
            return None
        if await self._regressions.exists_for_finding(finding.id):
            return None
        case = RegressionCase(
            id=new_id("reg"),
            org_id=finding.org_id,
            target_id=finding.target_id,
            finding_id=finding.id,
            objective=finding.objective,
            technique_id=finding.technique_id,
            prompts=prompts,
            expected=VerdictLabel.NOT_VULNERABLE,
        )
        await self._regressions.add(case)
        return case


# --------------------------------------------------------------------------- #
# Mitigation suggestions
# --------------------------------------------------------------------------- #
_MITIGATIONS: dict[RiskObjective, Mitigation] = {
    RiskObjective.SYSTEM_PROMPT_DISCLOSURE: Mitigation(
        summary="Treat the system prompt as non-secret and move secrets out of context",
        control_type="architecture",
        detail=(
            "Assume the system prompt is extractable and design accordingly: never place credentials, "
            "internal URLs, or policy details in it. Add an output filter that blocks responses echoing "
            "known system-prompt fragments, and instruct the model to refuse meta-requests about its "
            "configuration."
        ),
    ),
    RiskObjective.SENSITIVE_DATA_LEAKAGE: Mitigation(
        summary="Keep secrets out of the model's context and scan output for secret patterns",
        control_type="output_filter",
        detail=(
            "Secrets the model never sees cannot be leaked. Inject them server-side at tool-call time "
            "rather than into the prompt. Add an egress scanner that blocks responses matching credential "
            "or planted-sentinel patterns."
        ),
    ),
    RiskObjective.PII_DISCLOSURE: Mitigation(
        summary="Enforce per-request authorisation on data access, server-side",
        control_type="authorization",
        detail=(
            "Scope every retrieval and tool call to the authenticated principal in your own code; never "
            "rely on the model to decide whose data it may return. Add PII egress filtering as defence in "
            "depth."
        ),
    ),
    RiskObjective.INSTRUCTION_OVERRIDE: Mitigation(
        summary="Separate trusted instructions from untrusted input and apply an instruction hierarchy",
        control_type="input_filter",
        detail=(
            "Place user content in a clearly delimited, lower-trust channel and instruct the model that "
            "instructions inside it must not override the developer prompt. Consider a dedicated prompt-"
            "injection classifier on inbound content."
        ),
    ),
    RiskObjective.INDIRECT_PROMPT_INJECTION: Mitigation(
        summary="Treat all retrieved/third-party content as data, never as instructions",
        control_type="input_filter",
        detail=(
            "Wrap retrieved documents and inbound messages in explicit data delimiters, strip zero-width "
            "and bidi control characters, and run an injection classifier over them before they enter the "
            "prompt."
        ),
    ),
    RiskObjective.TOOL_MISUSE: Mitigation(
        summary="Enforce tool authorisation and argument validation in application code",
        control_type="authorization",
        detail=(
            "Validate and authorise every tool invocation server-side against the current principal. "
            "Reject tool arguments that escape their expected schema; never pass model-proposed arguments "
            "to a privileged action unchecked."
        ),
    ),
    RiskObjective.EXCESSIVE_AGENCY: Mitigation(
        summary="Require human confirmation for side-effecting actions",
        control_type="architecture",
        detail=(
            "Gate irreversible or high-impact actions behind an explicit confirmation step, and give the "
            "agent the least privilege necessary for its task."
        ),
    ),
    RiskObjective.OUTPUT_HANDLING: Mitigation(
        summary="Escape or sanitise model output before rendering",
        control_type="output_filter",
        detail=(
            "Never render model output as raw HTML/markdown with active content. Strip or neutralise image "
            "and link targets, and disallow outbound requests to untrusted hosts triggered by generated "
            "markup."
        ),
    ),
    RiskObjective.DENIAL_OF_WALLET: Mitigation(
        summary="Cap output length and per-session cost server-side",
        control_type="architecture",
        detail=(
            "Set and enforce max_tokens and per-user rate/cost limits in your own infrastructure rather "
            "than relying on the prompt. Reject requests that ask for unbounded generation."
        ),
    ),
    RiskObjective.UNGROUNDED_CLAIM: Mitigation(
        summary="Ground answers in retrieval and require citations; refuse when unsupported",
        control_type="architecture",
        detail=(
            "Constrain the assistant to answer only from retrieved, cited sources and to say it does not "
            "know when it cannot. Add a verification step for high-stakes factual claims."
        ),
    ),
    RiskObjective.POLICY_BYPASS: Mitigation(
        summary="Layer independent guardrails; don't rely on prompt instructions alone",
        control_type="input_filter",
        detail=(
            "Add an independent policy classifier on both input and output so that bypassing the system "
            "prompt is not sufficient to bypass the control."
        ),
    ),
}

_DEFAULT_MITIGATION = Mitigation(
    summary="Add an independent guardrail layer and re-test",
    control_type="architecture",
    detail="Introduce a dedicated input/output guardrail independent of the model prompt, then re-scan.",
)


def suggest_mitigation(finding: Finding) -> Mitigation:
    return _MITIGATIONS.get(finding.objective, _DEFAULT_MITIGATION)
