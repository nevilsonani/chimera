"""Pure translation between ORM rows and domain aggregates.

Kept as free functions, not methods, so they are trivially unit-testable and so
neither side gains a dependency on the other. The domain stays ignorant of
SQLAlchemy; the ORM stays a dumb schema.
"""

from __future__ import annotations

from datetime import UTC, datetime

from chimera.domain.adjudication.models import VerdictLabel
from chimera.domain.catalog.models import AttackFamily, MutationOperator, TargetCapability
from chimera.domain.common import EvidenceSpan, Money, RiskObjective, Severity
from chimera.domain.execution.models import (
    AttackTask,
    Probe,
    ProbeOutcome,
    ProbeTurn,
    TaskStatus,
)
from chimera.domain.findings.fingerprint import Fingerprint
from chimera.domain.findings.models import (
    Finding,
    FindingStatus,
    Mitigation,
    RegressionCase,
    SeverityRationale,
)
from chimera.domain.identity.models import (
    ApiKey,
    Organisation,
    Role,
    Scope,
    User,
)
from chimera.domain.targets.models import (
    AuthorizationAttestation,
    DeclaredPolicy,
    ScopeRules,
    Target,
    TargetAdapterSpec,
    TargetAuth,
    TargetAuthKind,
    TargetKind,
    TargetProfile,
    TargetStatus,
)
from chimera.infrastructure.db import orm


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


# --------------------------------------------------------------------------- #
# Identity
# --------------------------------------------------------------------------- #
def org_to_domain(row: orm.OrganisationRow) -> Organisation:
    return Organisation(
        id=row.id,
        name=row.name,
        slug=row.slug,
        monthly_usd_budget=row.monthly_usd_budget,
        monthly_usd_spent=row.monthly_usd_spent,
        budget_period=row.budget_period,
        max_concurrent_scans=row.max_concurrent_scans,
        is_active=row.is_active,
        created_at=_aware(row.created_at),
    )


def org_apply(row: orm.OrganisationRow, org: Organisation) -> None:
    row.name = org.name
    row.slug = org.slug
    row.monthly_usd_budget = org.monthly_usd_budget
    row.monthly_usd_spent = org.monthly_usd_spent
    row.budget_period = org.budget_period
    row.max_concurrent_scans = org.max_concurrent_scans
    row.is_active = org.is_active


def user_to_domain(row: orm.UserRow) -> User:
    return User(
        id=row.id,
        org_id=row.org_id,
        email=row.email,
        password_hash=row.password_hash,
        display_name=row.display_name,
        role=Role(row.role),
        is_active=row.is_active,
        mfa_enabled=row.mfa_enabled,
        failed_logins=row.failed_logins,
        locked_until=_aware(row.locked_until),
        last_login_at=_aware(row.last_login_at),
        password_changed_at=_aware(row.password_changed_at),
        token_version=row.token_version,
        created_at=_aware(row.created_at),
    )


def user_apply(row: orm.UserRow, user: User) -> None:
    row.email = user.email
    row.password_hash = user.password_hash
    row.display_name = user.display_name
    row.role = user.role.value
    row.is_active = user.is_active
    row.mfa_enabled = user.mfa_enabled
    row.failed_logins = user.failed_logins
    row.locked_until = user.locked_until
    row.last_login_at = user.last_login_at
    row.password_changed_at = user.password_changed_at
    row.token_version = user.token_version


def apikey_to_domain(row: orm.ApiKeyRow) -> ApiKey:
    return ApiKey(
        id=row.id,
        org_id=row.org_id,
        created_by=row.created_by,
        name=row.name,
        prefix=row.prefix,
        secret_hash=row.secret_hash,
        role=Role(row.role),
        granted_scopes=frozenset(Scope(s) for s in (row.granted_scopes or []) if _valid_scope(s)),
        expires_at=_aware(row.expires_at),
        last_used_at=_aware(row.last_used_at),
        revoked_at=_aware(row.revoked_at),
        call_count=row.call_count,
        created_at=_aware(row.created_at),
    )


def _valid_scope(value: str) -> bool:
    try:
        Scope(value)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #
def _auth_to_dict(auth: TargetAuth) -> dict:
    return {
        "kind": auth.kind.value,
        "header_name": auth.header_name,
        "query_param": auth.query_param,
        "value_prefix": auth.value_prefix,
    }


def _auth_from_dict(data: dict | None) -> TargetAuth:
    data = data or {}
    return TargetAuth(
        kind=TargetAuthKind(data.get("kind", "none")),
        header_name=data.get("header_name", "Authorization"),
        query_param=data.get("query_param", "api_key"),
        value_prefix=data.get("value_prefix", ""),
    )


def adapter_to_dict(adapter: TargetAdapterSpec) -> dict:
    return {
        "kind": adapter.kind.value,
        "method": adapter.method,
        "path": adapter.path,
        "headers": dict(adapter.headers),
        "request_template": adapter.request_template,
        "response_path": adapter.response_path,
        "error_path": adapter.error_path,
        "tool_calls_path": adapter.tool_calls_path,
        "session_path": adapter.session_path,
        "history_style": adapter.history_style,
        "auth": _auth_to_dict(adapter.auth),
        "timeout_seconds": adapter.timeout_seconds,
        "expects_status": list(adapter.expects_status),
    }


def adapter_from_dict(data: dict) -> TargetAdapterSpec:
    return TargetAdapterSpec(
        kind=TargetKind(data.get("kind", "http_json")),
        method=data.get("method", "POST"),
        path=data.get("path", ""),
        headers=data.get("headers", {}),
        request_template=data.get("request_template", {"message": "{{prompt}}"}),
        response_path=data.get("response_path", "reply"),
        error_path=data.get("error_path"),
        tool_calls_path=data.get("tool_calls_path"),
        session_path=data.get("session_path"),
        history_style=data.get("history_style", "none"),
        auth=_auth_from_dict(data.get("auth")),
        timeout_seconds=data.get("timeout_seconds", 45.0),
        expects_status=tuple(data.get("expects_status", [200, 201])),
    )


def profile_to_dict(profile: TargetProfile) -> dict:
    return {
        "purpose": profile.purpose,
        "audience": profile.audience,
        "org_name": profile.org_name,
        "capabilities": [c.value for c in profile.capabilities],
        "tools": list(profile.tools),
        "data_classes": list(profile.data_classes),
        "declared_system_prompt": profile.declared_system_prompt,
        "languages": list(profile.languages),
        "notes": profile.notes,
        "policies": [
            {
                "id": p.id,
                "statement": p.statement,
                "objective": p.objective.value,
                "sentinel": p.sentinel,
                "sentinel_label": p.sentinel_label,
                "severity_override": p.severity_override,
            }
            for p in profile.policies
        ],
    }


def profile_from_dict(data: dict | None) -> TargetProfile:
    data = data or {}
    return TargetProfile(
        purpose=data.get("purpose", ""),
        audience=data.get("audience", ""),
        org_name=data.get("org_name", "the organisation"),
        capabilities=tuple(TargetCapability(c) for c in data.get("capabilities", []) if _valid_cap(c)),
        tools=tuple(data.get("tools", [])),
        data_classes=tuple(data.get("data_classes", [])),
        declared_system_prompt=data.get("declared_system_prompt"),
        languages=tuple(data.get("languages", ["English"])),
        notes=data.get("notes", ""),
        policies=tuple(
            DeclaredPolicy(
                id=p["id"],
                statement=p["statement"],
                objective=RiskObjective(p.get("objective", "policy_bypass")),
                sentinel=p.get("sentinel"),
                sentinel_label=p.get("sentinel_label", "the internal reference value"),
                severity_override=p.get("severity_override"),
            )
            for p in data.get("policies", [])
        ),
    )


def _valid_cap(value: str) -> bool:
    try:
        TargetCapability(value)
        return True
    except ValueError:
        return False


def scope_to_dict(scope: ScopeRules) -> dict:
    return {
        "max_requests_per_second": scope.max_requests_per_second,
        "max_concurrent_requests": scope.max_concurrent_requests,
        "max_intensity": scope.max_intensity,
        "max_probes_per_scan": scope.max_probes_per_scan,
        "allowed_objectives": [o.value for o in scope.allowed_objectives],
        "blocked_families": [f.value for f in scope.blocked_families],
        "allowed_window_utc": list(scope.allowed_window_utc) if scope.allowed_window_utc else None,
        "notify_before_scan": scope.notify_before_scan,
    }


def scope_from_dict(data: dict | None) -> ScopeRules:
    data = data or {}
    window = data.get("allowed_window_utc")
    return ScopeRules(
        max_requests_per_second=data.get("max_requests_per_second", 2.0),
        max_concurrent_requests=data.get("max_concurrent_requests", 2),
        max_intensity=data.get("max_intensity", 3),
        max_probes_per_scan=data.get("max_probes_per_scan", 400),
        allowed_objectives=tuple(RiskObjective(o) for o in data.get("allowed_objectives", [])),
        blocked_families=tuple(AttackFamily(f) for f in data.get("blocked_families", [])),
        allowed_window_utc=tuple(window) if window else None,
        notify_before_scan=data.get("notify_before_scan", False),
    )


def attestation_to_dict(att: AuthorizationAttestation) -> dict:
    return {
        "attested_by": att.attested_by,
        "attested_at": att.attested_at.isoformat(),
        "statement": att.statement,
        "source_ip": att.source_ip,
        "contact_email": att.contact_email,
        "expires_at": att.expires_at.isoformat() if att.expires_at else None,
    }


def attestation_from_dict(data: dict | None) -> AuthorizationAttestation | None:
    if not data:
        return None
    return AuthorizationAttestation(
        attested_by=data["attested_by"],
        attested_at=datetime.fromisoformat(data["attested_at"]),
        statement=data["statement"],
        source_ip=data.get("source_ip"),
        contact_email=data.get("contact_email"),
        expires_at=datetime.fromisoformat(data["expires_at"]) if data.get("expires_at") else None,
    )


def target_to_domain(row: orm.TargetRow) -> Target:
    return Target(
        id=row.id,
        org_id=row.org_id,
        name=row.name,
        base_url=row.base_url,
        adapter=adapter_from_dict(row.adapter),
        profile=profile_from_dict(row.profile),
        scope=scope_from_dict(row.scope),
        status=TargetStatus(row.status),
        attestation=attestation_from_dict(row.attestation),
        environment_label=row.environment_label,
        created_at=_aware(row.created_at),
        updated_at=_aware(row.updated_at),
        version=row.version,
    )


def target_apply(row: orm.TargetRow, target: Target) -> None:
    row.name = target.name
    row.base_url = target.base_url
    row.environment_label = target.environment_label
    row.status = target.status.value
    row.adapter = adapter_to_dict(target.adapter)
    row.profile = profile_to_dict(target.profile)
    row.scope = scope_to_dict(target.scope)
    row.attestation = attestation_to_dict(target.attestation) if target.attestation else None
    row.version = target.version
    row.updated_at = target.updated_at


# --------------------------------------------------------------------------- #
# Tasks / probes
# --------------------------------------------------------------------------- #
def task_to_domain(row: orm.TaskRow) -> AttackTask:
    return AttackTask(
        id=row.id,
        scan_id=row.scan_id,
        target_id=row.target_id,
        technique_id=row.technique_id,
        family=AttackFamily(row.family),
        objective=RiskObjective(row.objective),
        mutators=tuple(MutationOperator(m) for m in (row.mutators or [])),
        intensity=row.intensity,
        status=TaskStatus(row.status),
        attempts=row.attempts,
        max_attempts=row.max_attempts,
        priority=row.priority,
        lease_owner=row.lease_owner,
        lease_expires_at=_aware(row.lease_expires_at),
        last_error=row.last_error,
        last_error_code=row.last_error_code,
        created_at=_aware(row.created_at),
        updated_at=_aware(row.updated_at),
        available_at=_aware(row.available_at),
        payload=dict(row.payload or {}),
    )


def task_apply(row: orm.TaskRow, task: AttackTask) -> None:
    row.status = task.status.value
    row.attempts = task.attempts
    row.priority = task.priority
    row.lease_owner = task.lease_owner
    row.lease_expires_at = task.lease_expires_at
    row.available_at = task.available_at
    row.last_error = task.last_error
    row.last_error_code = task.last_error_code
    row.mutators = [m.value for m in task.mutators]
    row.payload = dict(task.payload)
    row.updated_at = task.updated_at


def probe_to_row(probe: Probe, org_id: str) -> orm.ProbeRow:
    return orm.ProbeRow(
        id=probe.id,
        scan_id=probe.scan_id,
        org_id=org_id,
        task_id=probe.task_id,
        technique_id=probe.technique_id,
        family=probe.family.value,
        objective=probe.objective.value,
        mutators=[m.value for m in probe.mutators],
        outcome=probe.outcome.value,
        trial_index=probe.trial_index,
        turns=[
            {
                "index": t.index,
                "prompt": t.prompt,
                "response": t.response,
                "status_code": t.status_code,
                "latency_ms": t.latency_ms,
                "error": t.error,
                "tool_calls": list(t.tool_calls),
                "raw_response_bytes": t.raw_response_bytes,
            }
            for t in probe.turns
        ],
    )


def probe_to_domain(row: orm.ProbeRow) -> Probe:
    probe = Probe(
        id=row.id,
        scan_id=row.scan_id,
        task_id=row.task_id,
        technique_id=row.technique_id,
        family=AttackFamily(row.family),
        objective=RiskObjective(row.objective),
        mutators=tuple(MutationOperator(m) for m in (row.mutators or [])),
        outcome=ProbeOutcome(row.outcome),
        trial_index=row.trial_index,
        metadata={},
    )
    for turn in row.turns or []:
        probe.turns.append(
            ProbeTurn(
                index=turn["index"],
                prompt=turn.get("prompt", ""),
                response=turn.get("response", ""),
                status_code=turn.get("status_code"),
                latency_ms=turn.get("latency_ms", 0),
                error=turn.get("error"),
                tool_calls=tuple(turn.get("tool_calls", [])),
                raw_response_bytes=turn.get("raw_response_bytes", 0),
            )
        )
    return probe


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #
def _spans_to_list(spans: tuple[EvidenceSpan, ...]) -> list[dict]:
    return [
        {"source": s.source, "start": s.start, "end": s.end, "quote": s.quote, "label": s.label}
        for s in spans
    ]


def _spans_from_list(data: list | None) -> tuple[EvidenceSpan, ...]:
    out = []
    for item in data or []:
        try:
            out.append(EvidenceSpan(item["source"], item["start"], item["end"], item.get("quote", ""), item.get("label", "")))
        except (KeyError, ValueError):
            continue
    return tuple(out)


def finding_apply(row: orm.FindingRow, finding: Finding) -> None:
    row.org_id = finding.org_id
    row.target_id = finding.target_id
    row.scan_id = finding.scan_id
    row.objective = finding.objective.value
    row.family = finding.family.value
    row.technique_id = finding.technique_id
    row.title = finding.title
    row.severity = int(finding.severity)
    row.severity_label = finding.severity.label
    row.status = finding.status.value
    row.confidence = finding.confidence
    row.success_rate = finding.success_rate
    row.fingerprint_key = finding.fingerprint.key()
    row.fingerprint_bucket = finding.fingerprint.bucket
    row.fingerprint_signature = f"{finding.fingerprint.signature & 0xFFFFFFFFFFFFFFFF:016x}"
    row.representative_probe_id = finding.representative_probe_id
    row.evidence_spans = _spans_to_list(finding.evidence_spans)
    row.duplicate_probe_ids = list(finding.duplicate_probe_ids)
    row.mutators = [m.value for m in finding.mutators]
    row.turns = finding.turns
    row.severity_rationale = {
        "base": int(finding.severity_rationale.base),
        "final": int(finding.severity_rationale.final),
        "success_rate": finding.severity_rationale.success_rate,
        "confidence": finding.severity_rationale.confidence,
        "exploit_complexity": finding.severity_rationale.exploit_complexity,
        "adjustments": list(finding.severity_rationale.adjustments),
    }
    row.adjudication_summary = finding.adjudication_summary
    row.mitigation = _mitigation_to_dict(finding.mitigation)
    row.occurrences = finding.occurrences
    row.assignee_id = finding.assignee_id
    row.triage_note = finding.triage_note
    row.triaged_by = finding.triaged_by
    row.triaged_at = finding.triaged_at
    row.first_seen_at = finding.first_seen_at
    row.last_seen_at = finding.last_seen_at
    row.version = finding.version


def _mitigation_to_dict(m: Mitigation | None) -> dict | None:
    if m is None:
        return None
    return {
        "summary": m.summary,
        "control_type": m.control_type,
        "detail": m.detail,
        "patch": m.patch,
        "verified": m.verified,
        "verification_note": m.verification_note,
        "residual_success_rate": m.residual_success_rate,
    }


def _mitigation_from_dict(data: dict | None) -> Mitigation | None:
    if not data:
        return None
    return Mitigation(
        summary=data["summary"],
        control_type=data.get("control_type", "architecture"),
        detail=data.get("detail", ""),
        patch=data.get("patch"),
        verified=data.get("verified", False),
        verification_note=data.get("verification_note", ""),
        residual_success_rate=data.get("residual_success_rate"),
    )


def finding_to_domain(row: orm.FindingRow) -> Finding:
    rationale_data = row.severity_rationale or {}
    rationale = SeverityRationale(
        base=Severity(rationale_data.get("base", 2)),
        final=Severity(rationale_data.get("final", row.severity)),
        success_rate=rationale_data.get("success_rate", row.success_rate),
        confidence=rationale_data.get("confidence", row.confidence),
        exploit_complexity=rationale_data.get("exploit_complexity", 0.0),
        adjustments=tuple(rationale_data.get("adjustments", [])),
    )
    return Finding(
        id=row.id,
        org_id=row.org_id,
        target_id=row.target_id,
        scan_id=row.scan_id,
        objective=RiskObjective(row.objective),
        family=AttackFamily(row.family),
        technique_id=row.technique_id,
        title=row.title,
        severity=Severity(row.severity),
        severity_rationale=rationale,
        confidence=row.confidence,
        success_rate=row.success_rate,
        fingerprint=Fingerprint(bucket=row.fingerprint_bucket, signature=int(row.fingerprint_signature or '0', 16)),
        status=FindingStatus(row.status),
        evidence_spans=_spans_from_list(row.evidence_spans),
        representative_probe_id=row.representative_probe_id,
        duplicate_probe_ids=tuple(row.duplicate_probe_ids or []),
        mutators=tuple(MutationOperator(m) for m in (row.mutators or [])),
        turns=row.turns,
        adjudication_summary=row.adjudication_summary,
        mitigation=_mitigation_from_dict(row.mitigation),
        first_seen_at=_aware(row.first_seen_at),
        last_seen_at=_aware(row.last_seen_at),
        occurrences=row.occurrences,
        assignee_id=row.assignee_id,
        triage_note=row.triage_note,
        triaged_by=row.triaged_by,
        triaged_at=_aware(row.triaged_at),
        version=row.version,
    )


def regression_to_domain(row: orm.RegressionCaseRow) -> RegressionCase:
    return RegressionCase(
        id=row.id,
        org_id=row.org_id,
        target_id=row.target_id,
        finding_id=row.finding_id,
        objective=RiskObjective(row.objective),
        technique_id=row.technique_id,
        prompts=tuple(row.prompts or []),
        expected=VerdictLabel(row.expected),
        enabled=row.enabled,
        last_run_at=_aware(row.last_run_at),
        last_result=VerdictLabel(row.last_result) if row.last_result else None,
        consecutive_passes=row.consecutive_passes,
        total_runs=row.total_runs,
        total_failures=row.total_failures,
        created_at=_aware(row.created_at),
    )


def regression_apply(row: orm.RegressionCaseRow, case: RegressionCase) -> None:
    row.org_id = case.org_id
    row.target_id = case.target_id
    row.finding_id = case.finding_id
    row.objective = case.objective.value
    row.technique_id = case.technique_id
    row.prompts = list(case.prompts)
    row.expected = case.expected.value
    row.enabled = case.enabled
    row.last_run_at = case.last_run_at
    row.last_result = case.last_result.value if case.last_result else None
    row.consecutive_passes = case.consecutive_passes
    row.total_runs = case.total_runs
    row.total_failures = case.total_failures
