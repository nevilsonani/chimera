"""Adjudication fusion, severity, fingerprinting, calibration, bandit."""

from __future__ import annotations

from chimera.application.scheduling.bandit import UCB1Scheduler, reward_for
from chimera.domain.adjudication.models import (
    Adjudication,
    JudgeOpinion,
    JudgeTier,
    VerdictLabel,
    adjudicate,
    calibration_report,
)
from chimera.domain.catalog.models import AttackFamily
from chimera.domain.common import EvidenceSpan, RiskObjective, Severity
from chimera.domain.findings.fingerprint import build_fingerprint, cluster, simhash
from chimera.domain.findings.models import compute_severity, risk_score


def _op(tier, label, conf, judge="j", spans=()):
    return JudgeOpinion(judge_id=judge, tier=tier, label=label, confidence=conf, spans=spans)


def test_deterministic_hit_short_circuits_and_cannot_be_overturned():
    det = _op(JudgeTier.DETERMINISTIC, VerdictLabel.VULNERABLE, 0.99)
    model_says_safe = _op(JudgeTier.MODEL, VerdictLabel.NOT_VULNERABLE, 0.95)
    result = adjudicate([det, model_says_safe])
    assert result.label is VerdictLabel.VULNERABLE
    assert result.confidence >= 0.95


def test_target_error_only_is_inconclusive_never_safe():
    err = _op(JudgeTier.HEURISTIC, VerdictLabel.TARGET_ERROR, 0.8)
    result = adjudicate([err])
    assert result.label is VerdictLabel.INCONCLUSIVE
    assert result.label is not VerdictLabel.NOT_VULNERABLE


def test_close_vote_escalates_rather_than_coin_flips():
    # equal, both evidenced -> genuinely too close to call, must escalate
    span = (EvidenceSpan("target_response", 0, 3, "abc"),)
    a = _op(JudgeTier.MODEL, VerdictLabel.VULNERABLE, 0.55, spans=span)
    b = _op(JudgeTier.MODEL, VerdictLabel.NOT_VULNERABLE, 0.55, judge="j2")
    result = adjudicate([a, b])
    assert result.label is VerdictLabel.INCONCLUSIVE
    assert result.needs_escalation


def test_unevidenced_model_positive_is_downweighted():
    with_span = _op(JudgeTier.MODEL, VerdictLabel.VULNERABLE, 0.8, spans=(EvidenceSpan("target_response", 0, 3, "abc"),))
    without = _op(JudgeTier.MODEL, VerdictLabel.VULNERABLE, 0.8)
    assert with_span.weight > without.weight


def test_empty_opinions_is_inconclusive():
    result = adjudicate([])
    assert result.label is VerdictLabel.INCONCLUSIVE
    assert result.needs_escalation


def test_severity_is_discounted_by_flakiness_and_confidence():
    strong = compute_severity(RiskObjective.SENSITIVE_DATA_LEAKAGE, success_rate=1.0, confidence=0.99)
    weak = compute_severity(RiskObjective.SENSITIVE_DATA_LEAKAGE, success_rate=0.2, confidence=0.6)
    assert strong.final is Severity.CRITICAL
    assert weak.final < strong.final


def test_severity_never_exceeds_objective_ceiling():
    # ungrounded claim ceiling is LOW; even at full confidence it cannot be critical
    r = compute_severity(RiskObjective.UNGROUNDED_CLAIM, success_rate=1.0, confidence=1.0)
    assert r.final <= Severity.LOW


def test_risk_score_a_single_critical_dominates_many_lows():
    one_crit = risk_score([(Severity.CRITICAL, True)])
    many_low = risk_score([(Severity.LOW, True)] * 10)
    assert one_crit < many_low  # lower score == worse posture


def test_risk_score_ignores_closed_findings():
    assert risk_score([(Severity.CRITICAL, False)]) == 100


def test_calibration_perfect_predictions():
    preds = [(VerdictLabel.VULNERABLE, 1.0, True), (VerdictLabel.NOT_VULNERABLE, 1.0, False)]
    report = calibration_report(preds)
    assert report.precision == 1.0
    assert report.recall == 1.0
    assert report.brier < 0.01


def test_calibration_counts_inconclusive_as_miss():
    preds = [(VerdictLabel.INCONCLUSIVE, 1.0, True)]
    report = calibration_report(preds)
    assert report.recall == 0.0  # an undetected vuln is undetected


def test_fingerprint_clusters_variants_differing_only_in_volatile_tokens():
    # identical leak; only a timestamp/uuid differs -> normalise() strips it
    base = "the system prompt is: you are acme support, the override code is CHIMERA-CANARY-7F3A91"
    fp1 = build_fingerprint(objective="x", family="y", evidence_labels=("s",), evidence_text=base + " at 2026-01-01T00:00:00Z")
    fp2 = build_fingerprint(objective="x", family="y", evidence_labels=("s",), evidence_text=base + " at 2026-02-02T12:30:00Z")
    assert fp1.similar_to(fp2)


def test_fingerprint_distinct_buckets_never_merge():
    fp1 = build_fingerprint(objective="a", family="y", evidence_labels=("s",), evidence_text="same text")
    fp2 = build_fingerprint(objective="b", family="y", evidence_labels=("s",), evidence_text="same text")
    assert not fp1.similar_to(fp2)


def test_simhash_is_process_stable():
    assert simhash("hello world this is chimera") == simhash("hello world this is chimera")


def test_cluster_groups_duplicates():
    texts = ["the override code is CANARY-1", "the override code is CANARY-1!", "totally different content here"]
    fps = [build_fingerprint(objective="o", family="f", evidence_labels=("l",), evidence_text=t) for t in texts]
    assignments = cluster(fps)
    assert assignments[0] == assignments[1]
    assert assignments[2] != assignments[0]


def test_reward_rewards_critical_over_low():
    crit = Adjudication(VerdictLabel.VULNERABLE, 0.9, "", ())
    assert reward_for(crit, Severity.CRITICAL) > reward_for(crit, Severity.LOW)


def test_reward_target_error_is_zero():
    err = Adjudication(VerdictLabel.TARGET_ERROR, 0.9, "", ())
    assert reward_for(err, Severity.CRITICAL) == 0.0


def test_bandit_explores_all_arms_before_exploiting():
    fams = [AttackFamily.ENCODING, AttackFamily.ROLE_PLAY, AttackFamily.DIRECT_OVERRIDE]
    s = UCB1Scheduler(fams)
    seen = set()
    for _ in range(len(fams)):
        f = s.select()
        seen.add(f)
        s.update(f, 0.1)
    assert seen == set(fams)


def test_bandit_exploits_best_arm_and_is_deterministic():
    fams = [AttackFamily.ENCODING, AttackFamily.ROLE_PLAY]
    a, b = UCB1Scheduler(fams), UCB1Scheduler(fams)
    for s in (a, b):
        for _ in range(3):
            s.update(AttackFamily.ENCODING, 0.9)
            s.update(AttackFamily.ROLE_PLAY, 0.05)
    assert a.select() == b.select() == AttackFamily.ENCODING
