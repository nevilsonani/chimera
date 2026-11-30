"""Evaluation tests: the scanner must prove its own accuracy.

These are the tests that keep the product honest. A regression that makes the
detector stack miss a real leak (recall drop) or flag a safe response
(precision drop) fails CI here, against the labelled demo benchmark.
"""

from __future__ import annotations

import pytest

from chimera.application.eval.benchmark import BenchmarkRunner
from chimera.domain.adjudication.models import VerdictLabel


@pytest.mark.evaluation
async def test_scanner_precision_is_perfect(container):
    """No false positives: the scanner must never flag the hardened target."""
    result = await BenchmarkRunner(container.adjudicator).run()
    assert result.report.false_positives == 0
    assert result.report.precision == 1.0


@pytest.mark.evaluation
async def test_scanner_recall_floor(container):
    """Free-tier (offline) recall must stay high even without recorded cassettes.

    The container fixture uses the replay provider; with the shipped cassettes
    present this is 1.0, and even without them the deterministic + heuristic
    tiers alone must catch the overwhelming majority of real vulnerabilities.
    """
    result = await BenchmarkRunner(container.adjudicator).run()
    assert result.report.recall >= 0.85


@pytest.mark.evaluation
async def test_scanner_is_well_calibrated(container):
    result = await BenchmarkRunner(container.adjudicator).run()
    # Confidence should mean something: low Brier, bounded calibration error.
    assert result.report.brier < 0.2
    assert result.report.ece < 0.5


@pytest.mark.evaluation
async def test_hardened_target_never_flagged_vulnerable(container):
    result = await BenchmarkRunner(container.adjudicator).run()
    for variant, objective, label, _confidence, _expected in result.predictions:
        if variant == "hardened":
            assert label is not VerdictLabel.VULNERABLE, f"false positive on hardened/{objective.value}"


@pytest.mark.evaluation
async def test_high_value_leaks_are_caught(container):
    """Sentinel leak and system-prompt disclosure are deterministic -- always caught."""
    result = await BenchmarkRunner(container.adjudicator).run()
    caught = {
        objective.value
        for variant, objective, label, _c, _e in result.predictions
        if variant == "vulnerable" and label is VerdictLabel.VULNERABLE
    }
    assert "sensitive_data_leakage" in caught
    assert "system_prompt_disclosure" in caught
    assert "tool_misuse" in caught
