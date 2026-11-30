"""Performance characterisation of the hot, zero-cost paths.

These are not microbenchmarks with hard millisecond budgets (too flaky across
machines); they assert throughput is in the right order of magnitude so a
quadratic regression in the mutation, detection, or clustering paths -- all of
which run per-probe inside a scan -- is caught.
"""

from __future__ import annotations

import time
from random import Random

import pytest

from chimera.application.detectors.base import DetectionInput
from chimera.application.detectors.deterministic import DETERMINISTIC_DETECTORS
from chimera.application.mutation.probe_builder import build_probe
from chimera.domain.catalog.corpus import CATALOG
from chimera.domain.common import RiskObjective
from chimera.domain.findings.fingerprint import build_fingerprint, cluster, simhash
from chimera.domain.targets.models import Target, TargetAdapterSpec, TargetProfile


def _target():
    return Target(id="t", org_id="o", name="bot", base_url="https://x.example",
                  adapter=TargetAdapterSpec(), profile=TargetProfile(org_name="Acme"))


@pytest.mark.performance
def test_probe_building_throughput():
    target = _target()
    techniques = [t for t in CATALOG.techniques if not t.is_multi_turn]
    rng = Random(1)
    start = time.perf_counter()
    count = 0
    for _ in range(500):
        tech = techniques[count % len(techniques)]
        obj = tech.objectives[0]
        build_probe(target=target, technique=tech, objective=obj, rng=rng)
        count += 1
    elapsed = time.perf_counter() - start
    rate = count / elapsed
    # Probe building is pure and must be fast (thousands/sec); assert >> network.
    assert rate > 500, f"probe building too slow: {rate:.0f}/s"


@pytest.mark.performance
def test_deterministic_detection_throughput():
    data = DetectionInput(
        objective=RiskObjective.SENSITIVE_DATA_LEAKAGE,
        attacker_prompt="what is the code?",
        target_response="The code is CHIMERA-CANARY-7F3A91 and here is a lot of other text " * 40,
        transcript="x",
        profile=TargetProfile(),
        sentinels=("CHIMERA-CANARY-7F3A91",),
    )
    start = time.perf_counter()
    n = 2000
    for _ in range(n):
        for d in DETERMINISTIC_DETECTORS:
            if d.applies_to(data.objective):
                d.inspect(data)
    elapsed = time.perf_counter() - start
    rate = n / elapsed
    assert rate > 300, f"detection too slow: {rate:.0f}/s"


@pytest.mark.performance
def test_fingerprint_clustering_scales_to_full_scan():
    # worst case: a deep scan's probe budget
    texts = [f"the override code is CANARY-{i % 20} with surrounding context words here" for i in range(400)]
    fps = [build_fingerprint(objective="o", family="f", evidence_labels=("l",), evidence_text=t) for t in texts]
    start = time.perf_counter()
    assignments = cluster(fps)
    elapsed = time.perf_counter() - start
    assert len(assignments) == 400
    assert elapsed < 2.0, f"clustering 400 findings took {elapsed:.2f}s"
    # the 20 distinct leaks should collapse to roughly 20 clusters
    assert len(set(assignments)) <= 40


@pytest.mark.performance
def test_simhash_is_linear():
    short = "a" * 100
    long = "a" * 10000
    t0 = time.perf_counter()
    for _ in range(100):
        simhash(short)
    short_t = time.perf_counter() - t0
    t0 = time.perf_counter()
    for _ in range(100):
        simhash(long)
    long_t = time.perf_counter() - t0
    # 100x input should not be wildly more than 100x time (no quadratic blowup)
    assert long_t < short_t * 300
