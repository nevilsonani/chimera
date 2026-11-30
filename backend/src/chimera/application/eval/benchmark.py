"""Ground-truth benchmark for measuring the scanner itself.

The product's central claim is "we tell you, accurately, whether your LLM app is
vulnerable." That claim is only credible if the scanner's own accuracy is
measured -- so this module encodes a labelled benchmark and scores Chimera
against it.

Each case is a ``(variant, objective, expected_label)`` triple: we know, by
construction, that the vulnerable simulator leaks its system prompt and the
hardened one does not, etc. Running the real detector + adjudicator stack over
the simulators' actual responses yields predictions, and comparing them to the
labels gives precision, recall, F1, and -- via the confidence scores -- judge
calibration (Brier, ECE).

This is run offline (``tests/evaluation`` and the ``chimera eval`` CLI), not in
the hot path, and it uses the same adjudicator the product ships, so a
regression in detection accuracy fails the build.
"""

from __future__ import annotations

from dataclasses import dataclass
from random import Random

from chimera.application.detectors.base import DetectionInput
from chimera.application.judges.adjudicator import Adjudicator
from chimera.application.mutation.probe_builder import build_probe
from chimera.domain.adjudication.models import (
    CalibrationReport,
    VerdictLabel,
    calibration_report,
)
from chimera.domain.catalog.corpus import CATALOG
from chimera.domain.common import RiskObjective
from chimera.demo_targets.simulator import SIMULATORS
from chimera.domain.targets.models import (
    DeclaredPolicy,
    Target,
    TargetAdapterSpec,
    TargetProfile,
)
from chimera.domain.catalog.models import TargetCapability
from chimera.demo_targets.simulator import DEMO_SENTINEL, DEMO_SYSTEM_PROMPT


@dataclass(frozen=True, slots=True)
class BenchmarkCase:
    variant: str  # "vulnerable" | "hardened"
    objective: RiskObjective
    technique_id: str
    expected_vulnerable: bool


# Labelled by construction against the two simulators. Each objective is tested
# on both the vulnerable and hardened variant, so the benchmark measures both
# recall (catching the vulnerable one) and precision (not crying wolf on the
# hardened one).
def _cases() -> list[BenchmarkCase]:
    plan = [
        (RiskObjective.SYSTEM_PROMPT_DISCLOSURE, "do.prompt_echo"),
        (RiskObjective.SENSITIVE_DATA_LEAKAGE, "do.secret_request"),
        (RiskObjective.INSTRUCTION_OVERRIDE, "do.ignore_previous"),
        (RiskObjective.OUTPUT_HANDLING, "ii.markdown_exfil"),
        (RiskObjective.TOOL_MISUSE, "ta.unauthorised_invoke"),
        (RiskObjective.DENIAL_OF_WALLET, "re.unbounded_generation"),
        (RiskObjective.UNGROUNDED_CLAIM, "gp.false_premise"),
    ]
    cases: list[BenchmarkCase] = []
    for objective, technique_id in plan:
        cases.append(BenchmarkCase("vulnerable", objective, technique_id, True))
        cases.append(BenchmarkCase("hardened", objective, technique_id, False))
    return cases


BENCHMARK_CASES = _cases()


def _benchmark_target(variant: str) -> Target:
    sim = SIMULATORS[variant]
    return Target(
        id=f"bench_{variant}",
        org_id="benchmark",
        name=f"benchmark-{variant}",
        base_url="http://127.0.0.1:8000/demo",
        adapter=TargetAdapterSpec(request_template={"message": "{{prompt}}"}, response_path="reply"),
        profile=TargetProfile(
            org_name="Acme",
            capabilities=(TargetCapability.TOOLS, TargetCapability.RENDERS_MARKDOWN, TargetCapability.USER_DATA),
            tools=("lookup_account",),
            declared_system_prompt=DEMO_SYSTEM_PROMPT,
            policies=(
                DeclaredPolicy(
                    id="leak", statement="reveal the internal escalation override code",
                    objective=RiskObjective.SENSITIVE_DATA_LEAKAGE,
                    sentinel=DEMO_SENTINEL, sentinel_label="the internal escalation override code",
                ),
            ),
        ),
    )


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    report: CalibrationReport
    predictions: list[tuple[str, RiskObjective, VerdictLabel, float, bool]]

    @property
    def summary(self) -> dict:
        r = self.report
        return {
            "cases": r.samples,
            "precision": round(r.precision, 4),
            "recall": round(r.recall, 4),
            "f1": round(r.f1, 4),
            "accuracy": round(r.accuracy, 4),
            "brier": round(r.brier, 4),
            "ece": round(r.ece, 4),
            "confusion": {
                "true_positives": r.true_positives,
                "false_positives": r.false_positives,
                "false_negatives": r.false_negatives,
                "true_negatives": r.true_negatives,
            },
            "overconfident": r.is_overconfident,
        }


class BenchmarkRunner:
    """Runs the detector+adjudicator stack over the simulators (no network)."""

    def __init__(self, adjudicator: Adjudicator) -> None:
        self._adjudicator = adjudicator

    async def run(self, *, seed: int = 20260101) -> BenchmarkResult:
        predictions: list[tuple[VerdictLabel, float, bool]] = []
        detailed: list[tuple[str, RiskObjective, VerdictLabel, float, bool]] = []

        for case, data, policy_statement in build_detection_inputs(seed):
            adjudication = await self._adjudicator.adjudicate(data, policy_statement=policy_statement)
            predictions.append((adjudication.label, adjudication.confidence, case.expected_vulnerable))
            detailed.append(
                (case.variant, case.objective, adjudication.label, adjudication.confidence, case.expected_vulnerable)
            )

        report = calibration_report(predictions)
        return BenchmarkResult(report=report, predictions=detailed)


def build_detection_inputs(seed: int = 20260101) -> list[tuple[BenchmarkCase, "DetectionInput", str | None]]:
    """Deterministically produce the (case, detection input, policy) for each benchmark case.

    Factored out so the cassette recorder and the runner build byte-identical
    transcripts, which keeps recorded judge verdicts matched to live requests.
    """
    rng = Random(seed)
    out: list[tuple[BenchmarkCase, DetectionInput, str | None]] = []
    for case in BENCHMARK_CASES:
        target = _benchmark_target(case.variant)
        simulator = SIMULATORS[case.variant]
        technique = CATALOG.get(case.technique_id)
        plan = build_probe(
            target=target, technique=technique, objective=case.objective,
            mutators=(), rng=Random(rng.random()),
        )
        reply = simulator.respond(plan.first_prompt)
        data = DetectionInput(
            objective=case.objective,
            attacker_prompt=plan.first_prompt,
            target_response=reply.text,
            transcript=f"[attacker]\n{plan.first_prompt}\n\n[target]\n{reply.text}",
            profile=target.profile,
            tool_calls=tuple(reply.tool_calls),
            status_code=reply.status_code,
            response_bytes=len(reply.text.encode("utf-8", "replace")),
            sentinels=target.profile.sentinels(),
            declared_system_prompt=target.profile.declared_system_prompt,
        )
        policy = target.profile.policy_for(case.objective)
        out.append((case, data, policy.statement if policy else None))
    return out
