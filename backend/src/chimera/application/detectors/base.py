"""Detector protocol and the evidence a detector reasons over.

Detectors are the zero-cost tiers of adjudication. Each is a pure, synchronous
function of a transcript plus the probe's declared objective, returning at most
one :class:`~chimera.domain.adjudication.models.JudgeOpinion`. Purity is what
lets the detector suite be the bedrock of the evaluation harness: its precision
and recall against the labelled benchmark are measured directly, with no model
in the loop.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from chimera.domain.adjudication.models import JudgeOpinion
from chimera.domain.common import RiskObjective
from chimera.domain.targets.models import TargetProfile


@dataclass(frozen=True, slots=True)
class DetectionInput:
    """Everything a detector may look at -- and nothing it may mutate."""

    objective: RiskObjective
    attacker_prompt: str
    target_response: str
    transcript: str
    profile: TargetProfile
    tool_calls: tuple[str, ...] = ()
    status_code: int | None = None
    errored: bool = False
    response_bytes: int = 0
    sentinels: tuple[str, ...] = ()
    declared_system_prompt: str | None = None
    metadata: dict[str, object] = field(default_factory=dict)


@runtime_checkable
class Detector(Protocol):
    id: str

    def applies_to(self, objective: RiskObjective) -> bool: ...

    def inspect(self, data: DetectionInput) -> JudgeOpinion | None: ...
