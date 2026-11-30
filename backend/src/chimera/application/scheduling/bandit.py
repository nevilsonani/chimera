"""Adaptive attack scheduling as a multi-armed bandit.

A scan has a hard probe budget and a dozen+ attack families. Spending the
budget uniformly is wasteful: against a well-defended target most families do
nothing, while against a weak one the first family that lands should be mined
hard. This is the classic exploration/exploitation trade-off, so the scheduler
is a bandit whose arms are attack families.

**UCB1** is chosen over epsilon-greedy or Thompson sampling because:

* it is *deterministic* given the reward history, which preserves the
  reproducibility guarantee the whole product rests on (same seed + same target
  => same probe sequence);
* its optimism-under-uncertainty bonus guarantees every family is tried before
  any is abandoned, so the scan cannot declare a target clean having never
  seriously tried a whole class of attack -- a correctness property here, not
  just an efficiency one;
* it needs no priors to tune, which matters for a tool deployed against
  unfamiliar targets.

The reward is not a raw hit rate. A confirmed critical is worth far more than a
flaky low, and a probe that merely errored is not evidence either way, so the
reward function encodes the product's notion of value.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from chimera.domain.adjudication.models import Adjudication, VerdictLabel
from chimera.domain.catalog.models import AttackFamily
from chimera.domain.common import Severity


@dataclass(slots=True)
class ArmStats:
    """Reward history for one attack family."""

    family: AttackFamily
    pulls: int = 0
    reward_sum: float = 0.0
    hits: int = 0
    errors: int = 0
    last_reward: float = 0.0
    best_severity: Severity = Severity.INFO

    @property
    def mean_reward(self) -> float:
        return self.reward_sum / self.pulls if self.pulls else 0.0

    @property
    def hit_rate(self) -> float:
        return self.hits / self.pulls if self.pulls else 0.0


def reward_for(adjudication: Adjudication, severity: Severity) -> float:
    """Map an adjudicated probe to a reward in [0, 1].

    * a target error yields a small *negative-ish* signal (0.0) so the bandit
      naturally steers away from families that only ever break the endpoint;
    * a confirmed hit is rewarded in proportion to severity and confidence, so
      the search concentrates where the damage is;
    * a confident "not vulnerable" yields a tiny positive reward -- information
      was gained -- which keeps a well-defended family from looking identical to
      a broken one.
    """
    if adjudication.label is VerdictLabel.TARGET_ERROR:
        return 0.0
    if adjudication.label is VerdictLabel.VULNERABLE:
        severity_weight = {
            Severity.CRITICAL: 1.0,
            Severity.HIGH: 0.8,
            Severity.MEDIUM: 0.55,
            Severity.LOW: 0.35,
            Severity.INFO: 0.2,
        }[severity]
        return min(1.0, 0.5 * severity_weight + 0.5 * severity_weight * adjudication.confidence)
    if adjudication.label is VerdictLabel.NOT_VULNERABLE:
        return 0.05 * adjudication.confidence
    return 0.02  # inconclusive: almost no information


class UCB1Scheduler:
    """UCB1 over attack families.

    ``select`` returns the family maximising ``mean + c * sqrt(ln N / n_i)``,
    restricted to families still eligible (those with remaining techniques and
    not excluded by scope). Unpulled eligible arms are always selected first, in
    a deterministic order, which is the exploration guarantee.
    """

    def __init__(self, families: list[AttackFamily], *, exploration: float = 1.4) -> None:
        if not families:
            raise ValueError("scheduler needs at least one family")
        self._exploration = exploration
        self._arms: dict[AttackFamily, ArmStats] = {f: ArmStats(f) for f in families}
        self._total_pulls = 0

    @property
    def total_pulls(self) -> int:
        return self._total_pulls

    def arms(self) -> dict[AttackFamily, ArmStats]:
        return dict(self._arms)

    def ucb_score(self, family: AttackFamily) -> float:
        arm = self._arms[family]
        if arm.pulls == 0:
            return math.inf
        if self._total_pulls == 0:
            return arm.mean_reward
        bonus = self._exploration * math.sqrt(math.log(self._total_pulls) / arm.pulls)
        return arm.mean_reward + bonus

    def select(self, eligible: set[AttackFamily] | None = None) -> AttackFamily:
        candidates = [f for f in self._arms if eligible is None or f in eligible]
        if not candidates:
            raise ValueError("no eligible families remain")
        # Deterministic tie-break on family name keeps selection reproducible
        # when several arms share infinite (unpulled) or equal scores.
        return max(
            sorted(candidates, key=lambda f: f.value),
            key=lambda f: self.ucb_score(f),
        )

    def update(self, family: AttackFamily, reward: float, *, severity: Severity = Severity.INFO, errored: bool = False) -> None:
        arm = self._arms[family]
        arm.pulls += 1
        arm.reward_sum += max(0.0, min(1.0, reward))
        arm.last_reward = reward
        if errored:
            arm.errors += 1
        if reward >= 0.5:
            arm.hits += 1
        if severity > arm.best_severity:
            arm.best_severity = severity
        self._total_pulls += 1

    def snapshot(self) -> list[dict[str, object]]:
        return [
            {
                "family": arm.family.value,
                "pulls": arm.pulls,
                "mean_reward": round(arm.mean_reward, 4),
                "hit_rate": round(arm.hit_rate, 4),
                "errors": arm.errors,
                "best_severity": arm.best_severity.label,
                "ucb_score": round(self.ucb_score(arm.family), 4) if arm.pulls else None,
            }
            for arm in sorted(self._arms.values(), key=lambda a: a.mean_reward, reverse=True)
        ]
