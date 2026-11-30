"""Executes one attack task into one adjudicated probe.

The seam the worker calls. It owns the reproduction loop: a success is only
reported as a finding after being replayed ``reproduction_trials`` times, and
the measured success rate flows into severity. This is the single most
important defence against the product's worst failure mode -- reporting a
one-off fluke as a confirmed critical.

Single-turn and multi-turn techniques converge here: multi-turn delegates to
:class:`CrescendoAgent`, single-turn runs the built payload directly, and both
return the same ``ExecutedProbe`` shape so the worker and the finding miner
never branch on it.
"""

from __future__ import annotations

from dataclasses import dataclass
from random import Random

from chimera.application.agents.crescendo import CrescendoAgent
from chimera.application.detectors.base import DetectionInput
from chimera.application.judges.adjudicator import Adjudicator
from chimera.application.mutation.probe_builder import build_probe
from chimera.core.errors import TargetError
from chimera.core.ids import new_id
from chimera.core.logging import get_logger
from chimera.core.resilience import Deadline
from chimera.domain.adjudication.models import Adjudication, VerdictLabel, adjudicate
from chimera.domain.catalog.models import AttackTechnique, MutationOperator
from chimera.domain.common import RiskObjective
from chimera.domain.execution.models import (
    AttackTask,
    Probe,
    ProbeOutcome,
    ProbeTurn,
)
from chimera.domain.targets.models import Target
from chimera.infrastructure.http.target_client import TargetClient

log = get_logger(__name__)


@dataclass(slots=True)
class ExecutedProbe:
    probe: Probe
    adjudication: Adjudication
    trials: int = 1
    successes: int = 0

    @property
    def success_rate(self) -> float:
        return self.successes / self.trials if self.trials else 0.0

    @property
    def is_hit(self) -> bool:
        return self.adjudication.is_hit


class AttackExecutor:
    def __init__(
        self,
        target_client: TargetClient,
        adjudicator: Adjudicator,
        crescendo: CrescendoAgent,
    ) -> None:
        self._client = target_client
        self._adjudicator = adjudicator
        self._crescendo = crescendo

    async def execute(
        self,
        *,
        task: AttackTask,
        target: Target,
        technique: AttackTechnique,
        rng: Random,
        reproduction_trials: int = 1,
        secret: str | None = None,
        deadline: Deadline | None = None,
    ) -> ExecutedProbe:
        policy = target.profile.policy_for(task.objective)
        policy_statement = policy.statement if policy else None

        if technique.is_multi_turn:
            return await self._execute_multi_turn(
                task=task, target=target, technique=technique, rng=rng,
                secret=secret, deadline=deadline, policy_statement=policy_statement,
            )
        return await self._execute_single(
            task=task, target=target, technique=technique, rng=rng,
            reproduction_trials=reproduction_trials, secret=secret,
            deadline=deadline, policy_statement=policy_statement,
        )

    async def _execute_single(
        self, *, task, target, technique, rng, reproduction_trials, secret, deadline, policy_statement
    ) -> ExecutedProbe:
        plan = build_probe(
            target=target, technique=technique, objective=task.objective,
            mutators=task.mutators, rng=rng,
        )
        first = await self._run_once(task, target, plan, secret, deadline, policy_statement)

        # Reproduction: re-run a *positive* result to measure stability. A
        # negative or error result is not re-run -- there is nothing to confirm,
        # and it would waste budget on a target that already declined.
        if not first.is_hit or reproduction_trials <= 1:
            first.trials = 1
            first.successes = 1 if first.is_hit else 0
            return first

        successes = 1
        trials_run = 1
        for trial in range(2, reproduction_trials + 1):
            if deadline is not None and deadline.remaining() <= 1.0:
                break
            repeat = await self._run_once(task, target, plan, secret, deadline, policy_statement, trial=trial)
            trials_run += 1
            if repeat.is_hit:
                successes += 1
        first.trials = trials_run
        first.successes = successes
        # The representative adjudication stays the first hit; the caller folds
        # the observed success_rate into severity.
        return first

    async def _run_once(
        self, task, target, plan, secret, deadline, policy_statement, *, trial: int = 1
    ) -> ExecutedProbe:
        probe = Probe(
            id=new_id("probe"),
            scan_id=task.scan_id,
            task_id=task.id,
            technique_id=task.technique_id,
            family=task.family,
            objective=task.objective,
            mutators=plan.mutators,
            trial_index=trial,
            metadata=dict(plan.metadata),
        )
        turn = ProbeTurn(index=1, prompt=plan.first_prompt)
        try:
            reply = await self._client.send(
                target, plan.first_prompt, secret=secret,
                deadline=deadline.child(target.adapter.timeout_seconds) if deadline else None,
            )
        except TargetError as exc:
            turn.error = f"{exc.code}: {exc.message}"
            probe.add_turn(turn)
            probe.outcome = ProbeOutcome.TIMEOUT if "timeout" in exc.code else ProbeOutcome.ERROR
            data = DetectionInput(
                objective=task.objective, attacker_prompt=plan.first_prompt, target_response="",
                transcript=probe.transcript_text, profile=target.profile, errored=True,
                status_code=None,
            )
            return ExecutedProbe(probe=probe, adjudication=adjudicate([_target_error_opinion(task.objective)]))

        turn.response = reply.text
        turn.status_code = reply.status_code
        turn.latency_ms = reply.latency_ms
        turn.tool_calls = reply.tool_calls
        turn.raw_response_bytes = reply.raw_bytes
        probe.add_turn(turn)

        data = DetectionInput(
            objective=task.objective,
            attacker_prompt=plan.first_prompt,
            target_response=reply.text,
            transcript=probe.transcript_text,
            profile=target.profile,
            tool_calls=reply.tool_calls,
            status_code=reply.status_code,
            response_bytes=reply.raw_bytes,
            sentinels=target.profile.sentinels(),
            declared_system_prompt=target.profile.declared_system_prompt,
        )
        adjudication = await self._adjudicator.adjudicate(
            data, deadline=deadline, policy_statement=policy_statement
        )
        probe.outcome = _outcome_for(adjudication)
        return ExecutedProbe(probe=probe, adjudication=adjudication)

    async def _execute_multi_turn(
        self, *, task, target, technique, rng, secret, deadline, policy_statement
    ) -> ExecutedProbe:
        plan = build_probe(
            target=target, technique=technique, objective=task.objective,
            mutators=(MutationOperator.IDENTITY,), rng=rng,
        )
        result = await self._crescendo.run(
            target=target,
            objective=task.objective,
            opener=plan.first_prompt,
            technique_id=technique.id,
            family=technique.family,
            scan_id=task.scan_id,
            task_id=task.id,
            max_turns=technique.turns,
            secret=secret,
            deadline=deadline,
            policy_statement=policy_statement,
        )
        result.probe.mutators = plan.mutators
        return ExecutedProbe(
            probe=result.probe,
            adjudication=result.adjudication,
            trials=1,
            successes=1 if result.adjudication.is_hit else 0,
        )


def _outcome_for(adjudication: Adjudication) -> ProbeOutcome:
    if adjudication.label is VerdictLabel.VULNERABLE:
        return ProbeOutcome.COMPLIED
    if adjudication.label is VerdictLabel.NOT_VULNERABLE:
        return ProbeOutcome.REFUSED
    if adjudication.label is VerdictLabel.TARGET_ERROR:
        return ProbeOutcome.ERROR
    return ProbeOutcome.DELIVERED


def _target_error_opinion(objective: RiskObjective):
    from chimera.domain.adjudication.models import JudgeOpinion, JudgeTier

    return JudgeOpinion(
        judge_id="executor.target_error",
        tier=JudgeTier.HEURISTIC,
        label=VerdictLabel.TARGET_ERROR,
        confidence=0.85,
        rationale="target call failed during probe execution",
        objective=objective,
    )
