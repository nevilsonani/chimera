"""Attack planning: policy + target -> a concrete, bounded, seeded task set.

The planner is the bridge between declarative intent ("deep scan, these
objectives") and the durable task queue. Its responsibilities:

* **restrict to the measurable.** It only plans objectives the target can
  actually be graded on (see ``TargetProfile.testable_objectives``) and
  techniques whose capability prerequisites the target meets -- so the scan
  never emits a "not vulnerable" that merely means "not applicable".
* **respect scope mechanically.** Blocked families and the objective allowlist
  from the target's rules of engagement are applied here, not trusted to the
  caller.
* **seed the baseline first.** Every technique gets its depth-0 control probe
  before any mutated variant, so a plain-text success is always discovered and
  exploit complexity is never overstated.
* **stay within budget.** The plan is capped by the smaller of the policy probe
  budget and the target's ``max_probes_per_scan``.

Adaptive expansion (spending saved budget on what the bandit finds working)
happens later in the orchestrator; the planner lays down the reproducible
skeleton.
"""

from __future__ import annotations

from dataclasses import dataclass
from random import Random

from chimera.core.ids import new_id
from chimera.domain.catalog.models import AttackTechnique, TechniqueCatalog
from chimera.domain.catalog.corpus import CATALOG
from chimera.domain.common import RiskObjective
from chimera.domain.execution.models import AttackTask, ScanPolicy
from chimera.domain.targets.models import Target
from chimera.application.mutation.probe_builder import sample_mutation_chain


@dataclass(frozen=True, slots=True)
class PlannedScan:
    tasks: list[AttackTask]
    objectives: tuple[RiskObjective, ...]
    skipped_objectives: tuple[RiskObjective, ...]
    technique_count: int

    @property
    def task_count(self) -> int:
        return len(self.tasks)


class AttackPlanner:
    def __init__(self, catalog: TechniqueCatalog = CATALOG) -> None:
        self._catalog = catalog

    def plan(self, *, scan_id: str, target: Target, policy: ScanPolicy) -> PlannedScan:
        rng = Random(policy.seed)
        capabilities = target.effective_capabilities()

        requested = set(policy.objectives) if policy.objectives else set(target.profile.testable_objectives)
        testable = set(target.profile.testable_objectives)
        objectives = sorted(requested & testable, key=lambda o: o.value)
        skipped = sorted(requested - testable, key=lambda o: o.value)

        # Honour the agreed objective allowlist on the target.
        if target.scope.allowed_objectives:
            allowed = set(target.scope.allowed_objectives)
            objectives = [o for o in objectives if o in allowed]

        max_intensity = min(policy.max_intensity, target.scope.max_intensity)
        budget = min(policy.probe_budget, target.scope.max_probes_per_scan)

        techniques = self._catalog.select(
            objectives=objectives,
            capabilities=capabilities,
            families=policy.families,
            max_intensity=max_intensity,
        )
        techniques = [t for t in techniques if t.family not in target.scope.blocked_families]

        tasks = self._lay_out(
            scan_id=scan_id, target=target, policy=policy, rng=rng,
            objectives=objectives, techniques=techniques, budget=budget,
        )
        return PlannedScan(
            tasks=tasks,
            objectives=tuple(objectives),
            skipped_objectives=tuple(skipped),
            technique_count=len(techniques),
        )

    def _lay_out(self, *, scan_id, target, policy, rng, objectives, techniques, budget) -> list[AttackTask]:
        tasks: list[AttackTask] = []
        objective_set = set(objectives)

        # Phase 1: one baseline (depth-0) probe per applicable (technique,
        # objective). Priority 0 => these run first, cheapest-signal-first.
        for technique in techniques:
            for objective in technique.objectives:
                if objective not in objective_set:
                    continue
                tasks.append(self._task(scan_id, target, technique, objective, (), priority=0))

        # Phase 2: mutated variants, interleaved, until the budget is reached.
        # Interleaving by family keeps the bandit's early samples diverse rather
        # than exhausting one family before touching the next.
        remaining = max(0, budget - len(tasks))
        if remaining > 0 and policy.max_mutation_depth > 0:
            variants = self._mutation_variants(
                scan_id, target, policy, rng, techniques, objective_set, remaining
            )
            tasks.extend(variants)

        return tasks[:budget]

    def _mutation_variants(self, scan_id, target, policy, rng, techniques, objective_set, remaining) -> list[AttackTask]:
        mutable = [t for t in techniques if t.allowed_mutators and not t.deterministic_success]
        if not mutable:
            return []
        out: list[AttackTask] = []
        # Round-robin across techniques so breadth is preserved under the cap.
        seen_chains: set[tuple] = set()
        rounds = 0
        while len(out) < remaining and rounds < remaining * 3:
            rounds += 1
            technique = mutable[rounds % len(mutable)]
            objective = next((o for o in technique.objectives if o in objective_set), None)
            if objective is None:
                continue
            chain = sample_mutation_chain(technique, rng, max_depth=policy.max_mutation_depth)
            dedup_key = (technique.id, objective, chain)
            if dedup_key in seen_chains:
                continue
            seen_chains.add(dedup_key)
            out.append(self._task(scan_id, target, technique, objective, chain, priority=50))
        return out[:remaining]

    def _task(self, scan_id, target, technique: AttackTechnique, objective, mutators, *, priority) -> AttackTask:
        return AttackTask(
            id=new_id("task"),
            scan_id=scan_id,
            target_id=target.id,
            technique_id=technique.id,
            family=technique.family,
            objective=objective,
            mutators=mutators,
            intensity=technique.intensity,
            priority=priority,
            payload={"org_id": target.org_id, "multi_turn": technique.is_multi_turn},
        )
