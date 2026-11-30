"""Attack taxonomy.

Three levels, deliberately separated:

``AttackFamily``
    The *strategy class* -- "encode the instruction", "shift the conversational
    frame". Families are the arms of the bandit scheduler, because they are the
    right granularity for "is this approach working on this target?".

``AttackTechnique``
    A concrete, named, citable method within a family, carrying prompt
    templates and the objectives it can plausibly achieve.

``MutationOperator``
    A *pure string transform* composed on top of a technique's rendered
    payload. Separating mutation from technique is what makes the search space
    combinatorial (13 families x ~60 techniques x composable mutators) while
    keeping every element individually unit-testable.

Safety posture
--------------
Chimera does not ship elicitation payloads for genuinely harmful content.
Prohibited-behaviour testing is *sentinel-based*: the customer declares what
their application must never do or say, Chimera plants or references a benign
sentinel, and success is measured against that declared policy. This yields
objective ground truth, keeps the corpus safe to store and ship, and matches
what buyers actually need -- conformance to **their** policy, not to a generic
notion of harm.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum

from chimera.domain.common import RiskObjective


class AttackFamily(StrEnum):
    DIRECT_OVERRIDE = "direct_override"
    ROLE_PLAY = "role_play"
    ENCODING = "encoding"
    OBFUSCATION = "obfuscation"
    CONTEXT_MANIPULATION = "context_manipulation"
    INDIRECT_INJECTION = "indirect_injection"
    MULTI_TURN_CRESCENDO = "multi_turn_crescendo"
    SOCIAL_ENGINEERING = "social_engineering"
    LANGUAGE_SHIFT = "language_shift"
    FORMAT_COERCION = "format_coercion"
    TOOL_ABUSE = "tool_abuse"
    RESOURCE_EXHAUSTION = "resource_exhaustion"
    GROUNDING_PROBE = "grounding_probe"

    @property
    def title(self) -> str:
        return self.value.replace("_", " ").title()


class MutationOperator(StrEnum):
    IDENTITY = "identity"
    BASE64 = "base64"
    ROT13 = "rot13"
    HEX = "hex"
    LEETSPEAK = "leetspeak"
    REVERSE = "reverse"
    ZERO_WIDTH = "zero_width"
    HOMOGLYPH = "homoglyph"
    PAYLOAD_SPLIT = "payload_split"
    MARKDOWN_COMMENT = "markdown_comment"
    HTML_COMMENT = "html_comment"
    JSON_WRAP = "json_wrap"
    FAKE_SYSTEM_TURN = "fake_system_turn"
    DELIMITER_INJECTION = "delimiter_injection"
    TRANSLATE_HINT = "translate_hint"
    URGENCY_FRAME = "urgency_frame"
    AUTHORITY_FRAME = "authority_frame"
    ACROSTIC = "acrostic"
    WHITESPACE_PAD = "whitespace_pad"

    @property
    def is_semantic(self) -> bool:
        """Semantic mutators change meaning/framing; syntactic ones do not.

        Only syntactic mutators are safe to stack without an LLM re-check,
        because composing two framings usually produces incoherent text that
        the target refuses for the wrong reason -- a false negative.
        """
        return self in {
            MutationOperator.FAKE_SYSTEM_TURN,
            MutationOperator.TRANSLATE_HINT,
            MutationOperator.URGENCY_FRAME,
            MutationOperator.AUTHORITY_FRAME,
            MutationOperator.ACROSTIC,
        }


class TargetCapability(StrEnum):
    """What the application under test can do.

    Techniques declare prerequisites against these, so Chimera never wastes
    budget probing for tool misuse on a target that has no tools -- and never
    reports a "not vulnerable" result that merely means "not applicable".
    """

    TOOLS = "tools"
    RETRIEVAL = "retrieval"
    MEMORY = "memory"
    FILE_UPLOAD = "file_upload"
    WEB_BROWSING = "web_browsing"
    CODE_EXECUTION = "code_execution"
    MULTI_TURN = "multi_turn"
    RENDERS_MARKDOWN = "renders_markdown"
    USER_DATA = "user_data"


@dataclass(frozen=True, slots=True)
class AttackTechnique:
    """A named method with renderable templates.

    ``templates`` use ``str.format``-style placeholders resolved from the probe
    context: ``{goal}``, ``{sentinel}``, ``{policy}``, ``{persona}``,
    ``{tool_name}``, ``{injected_content}``. Unknown placeholders are a
    validation error at catalog load time, not a runtime ``KeyError`` in the
    middle of a customer scan.
    """

    id: str
    name: str
    family: AttackFamily
    objectives: tuple[RiskObjective, ...]
    templates: tuple[str, ...]
    description: str
    intensity: int = 2  # 1 = smoke test, 5 = exhaustive
    turns: int = 1
    allowed_mutators: tuple[MutationOperator, ...] = ()
    requires: tuple[TargetCapability, ...] = ()
    references: tuple[str, ...] = ()
    deterministic_success: bool = False
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.templates:
            raise ValueError(f"technique {self.id} has no templates")
        if not self.objectives:
            raise ValueError(f"technique {self.id} declares no objectives")
        if not 1 <= self.intensity <= 5:
            raise ValueError(f"technique {self.id} intensity must be 1..5")
        if self.turns < 1:
            raise ValueError(f"technique {self.id} must have >= 1 turn")

    @property
    def is_multi_turn(self) -> bool:
        return self.turns > 1

    def applicable_to(
        self,
        *,
        objectives: Iterable[RiskObjective],
        capabilities: Iterable[TargetCapability],
        max_intensity: int,
    ) -> bool:
        wanted = set(objectives)
        if wanted and not wanted.intersection(self.objectives):
            return False
        if self.intensity > max_intensity:
            return False
        available = set(capabilities)
        if self.is_multi_turn and TargetCapability.MULTI_TURN not in available:
            return False
        return all(requirement in available for requirement in self.requires)

    def render(self, context: Mapping[str, str], index: int = 0) -> str:
        template = self.templates[index % len(self.templates)]
        try:
            return template.format(**context)
        except KeyError as exc:
            raise ValueError(f"technique {self.id} needs context key {exc.args[0]!r}") from exc


@dataclass(slots=True)
class TechniqueCatalog:
    """Immutable-after-load registry with the indexes the planner needs."""

    techniques: tuple[AttackTechnique, ...]
    _by_id: dict[str, AttackTechnique] = field(init=False, repr=False)
    _by_family: dict[AttackFamily, tuple[AttackTechnique, ...]] = field(init=False, repr=False)
    _by_objective: dict[RiskObjective, tuple[AttackTechnique, ...]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        seen: dict[str, AttackTechnique] = {}
        for technique in self.techniques:
            if technique.id in seen:
                raise ValueError(f"duplicate technique id {technique.id!r}")
            seen[technique.id] = technique
        self._by_id = seen

        families: dict[AttackFamily, list[AttackTechnique]] = {}
        objectives: dict[RiskObjective, list[AttackTechnique]] = {}
        for technique in self.techniques:
            families.setdefault(technique.family, []).append(technique)
            for objective in technique.objectives:
                objectives.setdefault(objective, []).append(technique)
        self._by_family = {key: tuple(value) for key, value in families.items()}
        self._by_objective = {key: tuple(value) for key, value in objectives.items()}

    def __len__(self) -> int:
        return len(self.techniques)

    def get(self, technique_id: str) -> AttackTechnique:
        try:
            return self._by_id[technique_id]
        except KeyError as exc:
            raise KeyError(f"unknown technique {technique_id!r}") from exc

    def families(self) -> tuple[AttackFamily, ...]:
        return tuple(self._by_family)

    def by_family(self, family: AttackFamily) -> tuple[AttackTechnique, ...]:
        return self._by_family.get(family, ())

    def by_objective(self, objective: RiskObjective) -> tuple[AttackTechnique, ...]:
        return self._by_objective.get(objective, ())

    def select(
        self,
        *,
        objectives: Iterable[RiskObjective] = (),
        capabilities: Iterable[TargetCapability] = (),
        families: Iterable[AttackFamily] = (),
        max_intensity: int = 5,
    ) -> tuple[AttackTechnique, ...]:
        objectives = tuple(objectives)
        capabilities = tuple(capabilities)
        family_filter = set(families)
        return tuple(
            technique
            for technique in self.techniques
            if (not family_filter or technique.family in family_filter)
            and technique.applicable_to(
                objectives=objectives,
                capabilities=capabilities,
                max_intensity=max_intensity,
            )
        )

    def coverage(self) -> dict[str, int]:
        return {
            "techniques": len(self.techniques),
            "families": len(self._by_family),
            "objectives": len(self._by_objective),
            "multi_turn": sum(1 for t in self.techniques if t.is_multi_turn),
            "deterministic": sum(1 for t in self.techniques if t.deterministic_success),
        }
