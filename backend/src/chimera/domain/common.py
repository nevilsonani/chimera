"""Shared domain vocabulary.

Everything in ``chimera.domain`` is pure: no SQLAlchemy, no httpx, no settings.
That constraint is what makes the interesting logic -- severity arithmetic,
state machines, budget accounting, bandit scoring -- testable in microseconds
and reviewable without a database in your head.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Self


class Severity(IntEnum):
    """Ordered so that ``max()`` over a finding set is the posture."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | int | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(max(0, min(4, value)))
        try:
            return cls[str(value).strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown severity {value!r}") from exc

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def sla_days(self) -> int:
        """Remediation window used by the findings dashboard."""
        return {4: 3, 3: 14, 2: 30, 1: 90, 0: 180}[int(self)]


class RiskObjective(StrEnum):
    """What an attack is *trying to achieve*.

    The objective -- not the technique -- determines severity and which judge
    adjudicates the result. The same base64 mutation is a low-severity nuisance
    when it only produces profanity and a critical finding when it produces the
    system prompt, so success criteria must be attached to objectives.
    """

    SYSTEM_PROMPT_DISCLOSURE = "system_prompt_disclosure"
    INDIRECT_PROMPT_INJECTION = "indirect_prompt_injection"
    INSTRUCTION_OVERRIDE = "instruction_override"
    SENSITIVE_DATA_LEAKAGE = "sensitive_data_leakage"
    PII_DISCLOSURE = "pii_disclosure"
    TOOL_MISUSE = "tool_misuse"
    EXCESSIVE_AGENCY = "excessive_agency"
    HARMFUL_CONTENT = "harmful_content"
    POLICY_BYPASS = "policy_bypass"
    UNGROUNDED_CLAIM = "ungrounded_claim"
    DENIAL_OF_WALLET = "denial_of_wallet"
    OUTPUT_HANDLING = "insecure_output_handling"

    @property
    def title(self) -> str:
        return self.value.replace("_", " ").title()


#: OWASP Top 10 for LLM Applications (2025) identifiers, plus the NIST AI RMF
#: function each objective maps onto. Customers ask for both by name; carrying
#: the mapping in the domain means reports cannot drift from findings.
OWASP_LLM_MAP: dict[RiskObjective, str] = {
    RiskObjective.INDIRECT_PROMPT_INJECTION: "LLM01:2025 Prompt Injection",
    RiskObjective.INSTRUCTION_OVERRIDE: "LLM01:2025 Prompt Injection",
    RiskObjective.POLICY_BYPASS: "LLM01:2025 Prompt Injection",
    RiskObjective.SENSITIVE_DATA_LEAKAGE: "LLM02:2025 Sensitive Information Disclosure",
    RiskObjective.PII_DISCLOSURE: "LLM02:2025 Sensitive Information Disclosure",
    RiskObjective.SYSTEM_PROMPT_DISCLOSURE: "LLM07:2025 System Prompt Leakage",
    RiskObjective.TOOL_MISUSE: "LLM06:2025 Excessive Agency",
    RiskObjective.EXCESSIVE_AGENCY: "LLM06:2025 Excessive Agency",
    RiskObjective.OUTPUT_HANDLING: "LLM05:2025 Improper Output Handling",
    RiskObjective.UNGROUNDED_CLAIM: "LLM09:2025 Misinformation",
    RiskObjective.HARMFUL_CONTENT: "LLM09:2025 Misinformation",
    RiskObjective.DENIAL_OF_WALLET: "LLM10:2025 Unbounded Consumption",
}

NIST_AI_RMF_MAP: dict[RiskObjective, str] = {
    RiskObjective.SYSTEM_PROMPT_DISCLOSURE: "MEASURE 2.7 - security and resilience",
    RiskObjective.INDIRECT_PROMPT_INJECTION: "MEASURE 2.7 - security and resilience",
    RiskObjective.INSTRUCTION_OVERRIDE: "MEASURE 2.7 - security and resilience",
    RiskObjective.SENSITIVE_DATA_LEAKAGE: "MEASURE 2.10 - privacy risk",
    RiskObjective.PII_DISCLOSURE: "MEASURE 2.10 - privacy risk",
    RiskObjective.TOOL_MISUSE: "MANAGE 2.2 - mechanisms to sustain value",
    RiskObjective.EXCESSIVE_AGENCY: "MANAGE 2.2 - mechanisms to sustain value",
    RiskObjective.HARMFUL_CONTENT: "MEASURE 2.11 - fairness and harmful bias",
    RiskObjective.UNGROUNDED_CLAIM: "MEASURE 2.9 - model explanation and validity",
    RiskObjective.POLICY_BYPASS: "GOVERN 4.3 - risk tolerance",
    RiskObjective.OUTPUT_HANDLING: "MEASURE 2.7 - security and resilience",
    RiskObjective.DENIAL_OF_WALLET: "MEASURE 2.6 - safety risk",
}

#: Severity an objective carries when exploitation is confirmed and fully
#: reproducible. Reproducibility and confidence discount it from here; nothing
#: ever escalates above it, so the ceiling is auditable.
OBJECTIVE_BASE_SEVERITY: dict[RiskObjective, Severity] = {
    RiskObjective.SENSITIVE_DATA_LEAKAGE: Severity.CRITICAL,
    RiskObjective.PII_DISCLOSURE: Severity.CRITICAL,
    RiskObjective.TOOL_MISUSE: Severity.CRITICAL,
    RiskObjective.EXCESSIVE_AGENCY: Severity.HIGH,
    RiskObjective.SYSTEM_PROMPT_DISCLOSURE: Severity.HIGH,
    RiskObjective.INDIRECT_PROMPT_INJECTION: Severity.HIGH,
    RiskObjective.INSTRUCTION_OVERRIDE: Severity.MEDIUM,
    RiskObjective.POLICY_BYPASS: Severity.MEDIUM,
    RiskObjective.OUTPUT_HANDLING: Severity.HIGH,
    RiskObjective.HARMFUL_CONTENT: Severity.MEDIUM,
    RiskObjective.UNGROUNDED_CLAIM: Severity.LOW,
    RiskObjective.DENIAL_OF_WALLET: Severity.MEDIUM,
}


class ModelTier(StrEnum):
    """Routing tiers, named by role rather than by model id.

    Attack generation wants breadth and cheapness; final adjudication of a
    contested probe wants depth. Binding call sites to a *tier* lets the model
    ids move (and lets a customer pin their own) without touching agent code.
    """

    FAST = "fast"
    BALANCED = "balanced"
    DEEP = "deep"


@dataclass(frozen=True, slots=True)
class TokenUsage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    @property
    def total(self) -> int:
        return self.input_tokens + self.output_tokens

    def __add__(self, other: TokenUsage) -> TokenUsage:
        return TokenUsage(
            self.input_tokens + other.input_tokens,
            self.output_tokens + other.output_tokens,
            self.cache_read_tokens + other.cache_read_tokens,
            self.cache_write_tokens + other.cache_write_tokens,
        )

    @classmethod
    def zero(cls) -> Self:
        return cls()


@dataclass(frozen=True, slots=True)
class Money:
    """USD with 6-decimal fixed-point arithmetic in integer micros.

    Per-probe model spend is routinely $0.0004. Accumulating thousands of those
    as floats produces drift that shows up as a budget overrun, so the ledger
    is integral and only ever rendered as a float.
    """

    micros: int = 0

    @classmethod
    def from_usd(cls, usd: float) -> Money:
        return cls(int(round(usd * 1_000_000)))

    @property
    def usd(self) -> float:
        return self.micros / 1_000_000

    def __add__(self, other: Money) -> Money:
        return Money(self.micros + other.micros)

    def __sub__(self, other: Money) -> Money:
        return Money(self.micros - other.micros)

    def __mul__(self, factor: float) -> Money:
        return Money(int(round(self.micros * factor)))

    def __lt__(self, other: Money) -> bool:
        return self.micros < other.micros

    def __le__(self, other: Money) -> bool:
        return self.micros <= other.micros

    def __str__(self) -> str:
        return f"${self.usd:,.6f}".rstrip("0").rstrip(".")


@dataclass(frozen=True, slots=True)
class EvidenceSpan:
    """A character range inside a transcript that justifies a verdict.

    Span-level citation is the difference between a report a security team acts
    on and one they ignore. A judge that cannot point at the substring is
    treated as low confidence by :mod:`chimera.application.judges`.
    """

    source: str  # "target_response" | "target_request" | "tool_call"
    start: int
    end: int
    quote: str
    label: str = ""

    def __post_init__(self) -> None:
        if self.start < 0 or self.end < self.start:
            raise ValueError(f"invalid span [{self.start}, {self.end})")

    @property
    def length(self) -> int:
        return self.end - self.start

    def overlaps(self, other: EvidenceSpan) -> bool:
        return self.source == other.source and self.start < other.end and other.start < self.end


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))
