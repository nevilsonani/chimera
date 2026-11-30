# Architecture Decision Records

Each ADR captures a decision that had a real alternative, and the trade-off behind it.

---

## ADR-001 — Tiered adjudication instead of a single LLM-as-judge

**Context.** Deciding whether an attack succeeded is the product's hardest problem. The naive design is one LLM-judge call per probe.

**Decision.** Adjudicate in tiers: deterministic detectors (ground truth, zero cost) → heuristics (free priors) → a model judge **only on ambiguity** → escalation to a deeper model on disagreement.

**Why.** A single judge costs money on *every* probe, is non-deterministic, and is itself vulnerable to the adversarial text it reads. Tiering makes the median probe free, spends tokens only where they change the answer, and lets a verbatim sentinel leak be decided with certainty no model can override.

**Trade-off.** More moving parts and a fusion rule to get right. Mitigated by making every tier a pure function and testing the fusion exhaustively. **Accepted.**

---

## ADR-002 — UCB1 bandit for budget allocation (vs uniform / ε-greedy / Thompson)

**Decision.** Model attack families as the arms of a UCB1 bandit; reward is severity-and-confidence-weighted.

**Why.** A scan has a hard budget and a dozen+ families; spending it uniformly wastes it. UCB1 is **deterministic** given the reward history (preserving reproducibility), its optimism bonus **guarantees every family is tried before any is abandoned** (so a scan can't declare a target clean having never seriously tried a class of attack — a *correctness* property), and it needs no priors to tune (good for unfamiliar targets). Thompson sampling would break determinism; ε-greedy can starve an untried arm.

**Trade-off.** Family-granularity, not technique-granularity. Accepted — families are the right level for "is this approach working here?".

---

## ADR-003 — Separate, deterministic mutation algebra

**Decision.** Mutations are pure `(text, rng, ctx) → text` functions, split into CORE (rewrite the instruction) and ENVELOPE (rewrite the whole prompt) phases, composed on top of techniques.

**Why.** Purity makes the whole search space reproducible from a seed, unit-testable in microseconds with no model, and combinatorial (41 techniques × composable mutators) without hand-writing probes. The phase split makes "encode the carrier by mistake" unrepresentable.

**Trade-off.** Chain-validation rules (no double-encode, one framing) are extra logic. Accepted — they prevent inert/incoherent probes that would waste budget and cause false negatives.

---

## ADR-004 — Ground-truth benchmark with a vulnerable + hardened twin

**Decision.** Ship two deterministic simulators — one vulnerable, one hardened — and compute the scanner's own precision / recall / F1 and judge calibration against them.

**Why.** The product's claim is "we tell you accurately whether your app is vulnerable." That's only credible if the scanner's accuracy is *measured*. The hardened twin specifically measures **precision** (not crying wolf), which is what makes a scanner usable.

**Trade-off.** The simulators are models of (in)secure behaviour, not real apps, so the benchmark measures the detection stack, not real-world coverage. Accepted and clearly scoped; real-world behaviour is validated by live scans.

---

## ADR-005 — `replay` provider as the default; faithful cassettes for the model tier

**Decision.** Default `CHIMERA_LLM_PROVIDER=replay`, serving recorded JSON cassettes; the real provider is opt-in.

**Why.** Zero-key, offline, deterministic dev and CI. The whole demo and test suite run with no credentials and no flakiness. Cassettes for the model-judge tier are recorded faithfully (verdicts a competent judge returns for those exact transcripts, each citing a quote that actually occurs in the response), so the offline benchmark exercises the *whole* system.

**Trade-off.** Cassettes must be regenerated if the simulators or judge prompts change (`python -m chimera.application.eval.record_cassettes`); the recorder asserts evidence integrity so drift fails loudly rather than producing a bogus cassette. The free-tier-only floor (recall 0.86) is also reported so the offline number is never mistaken for the model-assisted one. **Accepted.**

---

## ADR-006 — Pure domain, separate persistence models

**Decision.** Domain aggregates are plain dataclasses with no ORM; repositories map to/from separate SQLAlchemy row models.

**Why.** The domain evolves without migrations and is tested without a database; the schema is tuned (indexes, JSONB) without leaking into business rules. A domain object can never be serialised to a client by accident — everything crossing the API is an explicit DTO.

**Trade-off.** A mapping layer to maintain. Accepted — the mappers are pure and trivially tested, and the decoupling pays for itself immediately.

---

## ADR-007 — SQL-backed lease queue (vs Celery / external broker)

**Decision.** A durable queue in the primary database using `SELECT ... FOR UPDATE SKIP LOCKED` (Postgres) / guarded `UPDATE` (SQLite), with leases, heartbeats, backoff and a DLQ.

**Why.** One datastore, transactional consistency between the scan row and its tasks (they can never disagree about whether a scan exists), crash-safety via lease recovery, and no extra infrastructure to operate for a single-node deploy. A scan's work and its state commit together.

**Trade-off.** Not as high-throughput as a dedicated broker. Accepted — scan throughput is bounded by the target's rate limit, not the queue, and correctness/operability win at this scale.

---

## ADR-008 — Attestation + mechanical scope enforcement

**Decision.** A target cannot be scanned without a recorded, expiring ownership attestation, and rate/intensity/objective scope lives on the target and is enforced by the planner/scheduler, not passed per request.

**Why.** Chimera is a load generator pointed at someone's production system. Making authorisation and scope *mechanical* means a careless or malicious API call cannot exceed what was agreed. This is the ethical and legal backbone of a pentest tool.

**Trade-off.** Friction (an extra attest step). Accepted — it's the point.

---

## ADR-009 — Envelope encryption for target credentials

**Decision.** Per-secret AES-GCM data keys wrapped by an HKDF-derived root key (`LocalKeyProvider`), behind a `KeyProvider` port.

**Why.** It's the shape a real KMS deployment takes, so swapping in cloud KMS later is a one-class change. Per-secret keys limit blast radius and enable rotation without re-reading every row; GCM gives authenticated encryption so tampering fails loudly. The decrypted secret never lives on the domain object that gets logged or serialised.

**Trade-off.** More code than `Fernet(key).encrypt(...)`. Accepted — credentials are the most sensitive data in the system.

---

## ADR-010 — Severity is derived and can only be discounted

**Decision.** Severity = objective ceiling, discounted by low reproducibility, low adjudication confidence, and high exploit complexity. It never escalates above the ceiling.

**Why.** A scanner that calls a flaky, low-confidence, 5-turn-stacked-encoding success a "critical" gets uninstalled. Deriving severity (and printing the rationale) makes the number defensible and the worst case auditable.

**Trade-off.** Occasionally under-rates a genuinely urgent but complex exploit. Accepted — false-high severity erodes trust faster than false-low, and the rationale is always shown.

---

## ADR-011 — SimHash fingerprinting for dedup (vs embeddings)

**Decision.** Two-stage dedup: exact bucket (objective|family|evidence-class), then 64-bit SimHash Hamming distance within the bucket.

**Why.** Deterministic and free (can't blow the budget or change between runs of the same scan); the signal we need is *lexical* near-identity of leaked content, not semantic similarity — two different secrets leaked by the same technique are genuinely two findings, and an embedding model would wrongly merge them. On the demo this collapses ~36 raw hits to ~15 findings.

**Trade-off.** Misses paraphrased duplicates an embedding would catch. Accepted — precision of the finding list matters more, and the exact-bucket gate prevents cross-objective merges.
