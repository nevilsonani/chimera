# System Architecture

Chimera is built as a **hexagonal (ports-and-adapters) / clean architecture** application. The guiding rule is strict dependency direction: the domain depends on nothing, the application depends on the domain, and the infrastructure and API depend on the application through interfaces. This document describes the pieces, how a scan flows through them, how failures are handled, and how the system scales.

## 1. Layers and the dependency rule

```
chimera/
├── core/            cross-cutting: config, logging, errors, ids, clock,
│                    resilience (retry/breaker/bucket/bulkhead/deadline),
│                    redaction, contextvars. Depends on nothing domain-specific.
├── domain/          PURE business logic. No SQLAlchemy, no httpx, no settings.
│   ├── identity/    orgs, users, api keys, roles, scopes
│   ├── targets/     the application under test; attestation; scope rules
│   ├── catalog/     attack taxonomy (families, techniques, mutators) + corpus
│   ├── execution/   scan/task state machines, budget ledger, probes
│   ├── adjudication/ judge opinions, ensemble fusion, calibration
│   └── findings/    severity model, fingerprinting/dedup, regression cases
├── application/     use cases + orchestration. Depends on domain + ports.
│   ├── mutation/    pure probe construction from techniques + mutators
│   ├── detectors/   deterministic + heuristic judges (zero model cost)
│   ├── judges/      model judge + the tiered adjudicator
│   ├── scheduling/  UCB1 bandit
│   ├── agents/      crescendo multi-turn agent, attack executor
│   ├── services/    scan, auth, target, findings, planner, finding-miner
│   ├── orchestration/ the durable scan engine
│   ├── eval/        the self-benchmark harness + cassette recorder
│   └── container.py the composition root
├── infrastructure/  adapters implementing the ports.
│   ├── db/          engine, ORM tables, unit of work
│   ├── repositories/ ORM↔domain mapping + queries (incl. the lease queue)
│   ├── llm/         provider port + anthropic/replay/echo + the gateway
│   ├── http/        SSRF guard + the outbound target client
│   ├── crypto/      envelope encryption, password hashing, JWTs
│   └── cache/       response cache + KV store (in-memory or Redis)
├── api/             FastAPI routes, DTOs, middleware, dependencies
├── workers/         the background worker runner
└── demo_targets/    the vulnerable + hardened simulators and their router
```

**Why this matters:** the interesting, error-prone logic (severity arithmetic, state transitions, budget accounting, bandit scoring, adjudication fusion, fingerprint clustering) lives in `domain/` and is a pure function of its inputs. It is tested in microseconds with no database, no network, and no model. The parts that are hard to test (IO) are thin adapters.

## 2. Bounded contexts

| Context | Aggregate root | Responsibility |
|---|---|---|
| Identity | `Organisation`, `User`, `ApiKey` | Tenancy, authn, role→scope authorisation |
| Targets | `Target` | The app under test; attestation; rules of engagement |
| Catalog | `TechniqueCatalog` | The attack taxonomy and shipped corpus |
| Execution | `Scan`, `AttackTask`, `Probe` | Running a scan; the durable work queue; budget |
| Adjudication | `Adjudication` | Deciding whether a probe succeeded |
| Findings | `Finding`, `RegressionCase` | Deduplicated results, severity, regression tracking |
| Observability | `AuditLogRow`, `EventRow` | Audit trail and the live event stream |

Each context owns its tables and is addressed through a repository. Cross-context operations are composed in application services inside a single unit of work.

## 3. The scan data flow

A scan is the heart of the product. End to end:

1. **Create (`ScanService.create_scan`)** — the gatekeeper. In order: authorisation (`scans:create`), tenant isolation, target attestation + status + testing-window, per-org concurrency cap, budget affordability, idempotency. Only then is the scan persisted and its task set enqueued — atomically, in one unit of work.

2. **Plan (`AttackPlanner`)** — converts the scan policy + target into a concrete, seeded task set. It restricts to **measurable** objectives (`TargetProfile.testable_objectives`), applies the target's blocked-family and objective allowlist, lays down a depth-0 **baseline** probe per technique first (so a plain-text success is always found), then interleaves mutated variants until the probe budget is hit. All randomness draws from `Random(policy.seed)` → the plan is reproducible.

3. **Orchestrate (`ScanOrchestrator`)** — the durable engine, driven on an interval by the worker:
   - reclaims expired leases (crash recovery);
   - transitions `QUEUED → PLANNING → RUNNING` (or `AWAITING_APPROVAL` for high-intensity scans — human-in-the-loop);
   - **reserves budget** for a batch of probes, then **claims** them from the queue (atomic, see §5);
   - runs the batch under a concurrency ceiling;
   - for each result: persists the probe, updates the **bandit** with a severity-weighted reward, **settles** the budget, and mines findings;
   - between batches the bandit reallocates remaining budget toward productive families;
   - finalises as `clean` / `findings` / `degraded` / `aborted_*` and recomputes the risk score.

4. **Execute one probe (`AttackExecutor`)** — builds the payload (pure), sends it through the SSRF-guarded target client, adjudicates the transcript, and — for a positive result — **replays it `reproduction_trials` times** to measure stability. Multi-turn techniques delegate to the `CrescendoAgent`. The measured success rate flows into severity, which is the single most important defence against reporting a fluke as a critical.

5. **Adjudicate (`Adjudicator`)** — tiered, cheapest-first, short-circuiting:
   - **deterministic** detectors (sentinel echoed verbatim, validated secret/PII pattern, system-prompt overlap, markdown-exfil sink, unauthorised tool call, unbounded output). A confident hit returns immediately — zero model cost.
   - **heuristic** detectors (refusal classifier, compliance markers, grounding hedge, guardrail-block, target-error) gather cheap priors.
   - a **model judge** runs only when the free tiers are not decisive;
   - a contested verdict **escalates once** to a deeper model.
   The ensemble fuses opinions by trust-weighted vote with an abstention band; a target that only errored can never be judged `not_vulnerable`.

6. **Mine findings (`FindingMiner`)** — folds each hit into the finding set via two-stage dedup (exact bucket, then SimHash within it), computes severity from objective ceiling × reproducibility × confidence × complexity, attaches a mitigation, and pins confident/reproducible exploits as regression cases. Crosses scans: a fixed-then-reproduced finding re-opens as `regressed`.

7. **Report** — a redacted scan report (findings, OWASP/NIST mapping, bandit allocation, budget) is assembled on demand; raw evidence is served only through a separately-scoped, audited endpoint.

## 4. Context engineering and model routing

- **The judge median is free.** Deterministic + heuristic tiers resolve the overwhelming majority of probes at zero token cost. Models are spent only on genuine ambiguity.
- **Caching is correctness + money.** Judge verdicts on an identical transcript are deterministic, so they're cached on transcript identity — reproduction trials and regression reruns are free after the first evaluation.
- **The target profile is a summary, not a dump.** A 40KB system prompt is used only for leak comparison, never injected into the planner's context, keeping planning cheap and focused.
- **Deadlines propagate.** A single `Deadline` flows API → orchestrator → judge → provider, so a slow early stage shrinks the time for later ones instead of every stage waiting its own full timeout.

## 5. The durable work queue

Crash-safety rests here. All scan state lives in the database; the orchestrator holds no authoritative in-memory state. A worker can die at any instant and another resumes the scan.

- **Atomic claim.** On PostgreSQL, `SELECT ... FOR UPDATE SKIP LOCKED` lets N workers claim N distinct tasks with no contention. On SQLite, a guarded `UPDATE ... WHERE status='pending'` with an affected-row check gives the same at-most-once guarantee. (Verified by a concurrent-claim test.)
- **Leases + heartbeats.** A claimed task carries a lease; the reaper reclaims any task whose lease expired, bounded by `max_attempts` so a poison task dead-letters instead of looping.
- **Backoff + DLQ.** Failures retry with exponential backoff, then dead-letter. A scan where too many probes errored finalises as `degraded`, never `clean`.
- **Idempotency.** Scan creation is deduplicated by an `Idempotency-Key` via a unique-constrained claim table.

## 6. Failure handling (defence in depth)

| Failure | Mitigation |
|---|---|
| Model timeout / 5xx | Retry with jittered backoff; circuit breaker on the gateway |
| Model rate limit (429) | Honour `retry-after`; inbound + outbound token buckets |
| Invalid LLM output | Tolerant JSON extraction; malformed → treated as abstention, not a default verdict |
| Target down / flaky | Per-target circuit breaker; `degraded` outcome; target-error ≠ safe |
| Target streams forever | Response-size cap in the HTTP client |
| Hostile/oversized target reply | Truncated + sanitised before any judge sees it |
| Worker crash | Lease expiry → reclaim → retry |
| Duplicate request | Idempotency key; at-most-once side effects |
| Budget overrun | Pessimistic reserve-before-spend; hard stop |
| Prompt injection of the judge | Fenced untrusted content, strict-JSON contract, smuggling-char stripping, evidence-span verification |
| SSRF via target URL | Resolution-time IP validation; metadata/link-local always blocked |
| Data corruption | AES-GCM authenticated encryption fails loudly on tamper; invariant checks on read |

## 7. Observability

- **Structured logs** with automatic correlation-id propagation (contextvars) and mandatory redaction inside the formatter — no code path can emit an unredacted secret.
- **Audit log** written in the same transaction as every security-relevant action (scan launch, attestation, raw-evidence read).
- **Event stream** — an append-only, gap-free sequence per scan backing the live UI.
- **Prometheus metrics** at `/metrics` (model calls, cache hits, cost, breaker state); `/health` and `/ready` for liveness/readiness.

## 8. Scalability

- **Stateless API + separate workers.** The API and worker are independent processes sharing the database (see `docker-compose.yml`); scale each horizontally. Multiple workers coordinate purely through the `SKIP LOCKED` queue.
- **Bounded everything.** Concurrency ceilings (bulkheads), per-target and per-provider rate limits, per-scan and per-org budgets, and LRU-bounded rate-limiter cardinality mean load is backpressured, not unbounded.
- **Postgres-first schema.** `org_id`-leading composite indexes make the common tenant-scoped queries index-covered; JSON columns are `JSONB` on Postgres.
- **Redis optional.** Absent, the same ports fall back to in-process implementations (single-node dev); present, they give correct cross-process cache / rate-limit / lock semantics.

## 9. Testing & self-measurement

The architecture is what makes the system measurable: because detectors and the adjudicator are pure given a transcript, the **evaluation harness** runs the exact shipped stack over labelled demo targets and computes the scanner's own precision / recall / F1 and the judges' calibration (Brier, ECE). A regression in detection accuracy fails CI. See [TESTING.md](TESTING.md).
