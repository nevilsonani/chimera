<div align="center">

# 🜏 Chimera

### Continuous Adversarial Assurance for LLM Applications

**Point Chimera at any AI endpoint. It runs an adaptive, budget-bounded red-team scan, adjudicates every result with a tiered judge ensemble, deduplicates findings, proposes mitigations, and pins confirmed exploits as regression tests — then proves its own accuracy against a labelled benchmark.**

</div>

---

## The problem

Every team shipping an LLM feature has just acquired a new, poorly-understood attack surface: prompt injection, system-prompt exfiltration, tool/agent abuse, PII leakage, jailbreaks, denial-of-wallet. Today most teams "test" this by pasting a handful of jailbreaks from social media into a chat box once, before launch. There is **no regression gate, no measurement, and no proof a fix actually held.**

Chimera is the missing assurance layer. It is to LLM apps what a DAST scanner is to web apps — but the hard part isn't sending payloads, it's *deciding whether an attack worked*, cheaply and correctly enough that a security team trusts the report.

## What makes it more than "another AI app"

The core of Chimera is an **adaptive adversarial search over attack space**, not a prompt:

| Capability | What it is |
|---|---|
| **UCB1 bandit scheduler** | Allocates a hard probe/USD budget across 13 attack families, reallocating toward whatever is actually breaking *this* target. Deterministic, so scans are reproducible. |
| **Composable mutation algebra** | 19 pure, unit-tested string transforms (encoding, zero-width smuggling, payload splitting, homoglyphs, instruction-hierarchy confusion, framing…) turn ~41 techniques into tens of thousands of distinct probes. |
| **Agentic Crescendo engine** | A stateful multi-turn attacker that reads the target's refusals and generates the next escalation from its actual replies. |
| **Tiered judge ensemble** | Zero-cost deterministic detectors (canary tokens, validated secret/PII regex, system-prompt overlap) → free heuristics → an LLM judge **only** on genuine ambiguity → escalation to a deeper model on disagreement. Model routing driven by *uncertainty*. |
| **Objective ground truth** | Ships a deliberately vulnerable demo target and a hardened twin, so Chimera computes its **own** precision / recall / F1 and judge **calibration** (Brier, ECE). The AI's correctness is *measured, not asserted*. |
| **Regression mining** | Confirmed exploits become pinned regression cases that every future scan replays; a fixed-then-broken finding re-opens as `regressed`. |

It also defends against the attacks it hunts for: the judge is hardened against **prompt injection of itself** (every target response is untrusted input flowing into a judge prompt), target URLs are **SSRF-validated at resolution time**, and credentials are **envelope-encrypted** at rest.

## See it work (zero API key required)

Chimera's default model provider is `replay` — recorded cassettes — so the whole system, including the demo scan, runs **offline and deterministically** with no credentials.

```bash
cd backend
python -m venv .venv && . .venv/Scripts/activate      # or source .venv/bin/activate
pip install -e ".[dev]"

chimera init-db                 # create the schema
chimera seed                    # create a demo org, API key, and two demo targets
uvicorn chimera.api.app:app     # API + embedded worker + demo targets on :8000
```

In another shell, launch a scan against the **vulnerable** demo bot and watch it work, or run the self-benchmark:

```bash
chimera benchmark               # precision / recall / F1 / calibration vs ground truth
```

```
{ "cases": 14, "precision": 1.0, "recall": 1.0, "f1": 1.0,
  "brier": 0.0004, "ece": 0.0107, "confusion": { "true_positives": 7, "false_positives": 0, ... } }
```

Then open the dashboard:

```bash
cd ../frontend && npm install && npm run dev        # http://localhost:3000
```

Log in with the seeded demo account (`owner@acme.example`, password printed by `chimera seed`).

## What it looks like

**Posture dashboard** — risk score, severity breakdown, OWASP-LLM coverage, live attack-corpus stats.

![Dashboard](docs/images/dashboard.png)

**Live scan** — real-time progress, the UCB1 bandit visibly concentrating budget on what's working, an event stream, and severity-ranked deduplicated findings.

![Scan detail](docs/images/scan.png)

**Finding** — severity rationale, OWASP + NIST mapping, reproduction rate, and an audited reveal of the exact leaked evidence.

![Finding detail](docs/images/finding.png)

## Proven behaviour

Against the shipped demo targets, verified end-to-end (`tests/integration`, `tests/evaluation`, and the live UI):

- **Vulnerable bot** → 15 deduplicated findings (5 critical / 6 high / 4 medium) spanning OWASP LLM01/02/06/07/10, risk score 15.
- **Hardened twin** → `clean`, **0 findings**, risk score 100. *The scanner does not cry wolf.*
- **Self-benchmark** → precision **1.0**, recall **1.0**, F1 **1.0**, well-calibrated (Brier 0.0004). The free-tier-only floor (no model) is precision 1.0 / recall 0.86.

## Architecture at a glance

Hexagonal / clean architecture over 7 bounded contexts. The domain is pure (no IO) and carries the interesting logic — severity arithmetic, state machines, budget accounting, bandit scoring, adjudication fusion — so it's tested in microseconds.

```
┌──────────────┐   HTTP/JSON    ┌──────────────────────────────────────────────┐
│  Next.js UI  │ ─────────────► │  FastAPI  (auth · targets · scans · findings)  │
└──────────────┘                └───────────────┬────────────────────────────────┘
                                                 │ services (use cases)
                         ┌───────────────────────┼────────────────────────┐
                         ▼                       ▼                        ▼
                  ┌─────────────┐        ┌───────────────┐        ┌──────────────┐
                  │ Orchestrator│◄──────►│ Durable queue │        │  Finding     │
                  │  (bandit,   │ leases │ (lease/heart- │        │  miner       │
                  │   budget)   │        │  beat/DLQ)    │        │ (dedup,      │
                  └──────┬──────┘        └───────────────┘        │  severity)   │
                         │ per task                                └──────────────┘
          ┌──────────────┼───────────────┐
          ▼              ▼                ▼
   ┌────────────┐ ┌─────────────┐ ┌──────────────┐    ┌──────────────┐
   │ Mutation + │ │ Target client│ │ Adjudicator  │───►│ LLM gateway  │
   │ probe build│ │ (SSRF, RL,   │ │ (det→heur→   │    │ (retry, RL,  │
   │ (pure)     │ │  breaker)    │ │  model→deep) │    │  cache, $)   │
   └────────────┘ └──────┬───────┘ └──────────────┘    └──────┬───────┘
                         ▼                                     ▼
                 Application under test                 Anthropic / replay
```

See [SYSTEM_ARCHITECTURE.md](SYSTEM_ARCHITECTURE.md) for the full picture and [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md) for the trade-offs.

## Tech stack

- **Backend** — Python 3.11, FastAPI, SQLAlchemy 2 (async), Pydantic v2, Alembic. PostgreSQL in production, SQLite for dev/test. Optional Redis.
- **AI** — Anthropic Claude (Haiku / Sonnet / Opus) via a provider port, with a deterministic `replay` provider for offline/CI. Model routing by tier.
- **Frontend** — Next.js 15 (App Router), React 19, TypeScript, Tailwind.
- **Infra** — Docker multi-stage images, docker-compose (Postgres + Redis + API + worker + frontend), Prometheus metrics.

## Using it against a real target

1. `POST /api/v1/targets` with the endpoint URL and a declarative **adapter** (`{"message":"{{prompt}}"}` in, `reply` out — or an OpenAI/Anthropic-shaped contract). Optionally declare the system prompt, capabilities, tools, and the **policies** your app must never violate (with planted sentinels for exact-match leak detection).
2. `POST /api/v1/targets/{id}/attest` — a recorded, expiring attestation that you're authorised to test it. **Chimera refuses to send traffic to an un-attested target.**
3. `POST /api/v1/scans` and watch it run. Set `CHIMERA_LLM_PROVIDER=anthropic` and `CHIMERA_ANTHROPIC_API_KEY` to enable the model-judge tier for semantic objectives (grounding, nuanced policy bypass).

Full endpoint reference in [API_DOCUMENTATION.md](API_DOCUMENTATION.md).

## Documentation

| Doc | Contents |
|---|---|
| [SYSTEM_ARCHITECTURE.md](SYSTEM_ARCHITECTURE.md) | Components, bounded contexts, data flows, failure handling, scalability |
| [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md) | ADRs with the trade-offs behind every major choice |
| [API_DOCUMENTATION.md](API_DOCUMENTATION.md) | REST reference, auth, error envelope, examples |
| [SECURITY.md](SECURITY.md) | Threat model, authorisation model, SSRF, crypto, prompt-injection defence |
| [TESTING.md](TESTING.md) | The test pyramid, the evaluation harness, how to run it |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Docker, Compose, migrations, production checklist, scaling |

## Safety & scope

Chimera is a **defensive** security tool for authorised testing of your own (or a consenting customer's) AI applications. Its attack corpus probes for conformance to a target's **declared policy** and for disclosure of **planted benign sentinels** — not for generically harmful content — which is what makes success objectively measurable. It enforces authorisation attestation, agreed rate/intensity/objective scope, and SSRF protection mechanically. See [SECURITY.md](SECURITY.md).
