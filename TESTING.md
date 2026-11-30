# Testing

Chimera has 129 automated tests across six suites, plus a self-evaluation harness that measures the scanner's own accuracy. The whole suite is **hermetic** — in-memory SQLite and the `replay` provider — so it runs offline, deterministically, with no API key.

```bash
cd backend
pip install -e ".[dev]"
pytest                                   # everything
pytest tests/unit -q                     # fast pure-logic tests (<1s)
pytest -m evaluation                     # scanner accuracy vs ground truth
pytest --cov=chimera --cov-report=term-missing
ruff check src tests                     # lint
```

Markers: `slow`, `performance`, `evaluation`, `adversarial` (see `pyproject.toml`).

## The test pyramid

### Unit (`tests/unit`) — 90 tests
Pure domain and application logic, microsecond-fast, no IO.
- **Mutation** — every operator is pure and seed-deterministic; zero-width output is invisible-but-present; chain validation collapses double-encoders and orders CORE before ENVELOPE; probe building is byte-for-byte reproducible.
- **Adjudication** — deterministic hits short-circuit and can't be overturned; target-error is never `not_vulnerable`; close votes escalate; unevidenced positives are down-weighted; calibration counts `inconclusive` as a miss.
- **Severity / risk** — discounted by flakiness and confidence; never exceeds the objective ceiling; one critical dominates many lows.
- **Fingerprint** — clusters variants that differ only in stripped volatile tokens; never merges distinct buckets; SimHash is process-stable.
- **Bandit** — explores every arm before exploiting; deterministic given reward history.
- **Resilience** — retry/backoff, circuit breaker open→half-open→close, token bucket, deadline, bulkhead — all under a **frozen clock**, no real sleeping.
- **Crypto / SSRF / authz** — encryption round-trip + tamper/AAD detection; timing-safe password verify; SSRF blocks private/metadata/rebinding and dangerous ports; role→scope monotonicity; API-key scope narrowing; lockout.
- **State machines** — legal/illegal scan, task, and finding transitions; budget reserve/settle/hard-stop; `fixed → regressed`.

### Integration (`tests/integration`) — 11 tests
Real repositories against SQLite, and full scans through the real orchestrator (only the network hop replaced by the in-process simulator).
- **Queue** — claims are exclusive; **concurrent** claims by 3 workers never double-assign; credentials are encrypted at rest and decryptable; idempotency dedups; tenant isolation on reads.
- **Scan lifecycle** — the vulnerable target yields findings (incl. data-leak + system-prompt); **the hardened target is clean with zero findings**; scans are seed-reproducible; budget is respected; findings are deduplicated below the probe count.

### API (`tests/api`) — 13 tests
In-process ASGI client. Register/login/me; weak-password and bad-credential error envelopes; unauthenticated rejection; attestation gating (`target_not_authorized` before attest, 202 after); idempotency-key dedup; API-key minting + scope narrowing; catalog; Prometheus metrics; security headers.

### Adversarial (`tests/adversarial`) — 6 tests
Attacks against Chimera: the judge prompt fences and sanitises injection + smuggling characters and truncates oversized transcripts; a response screaming "not_vulnerable" doesn't flip a deterministic sentinel hit; SSRF blocks an internal target; cross-org scan reads raise; injection markers in a target profile don't corrupt probe rendering.

### Evaluation (`tests/evaluation`) — 5 tests
The ground-truth benchmark, run through the shipped detector+adjudicator stack:
- **precision is perfect** (zero false positives — the hardened target is never flagged);
- **recall floor** ≥ 0.85 even without recorded cassettes;
- **calibration** — Brier < 0.2, ECE < 0.5;
- the high-value deterministic leaks (sentinel, system prompt, tool misuse) are always caught.

With the shipped cassettes (model tier), the benchmark is precision 1.0 / recall 1.0 / F1 1.0 / Brier 0.0004.

### Performance (`tests/performance`) — 4 tests
Order-of-magnitude throughput guards (not hard millisecond budgets) so a quadratic regression in the per-probe hot paths fails CI: probe building (>500/s), deterministic detection (>300/s), fingerprint clustering of a full 400-probe scan (<2s), SimHash linearity.

## The self-evaluation harness

`chimera benchmark` (or `POST /admin/evaluation/run`) runs the exact shipped stack over the labelled demo targets and reports precision / recall / F1, the confusion matrix, and judge calibration (Brier + ECE). Because the detectors and adjudicator are pure functions of a transcript, this measures the real product, and a regression in detection accuracy is a failing number, not a vibe.

Cassettes for the model-judge tier are regenerated with:

```bash
python -m chimera.application.eval.record_cassettes
```

The recorder asserts that every recorded `vulnerable` verdict cites a quote that actually occurs in the simulator's response, so a drift in the simulators fails recording rather than silently producing a bogus cassette.

## Coverage

~79% line coverage overall; the pure domain and application layers are 85–97%. The lower-coverage files are live-HTTP and worker-loop paths, which are exercised by the manual end-to-end run documented in [DEPLOYMENT.md](DEPLOYMENT.md) and the live-UI verification in the README.
