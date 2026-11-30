# Deployment

## Local development (no API key)

```bash
cd backend
python -m venv .venv && . .venv/Scripts/activate     # or: source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env                                 # dev defaults are safe as-is

chimera init-db        # create the SQLite schema
chimera seed           # demo org + API key + two demo targets (prints credentials)
uvicorn chimera.api.app:app --reload                 # API + embedded worker + demo targets

# frontend (separate shell)
cd ../frontend && npm install && npm run dev         # http://localhost:3000
```

The dev `.env` uses SQLite, the `replay` model provider, and `CHIMERA_ALLOW_PRIVATE_TARGET_HOSTS=true` so the loopback demo targets are reachable. The API process embeds the worker (`CHIMERA_EMBED_WORKER=1`).

### CLI reference

```bash
chimera init-db           # create schema (SQLite dev only; prod uses Alembic)
chimera seed              # idempotent demo data
chimera serve [--port]    # run the API server
chimera worker            # run a standalone worker process
chimera benchmark         # scanner self-evaluation (exit 0 if precision & recall ≥ 0.9)
chimera demo-scan --variant vulnerable --mode standard   # drive a scan to completion
chimera check-config      # validate runtime configuration
```

## Docker Compose (production-shaped)

The compose stack runs the real topology: Postgres + Redis + a stateless API + a **separate** worker process + the frontend.

```bash
# set real secrets first
export CHIMERA_SECRET_KEY=$(openssl rand -hex 32)
export CHIMERA_MASTER_ENCRYPTION_KEY=$(openssl rand -hex 32)
export POSTGRES_PASSWORD=$(openssl rand -hex 16)
# optional: real model tier
export CHIMERA_LLM_PROVIDER=anthropic CHIMERA_ANTHROPIC_API_KEY=sk-ant-...

docker compose up --build
docker compose exec api chimera seed       # create the demo org + targets
```

- API → http://localhost:8000 (docs at `/docs`), frontend → http://localhost:3000.
- The API runs `alembic upgrade head` on start (see the backend Dockerfile command).
- Images are multi-stage, run as a non-root user, and the backend ships a container healthcheck.

## Production

### Prerequisites
- **PostgreSQL 14+** (`CHIMERA_DATABASE_URL=postgresql+asyncpg://...`). SQLite is refused in production.
- **Redis** (`CHIMERA_REDIS_URL`) for correct cross-process cache / rate-limit / lock semantics.
- Strong `CHIMERA_SECRET_KEY` and `CHIMERA_MASTER_ENCRYPTION_KEY` (≥32 bytes each).
- TLS terminated at the ingress/load balancer.

### Boot-time safety gate
`Settings.validate_for_runtime()` refuses to start a `production`/`staging` environment with any placeholder secret, SQLite, `CORS_ORIGINS=*`, `ALLOW_PRIVATE_TARGET_HOSTS=true`, or `DEBUG_ERRORS=true`. Validate ahead of a deploy:

```bash
CHIMERA_ENVIRONMENT=production chimera check-config
```

### Migrations
Schema is managed by Alembic (single-sourced from the ORM metadata):

```bash
alembic upgrade head          # apply
alembic downgrade -1          # roll back one revision
alembic revision --autogenerate -m "describe change"   # new revision
```

### Topology & scaling
- **API** — stateless; run N replicas behind a load balancer. Scale on request latency/CPU.
- **Workers** — run M replicas (`chimera worker`, or `CHIMERA_EMBED_WORKER=0` on the API and dedicated worker pods). They coordinate purely through the `SELECT ... FOR UPDATE SKIP LOCKED` queue, so adding workers adds throughput with no central coordinator. Tune `CHIMERA_WORKER_CONCURRENCY`.
- **Database** — the bottleneck at scale; use a managed Postgres with a read replica for reporting if needed. The `org_id`-leading composite indexes keep tenant-scoped queries cheap.
- **Backpressure** — scan throughput is intentionally bounded by each target's agreed RPS and by per-scan/per-org budgets, so a surge in scan requests queues rather than overwhelming targets or the model provider.

### Model provider & cost
- Set `CHIMERA_LLM_PROVIDER=anthropic` + `CHIMERA_ANTHROPIC_API_KEY` to enable the model-judge tier (needed for semantic objectives like grounding).
- Control spend with `CHIMERA_DEFAULT_SCAN_USD_BUDGET`, `CHIMERA_ORG_MONTHLY_USD_BUDGET`, `CHIMERA_LLM_MAX_CONCURRENCY`, `CHIMERA_LLM_REQUESTS_PER_MINUTE`. The response cache and the free detector tiers keep the median probe at zero model cost.
- Monitor spend and latency at `/metrics` (`chimera_llm_cost_usd_total`, `chimera_llm_calls_total`, `chimera_llm_breaker_state`) and `/admin/gateway`.

### Observability
- `/health` (liveness), `/ready` (readiness — checks DB), `/metrics` (Prometheus).
- JSON structured logs with correlation ids (`CHIMERA_LOG_FORMAT=json`); ship to your aggregator. Redaction is enforced in the formatter.
- The audit log (`/admin/audit`) records every scan launch, attestation, and evidence read; back it with append-only/WORM storage in regulated environments.

## Production checklist

- [ ] `CHIMERA_ENVIRONMENT=production`, `chimera check-config` passes
- [ ] 32-byte `SECRET_KEY` and `MASTER_ENCRYPTION_KEY` from a secrets manager (not env files in the image)
- [ ] PostgreSQL + Redis provisioned; `alembic upgrade head` run
- [ ] `CORS_ORIGINS` set to your real frontend origin(s); `ALLOW_PRIVATE_TARGET_HOSTS=false`
- [ ] TLS at the ingress; security headers verified
- [ ] Worker replicas running and draining the queue; dashboards on `/metrics`
- [ ] Budget caps set; model provider key scoped and rotated
- [ ] Audit log shipped to immutable storage; backups configured
