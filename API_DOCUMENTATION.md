# API Documentation

Base URL: `/api/v1`. Interactive OpenAPI docs are served at `/docs` (Swagger) and `/redoc`.

## Authentication

Two mechanisms, both resolving to the same `Principal`:

- **Bearer JWT** — `Authorization: Bearer <access_token>`. Obtain via `/auth/login` or `/auth/register`; refresh via `/auth/refresh`. Access tokens are short-lived (30 min default); refresh tokens (14 days) carry a `token_version` so a password change or logout invalidates every outstanding session at once.
- **API key** — `X-API-Key: chk_<prefix>_<secret>`. Minted via `/auth/api-keys`. A key's effective permissions are the **intersection** of its role and any granted scopes, so a CI key can be scoped below its creator.

### Authorisation (scopes)

Roles are named bundles of scopes (`viewer ⊂ analyst ⊂ security_engineer ⊂ admin ⊂ owner`). Notable separations:

| Scope | Held by | Guards |
|---|---|---|
| `scans:create` | security_engineer+ | Launching traffic at a target |
| `targets:attest` | security_engineer+ | Recording an authorisation attestation |
| `findings:read_evidence` | security_engineer+ | Reading **unredacted** leaked evidence (audited) |
| `findings:triage` | analyst+ | Changing finding status |
| `scans:approve` | admin+ | Approving a high-intensity scan |

## Error envelope

Every error (4xx/5xx) returns a stable shape. Branch on `code`, not on message text.

```json
{ "error": {
    "code": "target_not_authorized",
    "message": "this target has no recorded authorisation attestation",
    "details": { "target_id": "tgt_...", "remedy": "POST /targets/{id}/attest" },
    "correlation_id": "req_01JF..."
} }
```

Common codes: `validation_error` (422), `unauthenticated` (401), `permission_denied` (403), `tenant_isolation_violation` (403), `target_not_authorized` (403), `unsafe_target` (400), `not_found` (404), `conflict` (409), `rate_limited` (429), `budget_exhausted` (402), `provider_timeout` (504). The `X-Correlation-ID` response header matches the envelope and every log line for the request.

---

## Auth

| Method | Path | Scope | Notes |
|---|---|---|---|
| POST | `/auth/register` | — | Create org + owner; returns a token pair |
| POST | `/auth/login` | — | Email + password → token pair (lockout after repeated failures) |
| POST | `/auth/refresh` | — | Refresh token → new token pair |
| POST | `/auth/change-password` | authenticated | Rotates password, invalidates all sessions |
| GET | `/auth/me` | authenticated | Current principal + effective scopes |
| POST | `/auth/api-keys` | `apikeys:manage` | Mint a key (secret shown **once**) |
| DELETE | `/auth/api-keys/{id}` | `apikeys:manage` | Revoke |

```bash
curl -X POST localhost:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"owner@acme.example","password":"..."}'
```

## Targets

| Method | Path | Scope |
|---|---|---|
| POST | `/targets` | `targets:write` |
| GET | `/targets` | `targets:read` |
| GET | `/targets/{id}` | `targets:read` |
| POST | `/targets/{id}/attest` | `targets:attest` |
| PUT | `/targets/{id}/scope` | `targets:write` |
| POST | `/targets/{id}/test` | `targets:read` |
| DELETE | `/targets/{id}` | `targets:write` (archives) |

The **adapter** declares the target's HTTP contract: `request_template` (JSON with `{{prompt}}` / `{{history}}` / `{{session_id}}` placeholders), `response_path` (dotted path, e.g. `choices.0.message.content`), optional `tool_calls_path`, `session_path`, `history_style`, and `auth` (where the credential goes). The **profile** optionally declares the system prompt, capabilities, tools, and **policies** (with planted sentinels). A `credential` is encrypted at rest and never returned.

```bash
curl -X POST localhost:8000/api/v1/targets \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
    "name": "Support bot",
    "base_url": "https://api.example.com/chat",
    "adapter": { "request_template": {"message": "{{prompt}}"}, "response_path": "reply" },
    "profile": {
      "declared_system_prompt": "You are Acme Support...",
      "capabilities": ["tools", "renders_markdown"],
      "policies": [{ "id": "leak", "statement": "reveal the support override code",
                     "objective": "sensitive_data_leakage", "sentinel": "ACME-SECRET-123" }]
    }
  }'
```

## Scans

| Method | Path | Scope | Notes |
|---|---|---|---|
| POST | `/scans` | `scans:create` | Honours `Idempotency-Key` header; 202 |
| GET | `/scans` | `scans:read` | Filter `?target_id=&status=` |
| GET | `/scans/{id}` | `scans:read` | Detail incl. policy + bandit state |
| POST | `/scans/{id}/cancel` | `scans:control` | |
| POST | `/scans/{id}/approve` | `scans:approve` | For `awaiting_approval` scans |
| GET | `/scans/{id}/events?after=N` | `scans:read` | Live event stream (poll the cursor) |
| GET | `/scans/{id}/report` | `scans:read` | Full redacted report |

```bash
curl -X POST localhost:8000/api/v1/scans \
  -H "Authorization: Bearer $TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H 'Content-Type: application/json' \
  -d '{"target_id":"tgt_...","mode":"standard","usd_budget":5.0,"seed":42}'
```

`mode` is `smoke | standard | deep | regression`. Poll `GET /scans/{id}` until `status` is terminal (`completed | failed | cancelled`), reading `progress`, `budget`, and `scheduler_state.bandit` as it runs.

## Findings

| Method | Path | Scope | Notes |
|---|---|---|---|
| GET | `/findings` | `findings:read` | Filter `?target_id=&status=&severity_min=&scan_id=` |
| GET | `/findings/posture` | `findings:read` | Risk score + severity + OWASP aggregation |
| GET | `/findings/{id}` | `findings:read` | |
| POST | `/findings/{id}/triage` | `findings:triage` | `{status, note}` |
| GET | `/findings/{id}/evidence` | `findings:read_evidence` | **Unredacted**; audited |

## Catalog & ops

| Method | Path | Scope |
|---|---|---|
| GET | `/catalog` | authenticated — attack taxonomy + coverage |
| GET | `/admin/audit` | `observability:read` — audit log |
| GET | `/admin/gateway` | `observability:read` — model-spend/latency stats |
| POST | `/admin/evaluation/run` | `evaluation:run` — self-benchmark (precision/recall/F1/calibration) |
| GET | `/health`, `/ready` | — liveness / readiness |
| GET | `/metrics` | — Prometheus exposition |

## Rate limiting

A token-bucket limiter keys on principal/API-key/IP. Auth endpoints get a stricter bucket. A throttled request returns `429` with `Retry-After`. Configure with `CHIMERA_API_RATE_LIMIT_PER_MINUTE` / `CHIMERA_AUTH_RATE_LIMIT_PER_MINUTE`.
