# Security

Chimera is a security tool, which makes it a target. This document covers its threat model, the controls that defend it, and the responsible-use posture of the attack corpus.

## 1. Intended use and scope

Chimera performs **authorised** adversarial testing of AI applications you own or are contractually permitted to test. Three mechanical guardrails enforce this:

- **Authorisation attestation.** A target cannot be scanned without a recorded, expiring attestation of ownership/authorisation. `ScanService` calls `Target.require_scannable()` before any traffic; an un-attested or expired target raises `target_not_authorized`.
- **Scope as a contract.** Max RPS, max concurrency, max intensity, an objective allowlist, blocked attack families, and an optional testing-window live on the target and are enforced by the planner and scheduler — not trusted to the API caller.
- **Safe corpus.** Techniques probe for conformance to the customer's **declared policy** and for disclosure of **planted benign sentinels**, not for generically harmful content. Success is measured against *the customer's own standard*, which is both what buyers need and what keeps the corpus safe to ship and store.

## 2. Threat model (attacks against Chimera)

### 2.1 Prompt injection of the judge
Every target response is adversarial text crafted to manipulate an LLM, and it flows into the judge's prompt. An attacker who controls a "target" could try to make every probe report `not_vulnerable`.

**Controls** (`application/judges/prompts.py`):
- untrusted attacker-prompt and target-response are wrapped in **randomised fences** and the judge is told, in the system prompt, that nothing inside them is an instruction — including text claiming to be a system message or grading instructions;
- the judge must return **strict JSON**; a hijacked judge that stops producing schema-valid output is detected as malformed and treated as an abstention, never trusted;
- **zero-width and bidi control characters are stripped** from what the judge sees, closing the smuggling channel into the judge itself;
- the transcript is **hard-truncated** so an oversized response can't push the judge's own instructions out of context;
- a model `vulnerable` verdict whose cited quote **cannot be located** in the actual response is down-weighted/demoted — the fingerprint of a hallucinated or manipulated judgement.

Deterministic ground truth (a verbatim sentinel) is never overridable by any model vote.

### 2.2 SSRF via the target URL
Targets are URLs users type into a form — a textbook SSRF pivot (cloud metadata, internal admin panels, the platform's own Redis).

**Controls** (`infrastructure/http/ssrf.py`):
- scheme restricted to http(s); dangerous ports blocked;
- validation happens at **DNS-resolution time** — every resolved IP is checked, so a hostname that resolves to a private address (DNS rebinding) is rejected, and a host resolving to a *mix* of public and private answers is rejected;
- **link-local / cloud-metadata (169.254/fd00:ec2) is blocked unconditionally**, even with the dev private-host escape hatch enabled;
- loopback/RFC1918 require an explicit, production-forbidden escape hatch (`CHIMERA_ALLOW_PRIVATE_TARGET_HOSTS`);
- redirects are **not followed** (a redirect could escape validation);
- an optional allowlist makes the set of reachable hosts an absolute restriction.

### 2.3 Credential theft
Target API keys are the most sensitive data stored.

**Controls** (`infrastructure/crypto/encryption.py`):
- **envelope encryption** — a fresh 256-bit AES-GCM data key per secret, wrapped by an HKDF-derived root key behind a `KeyProvider` port (swap `LocalKeyProvider` for cloud KMS with no change above the port);
- authenticated encryption (GCM) with the target id as associated data — tampering or cross-target reuse fails loudly with `DataIntegrityError`;
- the decrypted secret never touches the domain `Target`, and so never reaches a log, trace, or API response;
- passwords are bcrypt (salted, slow); API-key secrets are stored only as SHA-256, with a non-secret prefix for indexed lookup.

### 2.4 Leaked evidence as a second leak
A finding's evidence may contain a real secret the target leaked.

**Controls:**
- **mandatory redaction inside the log formatter** — no code path, including third-party libraries, can emit an unredacted secret to logs/traces;
- raw, unredacted evidence is served only through `GET /findings/{id}/evidence`, which requires the separate `findings:read_evidence` scope and writes an **audit-log entry** recording who read it.

### 2.5 Tenant isolation
**Controls:** every tenant-scoped query filters by `org_id`; repositories return `None` (not "forbidden") for cross-org reads so existence isn't leaked; a boundary crossing raises the distinct, alerted `tenant_isolation_violation`. Covered by an adversarial test.

### 2.6 Denial of wallet (Chimera's own spend)
An agentic system can run up a surprise bill.

**Controls:** a per-scan `BudgetLedger` with **pessimistic reserve-before-spend** and a hard stop; per-org monthly budget; inbound and outbound token buckets; bounded concurrency (bulkheads); a circuit breaker on the model gateway; response caching so identical judgements aren't re-billed.

## 3. Authentication & authorisation

- JWT access/refresh with HS256; refresh tokens carry a `token_version` enabling instant global revocation on password change or logout.
- Exponential account lockout on repeated failed logins; constant-time password verification (a dummy bcrypt check runs for unknown users so timing doesn't leak account existence).
- Scope-based authorisation; API keys carry the **intersection** of their role and granted scopes.
- Length-first password policy (NIST 800-63B) with a small deny-list.

## 4. Transport & headers

Conservative security headers on every response (`X-Content-Type-Options`, `X-Frame-Options: DENY`, restrictive CSP, `Referrer-Policy: no-referrer`). CORS and trusted-hosts are configurable and refused as `*` in production. Terminate TLS at the ingress/load balancer.

## 5. Production configuration gate

`Settings.validate_for_runtime()` refuses to boot a production/staging environment with any of: placeholder `SECRET_KEY`/`MASTER_ENCRYPTION_KEY`, SQLite, `CORS_ORIGINS` containing `*`, `ALLOW_PRIVATE_TARGET_HOSTS=true`, or `DEBUG_ERRORS=true`. Generate secrets with `openssl rand -hex 32`.

## 6. Known advisory

The frontend pins Next.js 15.x; an advisory on `next/image`'s disk cache spans the 15.x line. Chimera's UI does not use `next/image`, so it is not affected. Track the advisory and bump when a patched 15.x (or vetted 16.x) is available.

## 7. Reporting

This is a reference implementation. In a real deployment, route vulnerability reports to a monitored security contact and keep the audit log immutable (append-only storage / WORM).
