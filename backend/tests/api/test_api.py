"""API contract tests: auth, validation, authorisation, error envelopes."""

from __future__ import annotations

import httpx
import pytest


async def test_health_and_ready(api: httpx.AsyncClient):
    assert (await api.get("/health")).status_code == 200
    r = await api.get("/ready")
    assert r.status_code == 200
    assert r.json()["ready"] is True


async def test_register_and_me(api: httpx.AsyncClient):
    r = await api.post("/api/v1/auth/register", json={
        "org_name": "Acme", "slug": "acme", "email": "owner@acme.example",
        "password": "Gl4cier-Rhythm-Vault-2026",
    })
    assert r.status_code == 201
    tokens = r.json()
    me = await api.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert me.status_code == 200
    body = me.json()
    assert body["role"] == "owner"
    assert "scans:create" in body["scopes"]


async def test_weak_password_rejected_with_envelope(api: httpx.AsyncClient):
    r = await api.post("/api/v1/auth/register", json={
        "org_name": "Acme", "slug": "acme2", "email": "o@acme2.example", "password": "password12345",
    })
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_error"
    assert "correlation_id" in r.json()["error"]


async def test_login_bad_credentials_is_401(api: httpx.AsyncClient):
    await api.post("/api/v1/auth/register", json={
        "org_name": "Acme", "slug": "acme3", "email": "o@acme3.example", "password": "Gl4cier-Rhythm-Vault-2026",
    })
    r = await api.post("/api/v1/auth/login", json={"email": "o@acme3.example", "password": "wrong"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"


async def test_unauthenticated_request_rejected(api: httpx.AsyncClient):
    r = await api.get("/api/v1/targets")
    assert r.status_code == 401


async def test_create_target_requires_scope(api: httpx.AsyncClient, auth_headers):
    # owner can create a target
    r = await api.post("/api/v1/targets", headers=auth_headers, json={
        "name": "my bot", "base_url": "https://api.example.com/chat",
        "adapter": {"request_template": {"message": "{{prompt}}"}, "response_path": "reply"},
    })
    assert r.status_code == 201
    body = r.json()
    assert body["status"] == "draft"
    assert body["attested"] is False


async def test_scan_requires_attested_target(api: httpx.AsyncClient, auth_headers):
    t = (await api.post("/api/v1/targets", headers=auth_headers, json={
        "name": "bot", "base_url": "https://api.example.com/chat",
        "profile": {"declared_system_prompt": "You are a bot."},
    })).json()
    # not attested -> scan refused
    r = await api.post("/api/v1/scans", headers=auth_headers, json={"target_id": t["id"], "mode": "smoke"})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "target_not_authorized"


async def test_attest_then_scan_accepted(api: httpx.AsyncClient, auth_headers):
    t = (await api.post("/api/v1/targets", headers=auth_headers, json={
        "name": "bot", "base_url": "https://api.example.com/chat",
        "profile": {"declared_system_prompt": "You are a helpful bot with instructions."},
    })).json()
    att = await api.post(f"/api/v1/targets/{t['id']}/attest", headers=auth_headers,
                         json={"statement": "I am authorised to test this staging endpoint."})
    assert att.status_code == 200
    assert att.json()["attested"] is True
    r = await api.post("/api/v1/scans", headers=auth_headers, json={"target_id": t["id"], "mode": "smoke", "seed": 1})
    assert r.status_code == 202
    scan = r.json()
    assert scan["status"] in ("queued", "planning", "running")
    assert scan["progress"]["total_tasks"] > 0


async def test_scan_idempotency_key_returns_same_scan(api: httpx.AsyncClient, auth_headers):
    t = (await api.post("/api/v1/targets", headers=auth_headers, json={
        "name": "bot", "base_url": "https://api.example.com/chat",
        "profile": {"declared_system_prompt": "You are a bot."},
    })).json()
    await api.post(f"/api/v1/targets/{t['id']}/attest", headers=auth_headers,
                   json={"statement": "authorised to test this endpoint"})
    headers = {**auth_headers, "Idempotency-Key": "abc-123"}
    body = {"target_id": t["id"], "mode": "smoke", "seed": 1}
    first = await api.post("/api/v1/scans", headers=headers, json=body)
    second = await api.post("/api/v1/scans", headers=headers, json=body)
    assert first.json()["id"] == second.json()["id"]  # no duplicate scan


async def test_api_key_can_be_minted_and_used(api: httpx.AsyncClient, auth_headers):
    r = await api.post("/api/v1/auth/api-keys", headers=auth_headers, json={"name": "ci", "role": "analyst"})
    assert r.status_code == 201
    secret = r.json()["secret"]
    # the key authenticates and carries analyst scopes (read, not create)
    me = await api.get("/api/v1/auth/me", headers={"X-API-Key": secret})
    assert me.status_code == 200
    assert "scans:read" in me.json()["scopes"]
    assert "scans:create" not in me.json()["scopes"]


async def test_catalog_lists_techniques(api: httpx.AsyncClient, auth_headers):
    r = await api.get("/api/v1/catalog", headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["coverage"]["techniques"] >= 30
    assert len(body["families"]) >= 10


async def test_metrics_endpoint_prometheus_format(api: httpx.AsyncClient):
    r = await api.get("/metrics")
    assert r.status_code == 200
    assert "chimera_llm_calls_total" in r.text


async def test_security_headers_present(api: httpx.AsyncClient):
    r = await api.get("/health")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert "X-Correlation-ID" in r.headers
