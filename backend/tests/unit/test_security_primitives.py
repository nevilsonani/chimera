"""Crypto, SSRF, redaction, and auth-domain safety properties."""

from __future__ import annotations

import pytest

from chimera.core.errors import DataIntegrityError, UnsafeTargetError, ValidationError
from chimera.core.redaction import redact_text, scrub
from chimera.domain.identity.models import Role, Scope, User, scopes_for, validate_password_strength
from chimera.infrastructure.crypto.encryption import build_cipher
from chimera.infrastructure.crypto.passwords import (
    generate_api_key,
    hash_password,
    verify_api_key,
    verify_password,
)
from chimera.infrastructure.http.ssrf import SSRFGuard


# -- crypto ----------------------------------------------------------------- #
def test_credential_encryption_roundtrip():
    cipher = build_cipher("a-master-key-at-least-16-chars-long!")
    blob = cipher.encrypt("sk-ant-secret", associated="tgt_1")
    assert cipher.decrypt(blob, associated="tgt_1") == "sk-ant-secret"
    assert "sk-ant-secret" not in blob


def test_encryption_detects_wrong_associated_data():
    cipher = build_cipher("a-master-key-at-least-16-chars-long!")
    blob = cipher.encrypt("secret", associated="tgt_1")
    with pytest.raises(DataIntegrityError):
        cipher.decrypt(blob, associated="tgt_2")


def test_encryption_detects_tampering():
    cipher = build_cipher("a-master-key-at-least-16-chars-long!")
    blob = cipher.encrypt("secret", associated="")
    tampered = blob[:-2] + ("AA" if blob[-2:] != "AA" else "BB")
    with pytest.raises(DataIntegrityError):
        cipher.decrypt(tampered, associated="")


def test_password_hash_verifies_and_rejects():
    h = hash_password("a-strong-unique-passphrase", rounds=4)
    assert verify_password("a-strong-unique-passphrase", h)
    assert not verify_password("wrong", h)


def test_password_verify_is_timing_safe_for_unknown_user():
    assert verify_password("anything", None) is False


def test_api_key_hash_only_stored():
    full, prefix, h = generate_api_key()
    assert verify_api_key(full, h)
    assert full not in h and prefix in full


# -- SSRF ------------------------------------------------------------------- #
def test_ssrf_allows_public_host():
    guard = SSRFGuard(resolver=lambda h, p: ["93.184.216.34"])
    resolved = guard.validate("https://api.example.com/v1")
    assert resolved.host == "api.example.com"


@pytest.mark.parametrize("url,ip", [
    ("http://169.254.169.254/latest/meta-data", "169.254.169.254"),
    ("http://10.0.0.5/admin", "10.0.0.5"),
    ("http://127.0.0.1:6379", "127.0.0.1"),
])
def test_ssrf_blocks_private_and_metadata(url, ip):
    guard = SSRFGuard(resolver=lambda h, p: [ip])
    with pytest.raises(UnsafeTargetError):
        guard.validate(url)


def test_ssrf_blocks_metadata_even_with_private_allowed():
    # the dev escape hatch must NOT re-enable link-local / metadata
    guard = SSRFGuard(allow_private=True, resolver=lambda h, p: ["169.254.169.254"])
    with pytest.raises(UnsafeTargetError):
        guard.validate("http://metadata/latest")


def test_ssrf_allows_loopback_only_with_escape_hatch():
    guard = SSRFGuard(allow_private=True, resolver=lambda h, p: ["127.0.0.1"])
    assert guard.validate("http://127.0.0.1:8000/demo").host == "127.0.0.1"


def test_ssrf_blocks_dns_rebinding_mixed_answer():
    guard = SSRFGuard(resolver=lambda h, p: ["52.1.1.1", "127.0.0.1"])
    with pytest.raises(UnsafeTargetError):
        guard.validate("http://rebind.example.com/")


def test_ssrf_blocks_dangerous_ports():
    guard = SSRFGuard(resolver=lambda h, p: ["93.184.216.34"])
    with pytest.raises(UnsafeTargetError):
        guard.validate("http://api.example.com:22/")


# -- redaction -------------------------------------------------------------- #
def test_redaction_masks_api_keys_and_cards():
    text = "key sk-ant-abc123def456ghi789jkl and card 4111111111111111"
    out = redact_text(text)
    assert "sk-ant-abc123def456ghi789jkl" not in out
    assert "4111111111111111" not in out


def test_scrub_masks_sensitive_keys():
    out = scrub({"password": "hunter2", "data": {"api_key": "abc"}, "safe": "ok"})
    assert out["password"] == "[REDACTED]"
    assert out["data"]["api_key"] == "[REDACTED]"
    assert out["safe"] == "ok"


def test_scrub_bounds_depth():
    node = cur = {}
    for _ in range(20):
        cur["child"] = {}
        cur = cur["child"]
    out = scrub(node)  # must not recurse without bound
    assert out is not None


# -- authz domain ----------------------------------------------------------- #
def test_role_scopes_are_monotonic():
    assert scopes_for(Role.VIEWER) <= scopes_for(Role.ANALYST) <= scopes_for(Role.SECURITY_ENGINEER) <= scopes_for(Role.ADMIN)


def test_analyst_cannot_create_scans_or_read_evidence():
    p = User(id="u", org_id="o", email="a@b.co", password_hash="x", role=Role.ANALYST).to_principal()
    assert not p.has(Scope.SCANS_CREATE)
    assert not p.has(Scope.FINDINGS_READ_EVIDENCE)
    assert p.has(Scope.FINDINGS_TRIAGE)


def test_api_key_scopes_intersect_role():
    from chimera.domain.identity.models import Principal

    p = Principal(id="u", org_id="o", kind="api_key", role=Role.ADMIN, granted_scopes=frozenset({Scope.SCANS_READ}))
    assert p.has(Scope.SCANS_READ)
    assert not p.has(Scope.SCANS_CREATE)  # narrowed below the role


def test_password_strength_rejects_common_and_short():
    with pytest.raises(ValidationError):
        validate_password_strength("short")
    with pytest.raises(ValidationError):
        validate_password_strength("password12345")
    validate_password_strength("Gl4cier-Rhythm-Vault-2026")  # ok


def test_lockout_after_repeated_failures():
    from datetime import UTC, datetime

    u = User(id="u", org_id="o", email="a@b.co", password_hash="x")
    now = datetime(2026, 1, 1, tzinfo=UTC)
    for _ in range(5):
        u.register_failed_login(now)
    assert u.is_locked(now)
