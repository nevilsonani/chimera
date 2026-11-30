"""Password hashing and API-key secret handling.

bcrypt for passwords (slow, salted, memory-cheap enough to run per login);
SHA-256 for API-key secrets because those are already high-entropy random
tokens where a fast indexed lookup matters and a slow KDF buys nothing.

Verification is written to run in roughly constant time with respect to whether
the user exists, so the login endpoint does not leak account existence through
response timing.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

import bcrypt

_DUMMY_HASH = bcrypt.hashpw(b"chimera-timing-equaliser", bcrypt.gensalt(rounds=12))


def hash_password(password: str, *, rounds: int = 12) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds)).decode("ascii")


def verify_password(password: str, hashed: str | None) -> bool:
    """Constant-ish time: always perform a bcrypt comparison.

    When ``hashed`` is None (unknown user) we still check against a dummy hash
    so an attacker cannot distinguish "no such user" from "wrong password" by
    timing the response.
    """
    candidate = (hashed or "").encode("ascii") if hashed else _DUMMY_HASH
    try:
        result = bcrypt.checkpw(password.encode("utf-8"), candidate)
    except ValueError:
        result = False
    return result and hashed is not None


def generate_api_key(prefix: str = "chk") -> tuple[str, str, str]:
    """Return ``(full_secret, public_prefix, sha256_hash)``.

    The full secret is shown to the user exactly once. Only the hash is stored;
    the short public prefix is kept in cleartext for display and indexed lookup.
    """
    body = secrets.token_urlsafe(32)
    public = secrets.token_hex(4)
    full = f"{prefix}_{public}_{body}"
    return full, f"{prefix}_{public}", hash_api_key(full)


def hash_api_key(full_secret: str) -> str:
    return hashlib.sha256(full_secret.encode("utf-8")).hexdigest()


def verify_api_key(full_secret: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_api_key(full_secret), stored_hash)


def extract_prefix(full_secret: str) -> str | None:
    parts = full_secret.split("_")
    if len(parts) < 3:
        return None
    return f"{parts[0]}_{parts[1]}"
