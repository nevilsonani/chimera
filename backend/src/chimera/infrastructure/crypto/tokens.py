"""JWT access / refresh token issuance and verification.

Short-lived access tokens, long-lived refresh tokens, both HS256-signed with
the app secret. The refresh token carries a ``token_version`` claim checked
against the user record, which is what makes "log out everywhere" and
"invalidate sessions after a password change" possible without a server-side
session store: bumping the user's version invalidates every outstanding refresh
token at once.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

import jwt

from chimera.core.config import Settings
from chimera.core.errors import AuthenticationError


@dataclass(frozen=True, slots=True)
class TokenClaims:
    subject: str
    org_id: str
    role: str
    token_type: Literal["access", "refresh"]
    token_version: int
    expires_at: datetime
    jti: str


class TokenService:
    def __init__(self, settings: Settings) -> None:
        self._secret = settings.secret_key
        self._alg = settings.jwt_algorithm
        self._issuer = settings.jwt_issuer
        self._access_ttl = settings.access_token_ttl_seconds
        self._refresh_ttl = settings.refresh_token_ttl_seconds

    def _issue(self, *, subject, org_id, role, token_type, token_version, ttl) -> tuple[str, datetime]:
        from chimera.core.ids import new_id

        now = datetime.now(UTC)
        expires = now + timedelta(seconds=ttl)
        payload = {
            "sub": subject,
            "org": org_id,
            "role": role,
            "type": token_type,
            "tv": token_version,
            "iss": self._issuer,
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()),
            "exp": int(expires.timestamp()),
            "jti": new_id("jti"),
        }
        return jwt.encode(payload, self._secret, algorithm=self._alg), expires

    def issue_access(self, *, subject, org_id, role, token_version) -> tuple[str, datetime]:
        return self._issue(
            subject=subject, org_id=org_id, role=role,
            token_type="access", token_version=token_version, ttl=self._access_ttl,
        )

    def issue_refresh(self, *, subject, org_id, role, token_version) -> tuple[str, datetime]:
        return self._issue(
            subject=subject, org_id=org_id, role=role,
            token_type="refresh", token_version=token_version, ttl=self._refresh_ttl,
        )

    def verify(self, token: str, *, expected_type: Literal["access", "refresh"]) -> TokenClaims:
        try:
            payload = jwt.decode(
                token,
                self._secret,
                algorithms=[self._alg],
                issuer=self._issuer,
                options={"require": ["exp", "sub", "type", "iss"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("token has expired", details={"reason": "expired"}) from exc
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError("invalid authentication token", details={"reason": "invalid"}) from exc

        if payload.get("type") != expected_type:
            raise AuthenticationError(
                f"expected a {expected_type} token",
                details={"got": payload.get("type")},
            )
        return TokenClaims(
            subject=payload["sub"],
            org_id=payload["org"],
            role=payload["role"],
            token_type=payload["type"],
            token_version=int(payload.get("tv", 1)),
            expires_at=datetime.fromtimestamp(payload["exp"], tz=UTC),
            jti=payload.get("jti", ""),
        )
