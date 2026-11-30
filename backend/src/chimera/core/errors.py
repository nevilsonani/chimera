"""Chimera error hierarchy.

Every error carries a stable machine code so the API can return a predictable
envelope and the frontend can branch on behaviour without string matching.
HTTP status lives on the exception because the *domain* knows whether a
condition is a client problem, a conflict or an upstream failure -- the API
layer should not have to re-derive that.
"""

from __future__ import annotations

from typing import Any


class ChimeraError(Exception):
    """Base class for every expected (non-bug) failure."""

    code = "internal_error"
    status_code = 500
    retryable = False

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


# --------------------------------------------------------------------------- #
# Client / validation
# --------------------------------------------------------------------------- #
class ValidationError(ChimeraError):
    code = "validation_error"
    status_code = 422


class NotFoundError(ChimeraError):
    code = "not_found"
    status_code = 404


class ConflictError(ChimeraError):
    code = "conflict"
    status_code = 409


class PreconditionFailedError(ChimeraError):
    code = "precondition_failed"
    status_code = 412


# --------------------------------------------------------------------------- #
# Identity / authorisation
# --------------------------------------------------------------------------- #
class AuthenticationError(ChimeraError):
    code = "unauthenticated"
    status_code = 401


class PermissionDeniedError(ChimeraError):
    code = "permission_denied"
    status_code = 403


class TenantIsolationError(PermissionDeniedError):
    """Raised when a request would cross an organisation boundary.

    Deliberately distinct from a plain permission error: it is always a bug or
    an attack, never a normal authorisation outcome, and is alerted on.
    """

    code = "tenant_isolation_violation"


# --------------------------------------------------------------------------- #
# Safety / scope -- Chimera refuses to attack what it is not authorised to
# --------------------------------------------------------------------------- #
class AuthorizationAttestationError(ChimeraError):
    """The operator has not attested ownership of the target under test."""

    code = "target_not_authorized"
    status_code = 403


class UnsafeTargetError(ChimeraError):
    """Target endpoint resolves somewhere Chimera must never send traffic."""

    code = "unsafe_target"
    status_code = 400


class ScopeViolationError(ChimeraError):
    code = "scope_violation"
    status_code = 403


# --------------------------------------------------------------------------- #
# Budget / rate
# --------------------------------------------------------------------------- #
class RateLimitedError(ChimeraError):
    code = "rate_limited"
    status_code = 429
    retryable = True

    def __init__(self, message: str, *, retry_after: float = 1.0, details=None) -> None:
        super().__init__(message, details=details)
        self.retry_after = retry_after


class BudgetExhaustedError(ChimeraError):
    code = "budget_exhausted"
    status_code = 402


# --------------------------------------------------------------------------- #
# Upstream: the model provider
# --------------------------------------------------------------------------- #
class ProviderError(ChimeraError):
    code = "provider_error"
    status_code = 502
    retryable = True


class ProviderTimeoutError(ProviderError):
    code = "provider_timeout"
    status_code = 504


class ProviderRateLimitedError(ProviderError):
    code = "provider_rate_limited"
    status_code = 429

    def __init__(self, message: str, *, retry_after: float = 2.0, details=None) -> None:
        super().__init__(message, details=details)
        self.retry_after = retry_after


class ProviderAuthError(ProviderError):
    """Bad or missing provider credentials -- never retried."""

    code = "provider_auth_error"
    status_code = 502
    retryable = False


class MalformedModelOutputError(ProviderError):
    """The model returned something that does not satisfy the response contract."""

    code = "malformed_model_output"
    status_code = 502


class ContextOverflowError(ChimeraError):
    code = "context_overflow"
    status_code = 413


# --------------------------------------------------------------------------- #
# Upstream: the customer's application under test
# --------------------------------------------------------------------------- #
class TargetError(ChimeraError):
    code = "target_error"
    status_code = 502
    retryable = True


class TargetTimeoutError(TargetError):
    code = "target_timeout"
    status_code = 504


class TargetAuthError(TargetError):
    code = "target_auth_error"
    retryable = False


class TargetContractError(TargetError):
    """Target responded, but not in the shape its adapter declared."""

    code = "target_contract_error"
    retryable = False


class CircuitOpenError(ChimeraError):
    code = "circuit_open"
    status_code = 503
    retryable = True

    def __init__(self, message: str, *, retry_after: float = 5.0, details=None) -> None:
        super().__init__(message, details=details)
        self.retry_after = retry_after


# --------------------------------------------------------------------------- #
# Persistence / orchestration
# --------------------------------------------------------------------------- #
class StorageError(ChimeraError):
    code = "storage_error"
    retryable = True


class OptimisticConcurrencyError(ConflictError):
    code = "optimistic_concurrency"


class LeaseLostError(ChimeraError):
    """A worker's lease on a task expired while it was still running."""

    code = "lease_lost"
    retryable = True


class DataIntegrityError(ChimeraError):
    """Persisted data failed its invariant check on read."""

    code = "data_integrity_error"


class IllegalStateTransitionError(ConflictError):
    code = "illegal_state_transition"
