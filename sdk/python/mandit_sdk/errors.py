"""Typed exceptions mapped from Mandit error codes (modules/01 section 5.4)."""

from __future__ import annotations

from typing import Any


class ManditError(Exception):
    """Base error raised for Mandit API failures and client-side protocol errors."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status_code: int | None = None,
        request_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.request_id = request_id
        self.details = dict(details) if details else {}


class AuthenticationError(ManditError):
    """KYA challenge, token, key binding, or revocation error."""


class SignatureError(ManditError):
    """RFC 9421 request signature, timestamp, nonce, or Content-Digest error."""


class AuthorizationError(ManditError):
    """Scope, principal, or mandate-binding authorization failure."""


class MandateError(ManditError):
    """Mandate state, matching, cap, or registry failure."""


class ValidationError(ManditError):
    """Malformed request or tool arguments."""


class NotFoundError(ManditError):
    """Target resource or tool does not exist."""


class ConflictError(ManditError):
    """Idempotency or state conflict."""


class RateLimitError(ManditError):
    """Gateway or endpoint rate limit exceeded."""


class DependencyUnavailableError(ManditError):
    """Upstream service or storage dependency unavailable."""


class ServerError(ManditError):
    """Unexpected server-side 5xx failure."""


class TransportError(ManditError):
    """Network or transport failure before receiving a valid API response."""


_AUTH_CODES = frozenset(
    {
        "UNAUTHENTICATED",
        "CHALLENGE_INVALID",
        "KYA_TOKEN_INVALID",
        "KYA_TOKEN_EXPIRED",
        "AGENT_REVOKED",
        "OPERATOR_NOT_VERIFIED",
        "KEY_NOT_ACTIVE",
        "KEY_NOT_BOUND",
    }
)
_SIGNATURE_CODES = frozenset(
    {
        "SIGNATURE_MISSING",
        "SIGNATURE_INVALID",
        "TIMESTAMP_OUT_OF_WINDOW",
        "NONCE_REPLAYED",
        "CONTENT_DIGEST_MISMATCH",
    }
)
_AUTHORIZATION_CODES = frozenset(
    {
        "FORBIDDEN",
        "SCOPE_DENIED",
        "AGENT_NOT_BOUND_TO_MANDATE",
    }
)
_MANDATE_CODES = frozenset(
    {
        "MANDATE_MALFORMED",
        "MANDATE_EXPIRED",
        "MANDATE_REVOKED",
        "MANDATE_SUPERSEDED",
        "MANDATE_NOT_YET_VALID",
        "MANDATE_EXHAUSTED",
        "MANDATE_REJECTED",
        "MANDATE_SIGNATURE_INVALID",
        "OVER_TXN_CAP",
        "OVER_TOTAL_CAP",
        "TXN_COUNT_EXCEEDED",
        "CURRENCY_MISMATCH",
        "MERCHANT_NOT_IN_REGISTRY",
    }
)
_VALIDATION_CODES = frozenset({"VALIDATION_ERROR", "TOOL_ARGS_INVALID"})


def exception_for_error(
    code: str,
    message: str,
    *,
    status_code: int | None = None,
    request_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> ManditError:
    """Return the most specific typed exception for a Mandit error code."""
    cls: type[ManditError] = ManditError
    if code in _AUTH_CODES:
        cls = AuthenticationError
    elif code in _SIGNATURE_CODES:
        cls = SignatureError
    elif code in _AUTHORIZATION_CODES:
        cls = AuthorizationError
    elif code in _MANDATE_CODES:
        cls = MandateError
    elif code in _VALIDATION_CODES:
        cls = ValidationError
    elif code == "NOT_FOUND":
        cls = NotFoundError
    elif code == "CONFLICT":
        cls = ConflictError
    elif code == "RATE_LIMITED":
        cls = RateLimitError
    elif code == "DEPENDENCY_UNAVAILABLE":
        cls = DependencyUnavailableError
    elif code == "INTERNAL_ERROR" or (status_code is not None and status_code >= 500):
        cls = ServerError
    elif status_code == 401:
        cls = AuthenticationError
    elif status_code == 403:
        cls = AuthorizationError
    elif status_code == 404:
        cls = NotFoundError
    elif status_code == 409:
        cls = ConflictError
    elif status_code == 429:
        cls = RateLimitError
    return cls(
        code,
        message,
        status_code=status_code,
        request_id=request_id,
        details=details,
    )
