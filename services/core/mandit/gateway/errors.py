"""The one error type of the gateway pipeline. Codes are registered in REFERENCE Appendix B."""

from __future__ import annotations

from typing import Any

# Identity codes answered with 403; every other identity failure is 401 (Appendix B).
_IDENTITY_FORBIDDEN = frozenset(
    {"KEY_NOT_ACTIVE", "AGENT_REVOKED", "OPERATOR_NOT_VERIFIED", "SCOPE_DENIED"}
)


class GatewayError(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        reason_class: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.reason_class = reason_class
        self.details = details or {}


def unavailable(what: str) -> GatewayError:
    return GatewayError(503, "DEPENDENCY_UNAVAILABLE", f"{what} is unavailable")


def identity_error(code: str, message: str) -> GatewayError:
    status = 403 if code in _IDENTITY_FORBIDDEN else 401
    return GatewayError(status, code, message, reason_class="IDENTITY")
