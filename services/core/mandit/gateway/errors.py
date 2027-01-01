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


_MANDATE_ERRORS = {
    "MANDATE_NOT_FOUND": (404, "Mandate does not exist"),
    "MANDATE_REVOKED": (410, "Mandate has been revoked"),
    "MANDATE_EXPIRED": (410, "Mandate has expired"),
    "MANDATE_NOT_YET_VALID": (422, "Mandate is not valid yet"),
    "MANDATE_SUPERSEDED": (410, "Mandate has changed; open a new transaction"),
    "MANDATE_EXHAUSTED": (422, "Mandate is exhausted"),
    "MANDATE_REJECTED": (422, "Mandate was rejected"),
    "AGENT_NOT_BOUND_TO_MANDATE": (403, "Mandate is not bound to this agent and key"),
}


def mandate_error(code: str) -> GatewayError:
    if code == "NOT_FOUND":
        code = "MANDATE_NOT_FOUND"
    if code not in _MANDATE_ERRORS:
        return unavailable("Mandate registry")
    status, message = _MANDATE_ERRORS[code]
    return GatewayError(status, code, message, reason_class="MANDATE")
