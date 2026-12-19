"""Domain schemas, Pydantic HTTP contracts, and exceptions for Grounding."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


@dataclass(frozen=True)
class CheckoutSnapshot:
    """Verified merchant-signed checkout snapshot persisted by Team 3.

    Preserves all attributes consumed by Team 4 (Policy, Tokens, Payments).
    """

    snapshot_id: str
    checkout_id: str
    checkout_hash: str
    merchant_id: str
    merchant_domain: str
    payee_id: str
    amount_minor: int
    currency: str
    merchant_signature_valid: bool
    expires_at: datetime
    transaction_id: str
    kid: str
    signed_jws: str
    payload: dict[str, Any]
    created_at: datetime

    def __post_init__(self) -> None:
        if self.expires_at.tzinfo is None:
            raise ValueError("checkout.expires_at must be timezone-aware")
        if isinstance(self.amount_minor, bool) or self.amount_minor <= 0:
            raise ValueError(f"checkout.amount_minor must be positive, got {self.amount_minor}")

    @property
    def total_minor(self) -> int:
        return self.amount_minor

    @property
    def lines(self) -> tuple[dict[str, Any], ...]:
        raw_lines = self.payload.get("lines")
        return tuple(raw_lines) if isinstance(raw_lines, list) else ()

    @property
    def delivery(self) -> dict[str, Any]:
        raw_delivery = self.payload.get("delivery")
        return dict(raw_delivery) if isinstance(raw_delivery, dict) else {}

    @property
    def returns(self) -> dict[str, Any]:
        raw_returns = self.payload.get("returns")
        return dict(raw_returns) if isinstance(raw_returns, dict) else {}


class CheckoutSnapshotCreateRequest(BaseModel):
    """HTTP request body for POST /v1/checkouts/snapshots."""

    model_config = ConfigDict(extra="forbid")

    signed_checkout: str = Field(min_length=1, description="Compact EdDSA JWS from the merchant")
    merchant_id: str = Field(min_length=1, max_length=128)
    transaction_id: str = Field(min_length=1, max_length=128)


class CheckoutSnapshotResponse(BaseModel):
    """HTTP response body for checkout snapshot creation and retrieval."""

    snapshot_id: str
    checkout_id: str
    transaction_id: str
    merchant_id: str
    merchant_domain: str
    payee_id: str
    amount_minor: int
    currency: str
    checkout_hash: str
    kid: str
    merchant_signature_valid: bool
    expires_at: datetime
    created_at: datetime
    payload: dict[str, Any]

    @classmethod
    def from_domain(cls, snap: CheckoutSnapshot) -> CheckoutSnapshotResponse:
        return cls(
            snapshot_id=snap.snapshot_id,
            checkout_id=snap.checkout_id,
            transaction_id=snap.transaction_id,
            merchant_id=snap.merchant_id,
            merchant_domain=snap.merchant_domain,
            payee_id=snap.payee_id,
            amount_minor=snap.amount_minor,
            currency=snap.currency,
            checkout_hash=snap.checkout_hash,
            kid=snap.kid,
            merchant_signature_valid=snap.merchant_signature_valid,
            expires_at=snap.expires_at,
            created_at=snap.created_at,
            payload=snap.payload,
        )


class GroundingError(Exception):
    """Base exception for Grounding errors mapped to REFERENCE.md §7.6."""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or {}


class MerchantNotInRegistryError(GroundingError):
    def __init__(self, merchant_id: str) -> None:
        super().__init__(
            code="MERCHANT_NOT_IN_REGISTRY",
            message=f"Merchant {merchant_id!r} is not in the registry",
            status_code=404,
            details={"merchant_id": merchant_id},
        )


class MerchantSuspendedError(GroundingError):
    def __init__(self, merchant_id: str) -> None:
        super().__init__(
            code="MERCHANT_SUSPENDED",
            message=f"Merchant {merchant_id!r} is suspended",
            status_code=422,
            details={"merchant_id": merchant_id},
        )


class CheckoutSignatureInvalidError(GroundingError):
    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            code="CHECKOUT_SIGNATURE_INVALID",
            message=message,
            status_code=422,
            details=details,
        )


class CheckoutExpiredError(GroundingError):
    def __init__(self, checkout_id: str, expires_at: datetime) -> None:
        super().__init__(
            code="CHECKOUT_EXPIRED",
            message=f"Checkout {checkout_id!r} expired at {expires_at.isoformat()}",
            status_code=410,
            details={"checkout_id": checkout_id, "expires_at": expires_at.isoformat()},
        )


class CheckoutNotFoundError(GroundingError):
    def __init__(self, checkout_id: str) -> None:
        super().__init__(
            code="CHECKOUT_NOT_FOUND",
            message=f"Checkout {checkout_id!r} not found",
            status_code=404,
            details={"checkout_id": checkout_id},
        )


class CheckoutValidationError(GroundingError):
    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            code="VALIDATION_ERROR",
            message=message,
            status_code=400,
            details=details,
        )


class DependencyUnavailableError(GroundingError):
    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            code="DEPENDENCY_UNAVAILABLE",
            message=message,
            status_code=503,
            details=details,
        )
