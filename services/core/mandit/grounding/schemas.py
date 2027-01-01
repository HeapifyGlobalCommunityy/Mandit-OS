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


@dataclass(frozen=True)
class ProposalCreate:
    """Service-layer input for creating a purchase proposal (modules/03 section 3)."""

    transaction_id: str
    mandate_id: str
    checkout_id: str
    payment_method: str
    stated: dict[str, Any]
    source_ids: tuple[str, ...] = ()
    alternatives_seen: tuple[dict[str, Any], ...] = ()
    rationale_untrusted: str | None = None


@dataclass(frozen=True)
class Proposal:
    """Persisted purchase proposal consumed by Grounding, Policy, Tokens, and Payments."""

    proposal_id: str
    transaction_id: str
    mandate_id: str
    agent_id: str
    agent_key_thumbprint: str
    checkout_id: str
    checkout_hash: str
    payment_method: str
    stated: dict[str, Any]
    source_ids: tuple[str, ...]
    alternatives_seen: tuple[dict[str, Any], ...]
    rationale_untrusted: str | None
    proposal_hash: str
    status: str
    created_at: datetime

    @property
    def rail(self) -> str:
        """Map proposal payment_method to Team 4 TokenService rail."""
        if self.payment_method in ("CARD_TOKEN", "CARD"):
            return "CARD"
        if self.payment_method == "UPI":
            return "UPI"
        return self.payment_method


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


class ProposalStatedModel(BaseModel):
    """Agent-stated purchase claims (recorded as claims only, never treated as authoritative)."""

    model_config = ConfigDict(extra="allow")

    amount_minor: int = Field(gt=0)
    currency: str = Field(min_length=3, max_length=3, pattern=r"^[A-Z]{3}$")
    merchant_id: str = Field(min_length=1, max_length=128)
    product_title: str | None = None
    sku: str | None = None
    delivery_eta_days: int | None = Field(default=None, ge=0)
    returns_window_days: int | None = Field(default=None, ge=0)


class ProposalAlternativeModel(BaseModel):
    """An alternative item the agent observed (used by selection sanity checks)."""

    model_config = ConfigDict(extra="allow")

    merchant_id: str = Field(min_length=1, max_length=128)
    sku: str = Field(min_length=1, max_length=128)
    price_minor: int | None = Field(default=None, gt=0)
    content_id: str | None = None


class ProposalCreateRequest(BaseModel):
    """HTTP request body for POST /v1/proposals (modules/03 section 6.1)."""

    model_config = ConfigDict(extra="forbid")

    transaction_id: str = Field(min_length=1, max_length=128)
    mandate_id: str = Field(min_length=1, max_length=128)
    checkout_id: str = Field(min_length=1, max_length=128)
    payment_method: str = Field(min_length=1, max_length=64)
    stated: ProposalStatedModel
    source_ids: list[str] = Field(default_factory=list)
    alternatives_seen: list[ProposalAlternativeModel] = Field(default_factory=list)
    rationale_untrusted: str | None = None

    def to_domain(self) -> ProposalCreate:
        return ProposalCreate(
            transaction_id=self.transaction_id,
            mandate_id=self.mandate_id,
            checkout_id=self.checkout_id,
            payment_method=self.payment_method,
            stated=self.stated.model_dump(exclude_none=True),
            source_ids=tuple(self.source_ids),
            alternatives_seen=tuple(
                a.model_dump(exclude_none=True) for a in self.alternatives_seen
            ),
            rationale_untrusted=self.rationale_untrusted,
        )


class ProposalCreateResponse(BaseModel):
    """HTTP 201 response body for POST /v1/proposals."""

    proposal_id: str
    proposal_hash: str
    checkout_hash: str
    status: str
    created_at: datetime

    @classmethod
    def from_domain(cls, proposal: Proposal) -> ProposalCreateResponse:
        return cls(
            proposal_id=proposal.proposal_id,
            proposal_hash=proposal.proposal_hash,
            checkout_hash=proposal.checkout_hash,
            status=proposal.status,
            created_at=proposal.created_at,
        )


class ProposalResponse(BaseModel):
    """HTTP 200 response body for GET /v1/proposals/{proposal_id}."""

    proposal_id: str
    transaction_id: str
    mandate_id: str
    agent_id: str
    checkout_id: str
    checkout_hash: str
    payment_method: str
    stated: dict[str, Any]
    source_ids: list[str]
    alternatives_seen: list[dict[str, Any]]
    rationale_untrusted: str | None
    proposal_hash: str
    status: str
    created_at: datetime

    @classmethod
    def from_domain(cls, proposal: Proposal) -> ProposalResponse:
        return cls(
            proposal_id=proposal.proposal_id,
            transaction_id=proposal.transaction_id,
            mandate_id=proposal.mandate_id,
            agent_id=proposal.agent_id,
            checkout_id=proposal.checkout_id,
            checkout_hash=proposal.checkout_hash,
            payment_method=proposal.payment_method,
            stated=proposal.stated,
            source_ids=list(proposal.source_ids),
            alternatives_seen=list(proposal.alternatives_seen),
            rationale_untrusted=proposal.rationale_untrusted,
            proposal_hash=proposal.proposal_hash,
            status=proposal.status,
            created_at=proposal.created_at,
        )


class FactResponse(BaseModel):
    """HTTP 200 response body for GET /v1/facts/{fact_id}."""

    fact_id: str
    proposal_id: str
    claim_id: str
    statement: dict[str, Any]
    source_type: str
    source_ref: str
    source_hash: str
    observed_at: datetime
    status: str
    confidence: float
    created_at: datetime

    @classmethod
    def from_domain(cls, fact: Any) -> FactResponse:
        return cls(
            fact_id=fact.fact_id,
            proposal_id=fact.proposal_id,
            claim_id=fact.claim_id,
            statement=fact.statement,
            source_type=fact.source_type,
            source_ref=fact.source_ref,
            source_hash=fact.source_hash,
            observed_at=fact.observed_at,
            status=fact.status,
            confidence=fact.confidence,
            created_at=fact.created_at,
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


class MandateNotFoundError(GroundingError):
    def __init__(self, mandate_id: str) -> None:
        super().__init__(
            code="MANDATE_NOT_FOUND",
            message=f"Mandate {mandate_id!r} not found",
            status_code=404,
            details={"mandate_id": mandate_id},
        )


class ProposalNotFoundError(GroundingError):
    def __init__(self, proposal_id: str) -> None:
        super().__init__(
            code="NOT_FOUND",
            message=f"Proposal {proposal_id!r} not found",
            status_code=404,
            details={"proposal_id": proposal_id},
        )


class FactNotFoundError(GroundingError):
    def __init__(self, fact_id: str) -> None:
        super().__init__(
            code="NOT_FOUND",
            message=f"Fact {fact_id!r} not found",
            status_code=404,
            details={"fact_id": fact_id},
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
