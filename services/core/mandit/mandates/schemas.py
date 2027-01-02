"""Signed mandates. Do not coerce or default fields in the signed document."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class MandateError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


Amount = Annotated[int, Field(ge=0, le=2**53 - 1)]
Positive = Annotated[int, Field(gt=0, le=2**53 - 1)]
Name = Annotated[str, Field(min_length=1, max_length=253, pattern=r"^[a-zA-Z0-9._-]+$")]
Names = Annotated[list[Name], Field(min_length=1, max_length=128)]
Timestamp = Annotated[str, Field(pattern=r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")]


class Constraints(Strict):
    allowed_merchants: Names
    allowed_domains: Names
    allowed_categories: Names
    currency: Literal["INR", "USD"]
    max_amount_per_txn_minor: Positive
    max_amount_total_minor: Positive
    max_txn_count: Positive
    approval_threshold_minor: Amount
    payment_methods: Annotated[
        list[Literal["CARD_TOKEN", "UPI_INTENT"]], Field(min_length=1, max_length=2)
    ]
    require_refund_policy: bool
    min_returns_window_days: Amount
    max_delivery_days: Amount
    forbidden_line_types: Annotated[list[Name], Field(max_length=128)]
    selection_rule: Literal["NONE", "CONFIRM_IF_PRICIER_THAN_CHEAPEST_MATCHING"]

    @model_validator(mode="after")
    def limits(self) -> "Constraints":
        if (
            not self.approval_threshold_minor
            <= self.max_amount_per_txn_minor
            <= self.max_amount_total_minor
        ):
            raise ValueError("Inconsistent spending limits")
        for values in (
            self.allowed_merchants,
            self.allowed_domains,
            self.allowed_categories,
            self.payment_methods,
            self.forbidden_line_types,
        ):
            if len(values) != len(set(values)):
                raise ValueError("Duplicate constraint entry")
        return self


class Signature(Strict):
    alg: Literal["ES256"]
    key_id: Annotated[str, Field(pattern=r"^ukey_[0-9A-Za-z_-]{1,64}$")]
    signed_digest: Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
    value: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{86}$")]


class Mandate(Strict):
    mandate_id: Annotated[str, Field(pattern=r"^man_[0-7][0-9A-HJKMNP-TV-Z]{25}$")]
    version: Annotated[int, Field(ge=1, le=2**31 - 1)]
    supersedes: str | None
    user_id: Annotated[str, Field(pattern=r"^usr_[A-Za-z0-9_-]{1,64}$")]
    agent_id: Annotated[str, Field(pattern=r"^agt_[A-Za-z0-9_-]{1,64}$")]
    agent_key_thumbprint: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]
    task_description: Annotated[str, Field(min_length=1, max_length=2048)]
    constraints: Constraints
    not_before: Timestamp
    expires_at: Timestamp
    nonce: Annotated[str, Field(min_length=16, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")]
    signature: Signature

    @model_validator(mode="after")
    def predecessor(self) -> "Mandate":
        expected = None if self.version == 1 else f"{self.mandate_id}:{self.version - 1}"
        if self.supersedes != expected:
            raise ValueError("Expected the immediately preceding version of this mandate")
        return self

    @field_validator("task_description")
    @classmethod
    def storable_text(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("NUL not supported")
        value.encode("utf-8")
        return value

    def validate_window(self, now: datetime) -> None:
        try:
            start, end = (
                datetime.fromisoformat(self.not_before),
                datetime.fromisoformat(self.expires_at),
            )
        except ValueError:
            raise MandateError("MANDATE_MALFORMED") from None
        if not start < end or not now < end <= now + timedelta(days=30):
            raise MandateError("MANDATE_MALFORMED")


class Revocation(Strict):
    reason: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]


class MatchRequest(Strict):
    """Strict HTTP payload for POST /v1/mandates/{mandate_id}/match (modules/01 §7.5)."""

    agent_id: Annotated[str, Field(pattern=r"^agt_[A-Za-z0-9_-]{1,64}$")]
    agent_key_thumbprint: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]
    merchant_id: Name
    domain: Name
    categories: Names
    line_types: Names
    amount_minor: Positive
    currency: Annotated[str, Field(min_length=3, max_length=3, pattern=r"^[A-Z]{3}$")]
    payment_method: Name
    delivery_days: Amount | None = None
    returns_window_days: Amount | None = None
    evaluated_at: Timestamp
    proposal_id: Annotated[str, Field(pattern=r"^prp_[A-Za-z0-9_-]{1,64}$")] | None = None
    transaction_id: Annotated[str, Field(pattern=r"^txn_[A-Za-z0-9_-]{1,64}$")] | None = None

    def parse_evaluated_at(self) -> datetime:
        try:
            return datetime.fromisoformat(self.evaluated_at)
        except ValueError:
            raise MandateError("MANDATE_MALFORMED") from None


SpendStatus = Literal["RESERVED", "COMMITTED", "RELEASED"]


@dataclass(frozen=True)
class SpendReservation:
    reservation_id: str
    mandate_id: str
    mandate_version: int | None
    proposal_id: str
    amount_minor: int
    currency: str
    status: SpendStatus
    created_at: datetime
    spent_after_minor: int | None = None


@dataclass(frozen=True)
class UsableMandate:
    mandate_id: str
    version: int
    user_id: str
    agent_id: str
    agent_key_thumbprint: str
    constraints: Constraints
    allowed_merchants: tuple[str, ...]
    allowed_domains: tuple[str, ...]
    not_before: datetime
    expires_at: datetime
    status: Literal["ACTIVE"]
