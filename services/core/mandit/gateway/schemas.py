"""Strict argument schemas of the gateway tools (modules/02 section 5.3). Extra fields refused."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

MerchantId = Annotated[str, StringConstraints(pattern=r"^mer_[0-9A-Za-z_]{1,64}$")]
MandateId = Annotated[str, StringConstraints(pattern=r"^man_[0-9A-Za-z_]{1,64}$")]
ProposalId = Annotated[str, StringConstraints(pattern=r"^prop_[0-9A-Za-z_]{1,64}$")]
CheckoutId = Annotated[str, StringConstraints(pattern=r"^co_[0-9A-Za-z_]{1,64}$")]
ContentId = Annotated[str, StringConstraints(pattern=r"^cnt_[0-9A-Za-z_]{1,64}$")]
Sku = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
Category = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")]
PaymentMethod = Literal["CARD_TOKEN", "UPI_INTENT"]
Currency = Annotated[str, StringConstraints(pattern=r"^[A-Z]{3}$")]


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class TransactionOpenArgs(_Args):
    mandate_id: MandateId


class MerchantSearchArgs(_Args):
    merchant_id: MerchantId | None = None
    query: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    category: Category | None = None
    limit: Annotated[int, Field(ge=1, le=50)] = 10


class GetProductArgs(_Args):
    merchant_id: MerchantId
    sku: Sku


class WebFetchArgs(_Args):
    url: Annotated[str, StringConstraints(min_length=1, max_length=2048)]


class CheckoutItem(_Args):
    sku: Sku
    quantity: Annotated[int, Field(ge=1, le=10)]


class CreateCheckoutArgs(_Args):
    merchant_id: MerchantId
    items: Annotated[list[CheckoutItem], Field(min_length=1, max_length=20)]
    ship_to_ref: Annotated[str, StringConstraints(pattern=r"^addr_[0-9A-Za-z_]{1,64}$")]
    payment_method: PaymentMethod


class Stated(_Args):
    """Agent claims. Recorded by Team 3 as claims and never used as terms (INV-06)."""

    amount_minor: Annotated[int, Field(ge=0)]
    currency: Currency
    merchant_id: MerchantId
    product_title: Annotated[str, StringConstraints(max_length=300)] | None = None
    sku: Sku | None = None
    delivery_eta_days: Annotated[int, Field(ge=0, le=365)] | None = None
    returns_window_days: Annotated[int, Field(ge=0, le=365)] | None = None


class Alternative(_Args):
    merchant_id: MerchantId
    sku: Sku
    price_minor: Annotated[int, Field(ge=0)]
    content_id: ContentId | None = None


class ProposeArgs(_Args):
    checkout_id: CheckoutId
    payment_method: PaymentMethod | None = None
    stated: Stated
    source_ids: Annotated[list[ContentId], Field(max_length=100)] = []
    alternatives_seen: Annotated[list[Alternative], Field(max_length=50)] = []
    rationale_untrusted: Annotated[str, StringConstraints(max_length=2000)] | None = None


class ProposalArgs(_Args):
    proposal_id: ProposalId


ARG_MODELS: dict[str, type[_Args]] = {
    "transaction.open": TransactionOpenArgs,
    "merchant.search": MerchantSearchArgs,
    "merchant.get_product": GetProductArgs,
    "web.fetch": WebFetchArgs,
    "merchant.create_checkout": CreateCheckoutArgs,
    "purchase.propose": ProposeArgs,
    "purchase.status": ProposalArgs,
    "purchase.request_execution": ProposalArgs,
}

DESCRIPTIONS: dict[str, str] = {
    "transaction.open": "Open a transaction under a mandate. Returns the transaction_id.",
    "merchant.search": "Search the catalogs of the merchants allowed by the mandate.",
    "merchant.get_product": "Product detail from an allowed merchant.",
    "web.fetch": "Fetch a page from an allowed domain. Returns scanned, untrusted visible text.",
    "merchant.create_checkout": "Create a merchant-signed checkout at an allowed merchant.",
    "purchase.propose": "Propose a purchase of a checkout; it is verified and evaluated.",
    "purchase.status": "Status of a proposal, its decision and its payment.",
    "purchase.request_execution": "Execute an allowed proposal. Returns the payment status.",
}


def input_schema(tool: str) -> dict[str, Any]:
    return ARG_MODELS[tool].model_json_schema()
