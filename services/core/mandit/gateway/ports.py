"""What the gateway needs from other modules, as narrow protocols.

Each protocol mirrors the owning team's published interface (modules/01, 03, 04, 05). Adapters
that raise ``GatewayError`` translate the owner's errors into registered codes. Until a module
exists, ``adapters.py`` supplies a fixture or an adapter that fails closed with 503.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from mandit.grounding.interface import Merchant
from mandit.identity.interface import AgentContext
from mandit.safety.interface import BrowserObservations


@dataclass(frozen=True)
class GatewayRequest:
    """The raw agent request, as Team 1's ``verify_request`` needs it (RFC 9421 covers all)."""

    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes
    source_ip_hash: str | None = None


@dataclass(frozen=True)
class MandateView:
    """The mandate fields the gateway enforces (modules/01 section 7.1)."""

    mandate_id: str
    mandate_version: int
    user_id: str
    agent_id: str
    allowed_merchants: tuple[str, ...]
    allowed_domains: tuple[str, ...]


@dataclass(frozen=True)
class Transaction:
    transaction_id: str
    mandate_id: str
    mandate_version: int
    agent_id: str
    user_id: str
    status: str
    opened_at: datetime


@dataclass(frozen=True)
class FetchedPage:
    url: str  # final URL after redirects
    status_code: int
    mime_type: str
    body: bytes
    rendered: BrowserObservations | None = None  # set by the browser fetcher only


@dataclass(frozen=True)
class CheckoutSnapshot:
    """Returned by Team 3 ``store_checkout`` after it verified the merchant signature."""

    checkout_id: str
    checkout_hash: str
    merchant_id: str
    total_minor: int
    currency: str
    expires_at: str
    lines: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class ProposalCreate:
    transaction_id: str
    mandate_id: str
    checkout_id: str
    payment_method: str | None
    stated: dict[str, Any]
    source_ids: tuple[str, ...]
    alternatives_seen: tuple[dict[str, Any], ...]
    rationale_untrusted: str | None


@dataclass(frozen=True)
class ProposalView:
    proposal_id: str
    transaction_id: str
    agent_id: str
    status: str


@dataclass(frozen=True)
class DecisionView:
    decision_id: str
    outcome: str  # ALLOW | STEP_UP | RETRIEVE_MORE | BLOCK
    reason_class: str | None = None
    confirmation_id: str | None = None


@dataclass(frozen=True)
class PaymentView:
    """Never carries the payment token (INV-09)."""

    payment_id: str
    status: str


@dataclass(frozen=True)
class ToolCallRecord:
    """A row of ``tool_calls`` (migration 0002)."""

    tool_call_id: str
    transaction_id: str | None
    agent_id: str
    tool_name: str
    args_hash: str
    args: dict[str, Any]
    outcome: str  # OK | DENIED | ERROR
    deny_code: str | None
    latency_ms: int
    created_at: datetime = field(compare=False)


class RequestVerifier(Protocol):
    """Team 1 ``IdentityService.verify_request``. Raises ``GatewayError`` on any failure."""

    async def verify_request(self, request: GatewayRequest) -> AgentContext: ...


class MandateProvider(Protocol):
    async def assert_usable(
        self, mandate_id: str, agent: AgentContext, *, expected_version: int | None = None
    ) -> MandateView: ...


class TransactionStore(Protocol):
    async def open(self, mandate: MandateView, agent: AgentContext) -> Transaction: ...

    async def get(self, transaction_id: str) -> Transaction | None: ...


class MerchantDirectoryPort(Protocol):
    async def get_merchant(self, merchant_id: str) -> Merchant | None: ...


class MerchantClient(Protocol):
    """Mock merchant API (modules/03 section 4). Base URLs come from the registry only."""

    async def search(
        self, merchant: Merchant, query: str, category: str | None, limit: int
    ) -> FetchedPage: ...

    async def get_product(self, merchant: Merchant, sku: str) -> FetchedPage: ...

    async def create_checkout(self, merchant: Merchant, body: dict[str, Any]) -> str:
        """Returns the merchant-signed checkout (compact JWS)."""
        ...


FetchTargetCheck = Callable[[str], Awaitable[str]]


class PageFetcher(Protocol):
    async def fetch(self, url: str, check_target: FetchTargetCheck) -> FetchedPage:
        """Validate each complete URL before DNS; the check returns its authorized host."""
        ...


class CheckoutStore(Protocol):
    """Team 3 ``store_checkout``: verifies the signature, stores the snapshot."""

    async def store_checkout(
        self, signed_checkout: str, merchant_id: str, transaction_id: str
    ) -> CheckoutSnapshot: ...


class ProposalService(Protocol):
    """Team 3 ``create_proposal``, ``verify`` and proposal lookup."""

    async def create_proposal(self, req: ProposalCreate, agent: AgentContext) -> ProposalView: ...

    async def verify(self, proposal_id: str) -> None: ...

    async def get(self, proposal_id: str) -> ProposalView | None: ...


class DecisionPort(Protocol):
    """Team 4 ``DecisionService``. RETRIEVE_MORE re-verification happens inside ``evaluate``."""

    async def evaluate(self, proposal_id: str) -> DecisionView: ...

    async def latest_for_proposal(self, proposal_id: str) -> DecisionView | None: ...


class PaymentPort(Protocol):
    """Team 4 ``PaymentOrchestrator``."""

    async def execute(self, proposal_id: str, idempotency_key: str) -> PaymentView: ...

    async def get_by_proposal(self, proposal_id: str) -> PaymentView | None: ...


class AddressBook(Protocol):
    """Resolves ``ship_to_ref`` server-side; the agent never sees the address."""

    async def resolve(self, user_id: str, ship_to_ref: str) -> dict[str, Any] | None: ...


class ToolCallLog(Protocol):
    async def record(self, record: ToolCallRecord) -> None: ...


class RateLimiter(Protocol):
    def allow(self, key: str, per_minute: int) -> bool: ...


class EventSink(Protocol):
    async def emit(
        self,
        event_type: str,
        transaction_id: str | None,
        refs: dict[str, str],
        payload: dict[str, Any],
        actor: dict[str, str],
    ) -> None: ...
