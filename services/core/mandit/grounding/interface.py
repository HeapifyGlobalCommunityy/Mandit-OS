"""Published interfaces of the grounding module (modules/03 section 3)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal, Protocol

from mandit.grounding.schemas import CheckoutSnapshot, Proposal, ProposalCreate


@dataclass(frozen=True)
class Merchant:
    """A row of the ``merchants`` table (modules/03 section 5)."""

    merchant_id: str
    legal_name: str
    domains: tuple[str, ...]
    upi_vpas: tuple[str, ...]
    card_acquirer_id: str | None
    categories: tuple[str, ...]
    base_url: str
    status: Literal["VERIFIED", "SUSPENDED"]
    onboarded_at: datetime


class MerchantDirectory(Protocol):
    async def get_merchant(self, merchant_id: str) -> Merchant | None: ...

    async def resolve_domain(self, domain: str) -> Merchant | None:
        """The merchant owning ``domain`` or a parent of it, whatever its status."""
        ...

    async def list_domains(self) -> list[str]:
        """Every domain of every VERIFIED merchant."""
        ...


class MerchantKeyProvider(Protocol):
    """Resolves active Ed25519 public JWKs for a registered merchant."""

    async def get_public_key(
        self, merchant_id: str, kid: str, session: Any = None
    ) -> dict[str, Any] | None: ...


class MerchantCheckoutClient(Protocol):
    """Fetches a fresh signed checkout JWS from the merchant service (TOCTOU)."""

    async def fetch_signed_checkout(self, merchant: Merchant, checkout_id: str) -> str: ...


class CheckoutSnapshotService(Protocol):
    """Checkout snapshot verification, persistence, and retrieval contract."""

    async def store_checkout(
        self,
        signed_checkout: str,
        merchant_id: str,
        transaction_id: str,
        session: Any = None,
    ) -> CheckoutSnapshot: ...

    async def get_checkout(
        self,
        checkout_id: str,
        session: Any = None,
    ) -> CheckoutSnapshot | None: ...

    async def refetch_checkout(
        self,
        checkout_id: str,
        session: Any = None,
    ) -> CheckoutSnapshot:
        """Fetch a fresh signed checkout from the merchant and verify it (TOCTOU)."""
        ...


class MandateLookup(Protocol):
    """Checks whether a mandate exists (modules/03 section 6.1 MANDATE_NOT_FOUND)."""

    async def get_mandate(self, mandate_id: str, session: Any = None) -> dict[str, Any] | None: ...


class ProposalService(Protocol):
    """Proposal intake and lookup contract (modules/03 sections 3 and 6)."""

    async def create_proposal(
        self,
        req: ProposalCreate,
        agent: Any,
        session: Any = None,
    ) -> Proposal: ...

    async def get_proposal(
        self,
        proposal_id: str,
        session: Any = None,
    ) -> Proposal | None: ...


class VerificationService(Protocol):
    """Verification report generation and retrieval contract (modules/03 section 3)."""

    async def verify(
        self,
        proposal_id: str,
        refresh: bool = False,
        session: Any = None,
    ) -> Any: ...

    async def latest_verification(
        self,
        proposal_id: str,
        session: Any = None,
    ) -> Any | None: ...


class GroundingService(Protocol):
    """Full published Grounding and Verification facade consumed by Teams 2, 4, and 5."""

    async def get_merchant(self, merchant_id: str) -> Merchant | None: ...

    async def resolve_domain(self, domain: str) -> Merchant | None: ...

    async def list_domains(self) -> list[str]: ...

    async def store_checkout(
        self,
        signed_checkout: str,
        merchant_id: str,
        transaction_id: str,
        session: Any = None,
    ) -> CheckoutSnapshot: ...

    async def get_checkout(
        self,
        checkout_id: str,
        session: Any = None,
    ) -> CheckoutSnapshot | None: ...

    async def refetch_checkout(
        self,
        checkout_id: str,
        session: Any = None,
    ) -> CheckoutSnapshot: ...

    async def create_proposal(
        self,
        req: ProposalCreate,
        agent: Any,
        session: Any = None,
    ) -> Proposal: ...

    async def get_proposal(
        self,
        proposal_id: str,
        session: Any = None,
    ) -> Proposal | None: ...

    async def verify(
        self,
        proposal_id: str,
        refresh: bool = False,
        session: Any = None,
    ) -> Any: ...

    async def latest_verification(
        self,
        proposal_id: str,
        session: Any = None,
    ) -> Any | None: ...

    async def get_fact(
        self,
        fact_id: str,
        session: Any = None,
    ) -> Any | None: ...
