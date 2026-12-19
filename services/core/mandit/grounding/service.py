"""Grounding wiring (modules/03): registry, checkouts, proposals, verification, and facts."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from .checkout import (
    CheckoutSnapshotRepository,
    CheckoutSnapshotServiceImpl,
    DatabaseMerchantKeyProvider,
    HttpMerchantCheckoutClient,
)
from .facts import FactLedgerRepository, GroundedFact
from .interface import (
    CheckoutSnapshotService,
    GroundingService,
    MandateLookup,
    Merchant,
    MerchantCheckoutClient,
    MerchantDirectory,
    MerchantKeyProvider,
    ProposalService,
    VerificationService,
)
from .proposal import DatabaseMandateLookup, ProposalRepository, ProposalServiceImpl
from .registry.yaml_directory import DEFAULT_REGISTRY_PATH, YamlMerchantDirectory
from .schemas import CheckoutSnapshot, Proposal, ProposalCreate
from .verify import HttpMerchantSourceClient, VerificationReport, VerificationServiceImpl


@lru_cache(maxsize=1)
def build_merchant_directory() -> MerchantDirectory:
    """Phase 1 wiring: a YAML file. The cloud profile is refused until the table adapter exists."""
    if os.environ.get("MANDIT_PROFILE", "local") == "cloud":
        raise RuntimeError("merchant registry has no production adapter yet")
    path = os.environ.get("MANDIT_REGISTRY_FILE")
    return YamlMerchantDirectory.from_yaml(Path(path) if path else DEFAULT_REGISTRY_PATH)


def build_checkout_service(
    *,
    directory: MerchantDirectory | None = None,
    key_provider: MerchantKeyProvider | None = None,
    checkout_client: MerchantCheckoutClient | None = None,
) -> CheckoutSnapshotService:
    """Construct the CheckoutSnapshotService with default database and HTTP adapters."""
    return CheckoutSnapshotServiceImpl(
        directory=directory or build_merchant_directory(),
        key_provider=key_provider or DatabaseMerchantKeyProvider(),
        checkout_client=checkout_client or HttpMerchantCheckoutClient(),
        repository=CheckoutSnapshotRepository(),
    )


def build_proposal_service(
    *,
    checkout_service: CheckoutSnapshotService | None = None,
    mandate_lookup: MandateLookup | None = None,
) -> ProposalService:
    """Construct the ProposalService with default checkout and mandate lookup adapters."""
    return ProposalServiceImpl(
        checkout_service=checkout_service or build_checkout_service(),
        mandate_lookup=mandate_lookup or DatabaseMandateLookup(),
        repository=ProposalRepository(),
    )


def build_verification_service(
    *,
    directory: MerchantDirectory | None = None,
    checkout_service: CheckoutSnapshotService | None = None,
    proposal_service: ProposalService | None = None,
    mandate_lookup: MandateLookup | None = None,
    safety_service: Any = None,
) -> VerificationService:
    """Construct the full VerificationService with default repository and HTTP adapters."""
    dir_inst = directory or build_merchant_directory()
    co_svc = checkout_service or build_checkout_service(directory=dir_inst)
    man_lookup = mandate_lookup or DatabaseMandateLookup()
    prop_svc = proposal_service or build_proposal_service(
        checkout_service=co_svc, mandate_lookup=man_lookup
    )
    return VerificationServiceImpl(
        directory=dir_inst,
        checkout_service=co_svc,
        proposal_service=prop_svc,
        mandate_lookup=man_lookup,
        merchant_source_client=HttpMerchantSourceClient(),
        safety_service=safety_service,
    )


class GroundingServiceImpl:
    """Unified Team 3 GroundingService facade combining registry, checkouts, proposals, verify."""

    def __init__(
        self,
        *,
        directory: MerchantDirectory,
        checkout_service: CheckoutSnapshotService,
        proposal_service: ProposalService,
        verification_service: VerificationService,
        fact_ledger: FactLedgerRepository | None = None,
    ) -> None:
        self.directory = directory
        self.checkout_service = checkout_service
        self.proposal_service = proposal_service
        self.verification_service = verification_service
        self.fact_ledger = fact_ledger or FactLedgerRepository()

    async def get_merchant(self, merchant_id: str) -> Merchant | None:
        return await self.directory.get_merchant(merchant_id)

    async def resolve_domain(self, domain: str) -> Merchant | None:
        return await self.directory.resolve_domain(domain)

    async def list_domains(self) -> list[str]:
        return await self.directory.list_domains()

    async def store_checkout(
        self,
        signed_checkout: str,
        merchant_id: str,
        transaction_id: str,
        session: Any = None,
    ) -> CheckoutSnapshot:
        return await self.checkout_service.store_checkout(
            signed_checkout, merchant_id, transaction_id, session=session
        )

    async def get_checkout(self, checkout_id: str, session: Any = None) -> CheckoutSnapshot | None:
        return await self.checkout_service.get_checkout(checkout_id, session=session)

    async def refetch_checkout(self, checkout_id: str, session: Any = None) -> CheckoutSnapshot:
        return await self.checkout_service.refetch_checkout(checkout_id, session=session)

    async def create_proposal(
        self,
        req: ProposalCreate,
        agent: Any,
        session: Any = None,
    ) -> Proposal:
        return await self.proposal_service.create_proposal(req, agent, session=session)

    async def get_proposal(self, proposal_id: str, session: Any = None) -> Proposal | None:
        return await self.proposal_service.get_proposal(proposal_id, session=session)

    async def verify(
        self, proposal_id: str, refresh: bool = False, session: Any = None
    ) -> VerificationReport:
        return await self.verification_service.verify(
            proposal_id, refresh=refresh, session=session
        )

    async def latest_verification(
        self, proposal_id: str, session: Any = None
    ) -> VerificationReport | None:
        return await self.verification_service.latest_verification(proposal_id, session=session)

    async def get_fact(self, fact_id: str, session: Any = None) -> GroundedFact | None:
        return await self.fact_ledger.get(session, fact_id)


def build_grounding_service(*, safety_service: Any = None) -> GroundingService:
    """Construct the unified GroundingService for in-process callers."""
    directory = build_merchant_directory()
    checkout_svc = build_checkout_service(directory=directory)
    mandate_lookup = DatabaseMandateLookup()
    proposal_svc = build_proposal_service(
        checkout_service=checkout_svc, mandate_lookup=mandate_lookup
    )
    verify_svc = build_verification_service(
        directory=directory,
        checkout_service=checkout_svc,
        proposal_service=proposal_svc,
        mandate_lookup=mandate_lookup,
        safety_service=safety_service,
    )
    return GroundingServiceImpl(
        directory=directory,
        checkout_service=checkout_svc,
        proposal_service=proposal_svc,
        verification_service=verify_svc,
    )
