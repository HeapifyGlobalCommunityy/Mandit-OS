"""Proposal intake, canonical proposal hashing, and persistence (modules/03 section 6)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sqlalchemy import select

from mandit.common import events, hashing
from mandit.grounding.checkout import _maybe_await, new_id
from mandit.grounding.interface import CheckoutSnapshotService, MandateLookup
from mandit.grounding.models import ProposalModel, now_utc
from mandit.grounding.schemas import (
    CheckoutExpiredError,
    CheckoutNotFoundError,
    CheckoutSignatureInvalidError,
    CheckoutValidationError,
    DependencyUnavailableError,
    MandateNotFoundError,
    Proposal,
    ProposalCreate,
)


def compute_proposal_hash(
    *,
    proposal_id: str,
    transaction_id: str,
    mandate_id: str,
    agent_id: str,
    checkout_id: str,
    checkout_hash: str,
    payment_method: str,
) -> str:
    """Compute canonical sha256(JCS(...)) excluding agent-stated claims (modules/03 §6.1)."""
    return hashing.digest(
        {
            "proposal_id": proposal_id,
            "transaction_id": transaction_id,
            "mandate_id": mandate_id,
            "agent_id": agent_id,
            "checkout_id": checkout_id,
            "checkout_hash": checkout_hash,
            "payment_method": payment_method,
        }
    )


class InMemoryMandateLookup:
    """In-memory mandate lookup for unit tests and local wiring."""

    def __init__(self, mandates: dict[str, dict[str, Any]] | None = None) -> None:
        self._mandates: dict[str, dict[str, Any]] = dict(mandates or {})

    def register(self, mandate_id: str, record: dict[str, Any]) -> None:
        self._mandates[mandate_id] = dict(record)

    async def get_mandate(self, mandate_id: str, session: Any = None) -> dict[str, Any] | None:
        found = self._mandates.get(mandate_id)
        return dict(found) if found is not None else None


class DatabaseMandateLookup:
    """Reads mandate records from Team 1's ``mandates`` table via MandateRow."""

    async def get_mandate(self, mandate_id: str, session: Any = None) -> dict[str, Any] | None:
        if session is None:
            raise DependencyUnavailableError("Database session required for mandate lookup")
        from mandit.mandates.models import MandateRow

        stmt = (
            select(MandateRow)
            .where(MandateRow.mandate_id == mandate_id)
            .order_by(MandateRow.version.desc())
            .limit(1)
        )
        result = await _maybe_await(session.execute(stmt))
        row = result.scalar_one_or_none()
        if row is None:
            return None
        return {
            "mandate_id": row.mandate_id,
            "version": row.version,
            "user_id": row.user_id,
            "agent_id": row.agent_id,
            "agent_key_thumbprint": row.agent_key_thumbprint,
            "constraints": dict(row.constraints),
            "not_before": row.not_before,
            "expires_at": row.expires_at,
            "status": row.status,
        }


class ProposalRepository:
    """Persistence adapter for the ``proposals`` table."""

    async def save(self, session: Any, proposal: Proposal) -> None:
        if session is None:
            raise DependencyUnavailableError("Database session is required to persist proposals")
        row = ProposalModel(
            proposal_id=proposal.proposal_id,
            transaction_id=proposal.transaction_id,
            mandate_id=proposal.mandate_id,
            agent_id=proposal.agent_id,
            agent_key_thumbprint=proposal.agent_key_thumbprint,
            checkout_id=proposal.checkout_id,
            checkout_hash=proposal.checkout_hash,
            payment_method=proposal.payment_method,
            stated=proposal.stated,
            source_ids=list(proposal.source_ids),
            alternatives_seen=[dict(a) for a in proposal.alternatives_seen],
            rationale_untrusted=proposal.rationale_untrusted,
            proposal_hash=proposal.proposal_hash,
            status=proposal.status,
            created_at=proposal.created_at,
        )
        session.add(row)
        if hasattr(session, "flush"):
            await _maybe_await(session.flush())

    async def get(self, session: Any, proposal_id: str) -> Proposal | None:
        if session is None:
            raise DependencyUnavailableError("Database session is required to read proposals")
        stmt = select(ProposalModel).where(ProposalModel.proposal_id == proposal_id)
        result = await _maybe_await(session.execute(stmt))
        row = result.scalar_one_or_none()
        return row.to_schema() if row is not None else None


def _validate_stated(stated: dict[str, Any]) -> tuple[int, str]:
    if not isinstance(stated, dict):
        raise CheckoutValidationError("Proposal 'stated' must be an object")
    amount = stated.get("amount_minor")
    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
        raise CheckoutValidationError("Proposal 'stated.amount_minor' must be a positive integer")
    currency = stated.get("currency")
    if not isinstance(currency, str) or len(currency) != 3 or not currency.isupper():
        raise CheckoutValidationError("Proposal 'stated.currency' must be a 3-letter ISO 4217 code")
    merchant_id = stated.get("merchant_id")
    if not isinstance(merchant_id, str) or not merchant_id:
        raise CheckoutValidationError("Proposal 'stated.merchant_id' is required")
    return amount, currency


class ProposalServiceImpl:
    """Validates checkout & mandate existence, hashes canonical terms, and stores proposals."""

    def __init__(
        self,
        *,
        checkout_service: CheckoutSnapshotService,
        mandate_lookup: MandateLookup,
        repository: ProposalRepository | None = None,
        session_provider: Callable[[], Any] | None = None,
    ) -> None:
        self.checkout_service = checkout_service
        self.mandate_lookup = mandate_lookup
        self.repository = repository or ProposalRepository()
        self.session_provider = session_provider

    def _resolve_session(self, session: Any) -> Any:
        if session is not None:
            return session
        if self.session_provider is not None:
            return self.session_provider()
        return None

    async def create_proposal(
        self,
        req: ProposalCreate,
        agent: Any,
        session: Any = None,
    ) -> Proposal:
        """Create and persist a structured purchase proposal (modules/03 §6.1)."""
        sess = self._resolve_session(session)
        agent_id = getattr(agent, "agent_id", None)
        if not isinstance(agent_id, str) or not agent_id:
            raise CheckoutValidationError("Agent context missing valid agent_id")
        agent_key_thumbprint = getattr(agent, "key_thumbprint", None)
        if not isinstance(agent_key_thumbprint, str) or not agent_key_thumbprint.strip():
            raise CheckoutValidationError("Agent context missing valid key_thumbprint")

        stated_amount_minor, stated_currency = _validate_stated(req.stated)

        checkout = await self.checkout_service.get_checkout(req.checkout_id, session=sess)
        if checkout is None:
            raise CheckoutNotFoundError(req.checkout_id)
        # A checkout is only visible inside the transaction it was created in.
        if checkout.transaction_id != req.transaction_id:
            raise CheckoutNotFoundError(req.checkout_id)
        if not checkout.merchant_signature_valid:
            raise CheckoutSignatureInvalidError(
                f"Checkout {req.checkout_id!r} does not have a valid merchant signature"
            )
        now = now_utc()
        if checkout.expires_at <= now:
            raise CheckoutExpiredError(req.checkout_id, checkout.expires_at)

        mandate = await self.mandate_lookup.get_mandate(req.mandate_id, session=sess)
        if mandate is None:
            raise MandateNotFoundError(req.mandate_id)

        proposal_id = new_id("prop")
        proposal_hash = compute_proposal_hash(
            proposal_id=proposal_id,
            transaction_id=req.transaction_id,
            mandate_id=req.mandate_id,
            agent_id=agent_id,
            checkout_id=checkout.checkout_id,
            checkout_hash=checkout.checkout_hash,
            payment_method=req.payment_method,
        )

        proposal = Proposal(
            proposal_id=proposal_id,
            transaction_id=req.transaction_id,
            mandate_id=req.mandate_id,
            agent_id=agent_id,
            agent_key_thumbprint=agent_key_thumbprint,
            checkout_id=checkout.checkout_id,
            checkout_hash=checkout.checkout_hash,
            payment_method=req.payment_method,
            stated=dict(req.stated),
            source_ids=tuple(req.source_ids),
            alternatives_seen=tuple(dict(a) for a in req.alternatives_seen),
            rationale_untrusted=req.rationale_untrusted,
            proposal_hash=proposal_hash,
            status="SUBMITTED",
            created_at=now,
        )

        await self.repository.save(sess, proposal)
        await events.emit(
            sess,
            transaction_id=req.transaction_id,
            event_type="PROPOSAL_SUBMITTED",
            producer="grounding",
            actor={"type": "AGENT", "id": agent_id},
            refs={
                "proposal_id": proposal_id,
                "mandate_id": req.mandate_id,
                "agent_id": agent_id,
                "checkout_id": checkout.checkout_id,
            },
            payload={
                "proposal_hash": proposal_hash,
                "checkout_hash": checkout.checkout_hash,
                "stated_amount_minor": stated_amount_minor,
                "stated_currency": stated_currency,
                "source_ids": list(req.source_ids),
            },
        )
        return proposal

    async def get_proposal(
        self,
        proposal_id: str,
        session: Any = None,
    ) -> Proposal | None:
        """Retrieve a stored proposal by ID."""
        sess = self._resolve_session(session)
        return await self.repository.get(sess, proposal_id)
