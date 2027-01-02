"""Invalidate unused tokens without racing the PSP or consuming evidence delivery."""

import asyncio
import os
import sys
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from mandit.common.events import EventEmitter
from mandit.grounding.service import build_merchant_directory
from mandit.mandates.interface import MandateRegistry
from mandit.payments.models import PaymentModel
from mandit.tokens.interface import MandateSpendProvider
from mandit.tokens.models import PaymentTokenModel


async def revoke_issued(
    session: Any, mandates: MandateSpendProvider, token: PaymentTokenModel, reason: str
) -> bool:
    """Lock payment, reservation, then token in settlement order. Caller owns the transaction."""
    payment = (
        await session.execute(
            select(PaymentModel.status)
            .where(PaymentModel.proposal_id == token.proposal_id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    reservation = await mandates.get_reservation(token.reservation_id, session=session, lock=True)
    locked = (
        await session.execute(
            select(PaymentTokenModel)
            .where(PaymentTokenModel.token_id == token.token_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    if locked.status != "ISSUED":
        return False
    locked.status = "REVOKED"
    if (
        payment in (None, "FAILED", "EXPIRED")
        and reservation is not None
        and reservation.status == "RESERVED"
        and reservation.mandate_id == locked.mandate_id
        and reservation.mandate_version == locked.mandate_version
        and reservation.proposal_id == locked.proposal_id
    ):
        await mandates.release_spend(locked.reservation_id, reason=reason, session=session)
    await EventEmitter(durable_only=True).emit(
        session,
        transaction_id=None,
        event_type="TOKEN_REVOKED",
        producer="tokens",
        actor={"type": "SERVICE", "id": "mandit-token-svc"},
        refs={"token_id": locked.token_id, "proposal_id": locked.proposal_id},
        payload={"reason": reason},
    )
    return True


async def process_invalidations(
    sessions: async_sessionmaker[AsyncSession], mandates: MandateSpendProvider, *, limit: int = 100
) -> int:
    """One retryable transaction per event, including its independent acknowledgement."""
    if not 1 <= limit <= 1000:
        raise ValueError("Invalidation batch size must be between 1 and 1000")
    revoked = 0
    async with sessions.begin() as session:
        legacy = (
            select(PaymentTokenModel)
            .where(
                PaymentTokenModel.status == "ISSUED", PaymentTokenModel.mandate_version.is_(None)
            )
            .order_by(PaymentTokenModel.token_id)
            .limit(limit)
        )
        for token in await session.scalars(legacy):
            if await revoke_issued(session, mandates, token, "LEGACY_AUTHORIZATION_MISSING"):
                revoked += 1
    for _ in range(limit):
        async with sessions.begin() as session:
            event = (
                await session.execute(
                    text("""
                SELECT outbox_id, event_draft FROM event_outbox
                WHERE tokens_processed_at IS NULL AND event_draft->>'event_type' IN
                    ('MANDATE_REVOKED','MANDATE_SUPERSEDED','MANDATE_EXPIRED','AGENT_REVOKED')
                ORDER BY outbox_id LIMIT 1 FOR UPDATE SKIP LOCKED
            """)
                )
            ).one_or_none()
            if event is None:
                break
            draft = event.event_draft
            kind, refs = draft["event_type"], draft["refs"]
            query = select(PaymentTokenModel).where(PaymentTokenModel.status == "ISSUED")
            if kind == "AGENT_REVOKED":
                query = query.where(PaymentTokenModel.agent_id == refs["agent_id"])
            else:
                query = query.where(PaymentTokenModel.mandate_id == refs["mandate_id"])
                if kind == "MANDATE_SUPERSEDED":
                    query = query.where(
                        PaymentTokenModel.mandate_version < draft["payload"]["new_version"]
                    )
                elif kind == "MANDATE_EXPIRED":
                    query = query.where(
                        PaymentTokenModel.mandate_version == draft["payload"]["version"]
                    )
            for token in await session.scalars(query.order_by(PaymentTokenModel.token_id)):
                if await revoke_issued(session, mandates, token, kind):
                    revoked += 1
            await session.execute(
                text("UPDATE event_outbox SET tokens_processed_at = now() WHERE outbox_id = :id"),
                {"id": event.outbox_id},
            )
    return revoked


async def main() -> None:
    engine = create_async_engine(os.environ["DATABASE_URL"])
    try:
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        registry = MandateRegistry(sessions, build_merchant_directory())
        count = await process_invalidations(sessions, registry)
        print(f"Revoked {count} unused tokens")
    finally:
        await engine.dispose()


if __name__ == "__main__":
    with asyncio.Runner(
        loop_factory=asyncio.SelectorEventLoop if sys.platform == "win32" else None
    ) as runner:
        runner.run(main())
