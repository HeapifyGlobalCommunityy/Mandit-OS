"""PostgreSQL authorization, redemption and independent outbox delivery."""

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import text
from test_amendments import amend, setup_registry
from test_signed_lifecycle import OWNER
from test_spend_reservation import _run_sql, _token_service

from mandit.common.crypto import Ed25519Signer
from mandit.common.events import EventEmitter
from mandit.evidence.outbox import drain_batch
from mandit.mandates.expiry import expire_due
from mandit.tokens.invalidation import process_invalidations
from mandit.tokens.schemas import TokenRedeemRequest, TokenValidateRequest
from mandit.tokens.service import TokenRedemptionRejected, verify_jws


async def issue(registry, document, proposal_id):
    mid, version = document["mandate_id"], document["version"]
    service = _token_service(registry, mid, proposal_id)
    service.decision_provider.get.return_value.mandate_version = version
    service.grounding_provider.refetch_checkout.return_value.amount_minor = 50
    async with registry.sessions.begin() as session:
        reservation = await registry.reserve_spend(
            mid, proposal_id, 50, "INR", mandate_version=version, session=session
        )
        issued = await service.issue("dec_" + proposal_id, reservation.reservation_id, session)
    token = issued.token_record
    claims = verify_jws(issued.signed_token, service.public_key)[1]
    assert (
        claims["mandate_version"] == reservation.mandate_version == token.mandate_version == version
    )
    return (
        service,
        token,
        TokenRedeemRequest(
            token=issued.signed_token,
            merchant_id=token.merchant_id,
            payee_id=token.payee_id,
            amount_minor=token.amount_minor,
            currency=token.currency,
            checkout_hash=token.checkout_hash,
            idempotency_key="once",
        ),
    )


@pytest.mark.parametrize("kind", ["MANDATE_REVOKED", "MANDATE_EXPIRED", "AGENT_REVOKED"])
def test_live_denial_before_delivery_and_exactly_once_release(kind):
    async def scenario(sessions):
        registry, document, _ = await setup_registry(sessions)
        service, token, request = await issue(registry, document, "prp_one")
        if kind == "MANDATE_REVOKED":
            await registry.revoke(OWNER, token.mandate_id, "cancelled")
        elif kind == "MANDATE_EXPIRED":
            async with sessions.begin() as session:
                await session.execute(
                    text(
                        "UPDATE mandates SET not_before=now()-interval '2 days', "
                        "expires_at=now()-interval '1 day'"
                    )
                )
            assert await expire_due(sessions) == 1
        else:
            async with sessions.begin() as session:
                await session.execute(text("UPDATE agents SET status='REVOKED'"))
                await EventEmitter(durable_only=True).emit(
                    session,
                    transaction_id=None,
                    event_type=kind,
                    producer="identity",
                    actor={"type": "SERVICE", "id": "svc_identity"},
                    refs={"agent_id": token.agent_id},
                    payload={
                        "reason": "cancelled",
                        "revoked_by": "usr_test",
                        "keys_revoked": ["akey_r8"],
                    },
                )
        async with sessions.begin() as session:
            check = await service.validate(TokenValidateRequest(**request.model_dump()), session)
            assert not check.valid
            with pytest.raises(TokenRedemptionRejected) as denied:
                await service.redeem(request, session)
            assert denied.value.code == "TOKEN_REVOKED"
            signer = Ed25519Signer(key_id="test-ledger")
            first = await drain_batch(session, signer=signer)
            assert first.failed == 0 and first.drained > 0
            assert await session.scalar(
                text(
                    "SELECT appended_at IS NOT NULL AND tokens_processed_at IS NULL "
                    "FROM event_outbox WHERE event_draft->>'event_type'=:kind"
                ),
                {"kind": kind},
            )
        with patch.object(registry, "release_spend", AsyncMock(side_effect=RuntimeError("retry"))):
            with pytest.raises(RuntimeError, match="retry"):
                await process_invalidations(sessions, registry)
        async with sessions.begin() as session:
            assert (await service.get(token.token_id, session)).status == "ISSUED"
            await session.execute(
                text(
                    "INSERT INTO event_outbox(event_draft) SELECT event_draft FROM event_outbox "
                    "WHERE event_draft->>'event_type'=:kind"
                ),
                {"kind": kind},
            )
        counts = await asyncio.gather(
            *(process_invalidations(sessions, registry) for _ in range(2))
        )
        assert sum(counts) == 1
        assert await process_invalidations(sessions, registry) == 0
        async with sessions.begin() as session:
            assert (await service.get(token.token_id, session)).status == "REVOKED"
            second = await drain_batch(session, signer=signer)
            assert second.failed == 0 and second.skipped_duplicates == 1
            assert (
                await session.scalar(
                    text(
                        "SELECT count(*) FROM event_outbox WHERE event_draft->>'event_type'=:kind "
                        "AND tokens_processed_at IS NOT NULL AND appended_at IS NOT NULL"
                    ),
                    {"kind": kind},
                )
                == 2
            )
            for name in ("SPEND_RELEASED", "TOKEN_REVOKED"):
                assert (
                    await session.scalar(
                        text("SELECT count(*) FROM ledger_events WHERE event_type=:name"),
                        {"name": name},
                    )
                    == 1
                )
        assert (await registry.get_reservation(token.reservation_id)).status == "RELEASED"

    _run_sql(scenario)


def test_legacy_tokens_are_retired_even_without_a_revocation_event():
    async def scenario(sessions):
        registry, document, _ = await setup_registry(sessions)
        service, token, request = await issue(registry, document, "prp_legacy")
        async with sessions.begin() as session:
            await session.execute(
                text("UPDATE payment_tokens SET mandate_version=NULL,agent_id=NULL")
            )
            await session.execute(text("UPDATE mandate_spend SET mandate_version=NULL"))
            with pytest.raises(TokenRedemptionRejected):
                await service.redeem(request, session)
        assert await process_invalidations(sessions, registry) == 1
        assert await process_invalidations(sessions, registry) == 0
        assert (await registry.get_reservation(token.reservation_id)).status == "RELEASED"

    _run_sql(scenario)


def test_expiry_during_reservation_lock_denies_redemption():
    async def scenario(sessions):
        registry, document, _ = await setup_registry(sessions)
        expiry = datetime.now(UTC) + timedelta(seconds=60)
        async with sessions.begin() as session:
            await session.execute(
                text("UPDATE mandates SET expires_at=:expiry"), {"expiry": expiry}
            )
        service, token, request = await issue(registry, document, "prp_expiry")
        assert token.expires_at == expiry
        read = registry.get_reservation
        async with sessions.begin() as session:
            with patch("mandit.tokens.service.datetime", wraps=datetime) as clock:
                clock.now.return_value = expiry - timedelta(seconds=1)

                async def wait_for_lock(*args, **kwargs):
                    result = await read(*args, **kwargs)
                    clock.now.return_value = expiry + timedelta(seconds=1)
                    return result

                with patch.object(registry, "get_reservation", wait_for_lock):
                    with pytest.raises(TokenRedemptionRejected):
                        await service.redeem(request, session)
                assert (await service.get(token.token_id, session)).status == "ISSUED"

    _run_sql(scenario)


def test_delayed_supersession_does_not_revoke_latest_version():
    async def scenario(sessions):
        registry, document, key = await setup_registry(sessions)
        old_service, old, _ = await issue(registry, document, "prp_old")
        await registry.release_spend(old.reservation_id)
        second = amend(document, key)
        await registry.create(OWNER, second)
        next_service, previous, _ = await issue(registry, second, "prp_second")
        await registry.release_spend(previous.reservation_id)
        third = amend(second, key)
        await registry.create(OWNER, third)
        service, latest, request = await issue(registry, third, "prp_third")
        assert await process_invalidations(sessions, registry) == 2
        async with sessions.begin() as session:
            assert (await old_service.get(old.token_id, session)).status == "REVOKED"
            assert (await next_service.get(previous.token_id, session)).status == "REVOKED"
            assert (await service.get(latest.token_id, session)).status == "ISSUED"
            assert (await service.redeem(request, session)).status == "REDEEMING"

    _run_sql(scenario)


def test_redemption_winner_is_not_released_by_later_revocation():
    async def scenario(sessions):
        registry, document, _ = await setup_registry(sessions)
        service, token, request = await issue(registry, document, "prp_race")
        async with sessions.begin() as session:
            await service.redeem(request, session)
            revoke = asyncio.create_task(registry.revoke(OWNER, token.mandate_id, "cancelled"))
            await asyncio.sleep(0)
        await revoke
        assert await process_invalidations(sessions, registry) == 0
        async with sessions.begin() as session:
            assert (await service.redeem(request, session)).status == "REDEEMING"
        assert (await registry.get_reservation(token.reservation_id)).status == "RESERVED"

    _run_sql(scenario)
