"""Signed mandate amendments, including races across independent database sessions."""

import asyncio
import secrets
from unittest.mock import patch

import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy import text
from test_signed_lifecycle import OWNER, make_mandate, seed_registry, sign
from test_spend_reservation import _run_sql
from ulid import ULID

from mandit.mandates import api
from mandit.mandates.expiry import expire_due
from mandit.mandates.interface import Caller, MandateError
from mandit.mandates.schemas import Mandate
from mandit.mandates.signing import digest, verify


def amend(document, key, **changes):
    return sign(
        document
        | {
            "version": document["version"] + 1,
            "supersedes": f"{document['mandate_id']}:{document['version']}",
            "nonce": secrets.token_hex(16),
        }
        | changes,
        key,
    )


@pytest.mark.parametrize(
    "version,ref", [(1, "self:1"), (2, None), (2, "other:1"), (3, "self:1"), (2**31, None)]
)
def test_requires_exact_signed_predecessor(version, ref):
    document, key, _ = make_mandate()
    if ref:
        ref = ref.replace("self", document["mandate_id"])
    with pytest.raises(ValidationError):
        Mandate.model_validate(amend(document, key, version=version, supersedes=ref))


def test_amendment_requires_new_signature():
    original, key, jwk = make_mandate()
    updated = amend(original, key, task_description="New scope")
    fingerprint = digest({name: value for name, value in updated.items() if name != "signature"})
    verify(Mandate.model_validate(updated), jwk, fingerprint)
    with pytest.raises(MandateError, match="MANDATE_SIGNATURE_INVALID"):
        verify(
            Mandate.model_validate(updated | {"signature": original["signature"]}), jwk, fingerprint
        )


async def setup_registry(sessions):
    original, key, jwk = make_mandate()
    async with sessions.begin() as session:
        registry = await seed_registry(session, sessions, original, jwk)
    await registry.create(OWNER, original)
    return registry, original, key


def test_sql_amendment_history_pagination_and_revocation():
    async def scenario(sessions):
        registry, original, key = await setup_registry(sessions)
        mid = original["mandate_id"]
        second = amend(original, key, task_description="Updated scope")
        third = amend(second, key)
        app = FastAPI()
        app.include_router(api.router)
        app.dependency_overrides[api.get_caller] = lambda: OWNER
        app.dependency_overrides[api.get_registry] = lambda: registry
        path = "/v1/mandates"
        detail = f"{path}/{mid}"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            assert (await client.post(path, json=third)).status_code == 409
            assert (
                await client.post(path, json=second | {"task_description": "edited"})
            ).status_code == 422
            for document in (second, third):
                response = await client.post(path, json=document)
                assert response.status_code == 201, response.text
                assert response.json()["version"] == document["version"]
            assert (await client.post(path, json=second)).status_code == 409
            assert (await client.get(detail)).json()["version"] == 3
            for old in (original, second):
                history = (await client.get(detail, params={"version": old["version"]})).json()
                assert history["status"] == "SUPERSEDED"
                assert {field: history[field] for field in old} == old
            assert (await client.get(detail + "?version=0")).status_code == 400
            assert (await client.get(detail + "?version=4")).status_code == 404
            app.dependency_overrides[api.get_caller] = lambda: Caller("USER", "usr_other")
            assert (await client.get(detail + "?version=1")).status_code == 404
        another = sign(original | {"mandate_id": f"man_{ULID()}"}, key)
        await registry.create(OWNER, another)
        first = await registry.list_owned(OWNER, "", 1)
        last = await registry.list_owned(OWNER, first["next_cursor"], 1)
        assert last["next_cursor"] is None
        assert {item["mandate_id"]: item["version"] for item in first["items"] + last["items"]} == {
            mid: 3,
            another["mandate_id"]: 1,
        }
        await registry.revoke(OWNER, mid, "user_requested")
        assert (await registry.get(OWNER, mid))["status"] == "REVOKED"
        with pytest.raises(MandateError, match="MANDATE_REVOKED"):
            await registry.create(OWNER, amend(third, key))
        async with sessions() as session:
            events = (await session.scalars(text("SELECT event_draft FROM event_outbox"))).all()
        replaced = [
            event["payload"] for event in events if event["event_type"] == "MANDATE_SUPERSEDED"
        ]
        assert sorted(replaced, key=lambda event: event["old_version"]) == [
            {"old_version": 1, "new_version": 2},
            {"old_version": 2, "new_version": 3},
        ]
        assert any(
            event["event_type"] == "MANDATE_CREATED"
            and event["payload"]["supersedes"] == third["supersedes"]
            for event in events
        )

    _run_sql(scenario)


def test_sql_spending_and_approvals_cannot_reset_across_versions():
    async def scenario(sessions):
        registry, original, key = await setup_registry(sessions)
        mid = original["mandate_id"]
        limits = original["constraints"]
        reserved = await registry.reserve_spend(mid, "prp_a", 90, "INR")
        with pytest.raises(MandateError, match="CONFLICT"):
            await registry.create(OWNER, amend(original, key))
        await registry.commit_spend(reserved.reservation_id)
        for changes, code in [
            ({"currency": "USD"}, "CURRENCY_MISMATCH"),
            ({"max_amount_per_txn_minor": 80, "max_amount_total_minor": 80}, "OVER_TOTAL_CAP"),
            ({"max_txn_count": 1}, "TXN_COUNT_EXCEEDED"),
        ]:
            with pytest.raises(MandateError, match=code):
                await registry.create(OWNER, amend(original, key, constraints=limits | changes))
        second = amend(original, key, constraints=limits | {"max_amount_total_minor": 150})
        await registry.create(OWNER, second)
        assert (await registry.get(OWNER, mid))["remaining_minor"] == 60
        with pytest.raises(MandateError, match="CONFLICT"):
            await registry.create(OWNER, amend(second, key, nonce=original["nonce"]))
        with pytest.raises(MandateError, match="MANDATE_SUPERSEDED"):
            await registry.reserve_spend(mid, "prp_b", 10, "INR")
        with pytest.raises(MandateError, match="OVER_TOTAL_CAP"):
            await registry.reserve_spend(mid, "prp_b", 61, "INR", mandate_version=2)
        final = await registry.reserve_spend(mid, "prp_b", 10, "INR", mandate_version=2)
        await registry.commit_spend(final.reservation_id)
        assert (await registry.get(OWNER, mid))["status"] == "EXHAUSTED"
        with pytest.raises(MandateError, match="MANDATE_EXHAUSTED"):
            await registry.create(OWNER, amend(second, key))

    _run_sql(scenario)


def test_sql_amendment_requires_owner_and_active_predecessor():
    async def scenario(sessions):
        registry, original, key = await setup_registry(sessions)
        mid = original["mandate_id"]
        amendment = amend(original, key)
        with pytest.raises(MandateError, match="FORBIDDEN"):
            await registry.create(Caller("USER", "usr_other"), amendment)
        with pytest.raises(MandateError, match="NOT_FOUND"):
            await registry.create(OWNER, amend(original | {"mandate_id": f"man_{ULID()}"}, key))
        reserved = await registry.reserve_spend(mid, "prp_pending", 10, "INR")
        await registry.release_spend(reserved.reservation_id)
        await registry.create(OWNER, amendment)
        assert (await registry.get(OWNER, mid))["txn_count"] == 0
        async with sessions.begin() as session:
            await session.execute(text("UPDATE mandates SET expires_at = now() WHERE version = 2"))
        results = await asyncio.gather(
            registry.create(OWNER, amend(amendment, key)),
            expire_due(sessions, limit=1),
            return_exceptions=True,
        )
        assert isinstance(results[0], MandateError) and results[0].code == "MANDATE_EXPIRED"
        assert results[1] in (0, 1)
        await expire_due(sessions, limit=1)
        assert (await registry.get(OWNER, mid))["status"] == "EXPIRED"
        assert (await registry.get(OWNER, mid, version=1))["status"] == "SUPERSEDED"

    _run_sql(scenario)


def test_sql_agent_access_follows_new_key_not_history():
    async def scenario(sessions):
        registry, original, key = await setup_registry(sessions)
        mid = original["mandate_id"]
        thumb = "B" * 43
        async with sessions.begin() as session:
            await session.execute(
                text(
                    "INSERT INTO agents (agent_id,operator_id,name,version,scopes,status) "
                    "VALUES ('agt_other','op_r8','other','1','{}','ACTIVE')"
                )
            )
            await session.execute(
                text(
                    "INSERT INTO agent_keys (key_id,agent_id,jwk,thumbprint,status) VALUES "
                    "('akey_new','agt_test','{}',:thumb,'ACTIVE'), "
                    "('akey_other','agt_other','{}',:other,'ACTIVE')"
                ),
                {"thumb": thumb, "other": "C" * 43},
            )
        wrong_agent = amend(original, key, agent_id="agt_other", agent_key_thumbprint="C" * 43)
        with pytest.raises(MandateError, match="AGENT_NOT_BOUND_TO_MANDATE"):
            await registry.create(OWNER, wrong_agent)
        await registry.create(OWNER, amend(original, key, agent_key_thumbprint=thumb))
        old_agent = Caller("AGENT", "agt_test", original["agent_key_thumbprint"])
        new_agent = Caller("AGENT", "agt_test", thumb)
        with pytest.raises(MandateError, match="NOT_FOUND"):
            await registry.get(old_agent, mid)
        with pytest.raises(MandateError, match="NOT_FOUND"):
            await registry.get(old_agent, mid, version=1)
        assert "value" not in (await registry.get(new_agent, mid))["signature"]

    _run_sql(scenario)


def test_sql_revoke_waiting_on_amendment_revokes_successor():
    async def scenario(sessions):
        registry, original, key = await setup_registry(sessions)
        mid = original["mandate_id"]
        emit = registry.event
        revoke = None

        async def hold_until_revoke_waits(session, caller, name, refs, payload):
            nonlocal revoke
            await emit(session, caller, name, refs, payload)
            if name == "MANDATE_SUPERSEDED":
                revoke = asyncio.create_task(registry.revoke(OWNER, mid, "user_requested"))
                waiting = text(
                    "SELECT EXISTS (SELECT FROM pg_locks "
                    "WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))"
                )
                async with asyncio.timeout(5):
                    while not await session.scalar(waiting):
                        await asyncio.sleep(0.01)

        with patch.object(registry, "event", side_effect=hold_until_revoke_waits):
            await registry.create(OWNER, amend(original, key))
            assert revoke is not None
            assert (await revoke)["status"] == "REVOKED"
        latest = await registry.get(OWNER, mid)
        assert (latest["version"], latest["status"]) == (2, "REVOKED")

    _run_sql(scenario)


def test_sql_amendment_outbox_rollback():
    async def scenario(sessions):
        registry, original, key = await setup_registry(sessions)
        emit = registry.events.emit

        async def fail_created(*args, **kwargs):
            if kwargs["event_type"] == "MANDATE_CREATED":
                raise OSError("outbox offline")
            await emit(*args, **kwargs)

        with patch.object(registry.events, "emit", side_effect=fail_created):
            with pytest.raises(MandateError, match="DEPENDENCY_UNAVAILABLE"):
                await registry.create(OWNER, amend(original, key))
        assert (await registry.assert_usable(original["mandate_id"])).version == 1
        async with sessions() as session:
            assert await session.scalar(text("SELECT count(*) FROM event_outbox")) == 1

    _run_sql(scenario)


@pytest.mark.parametrize("other", ["amend", "revoke", "reserve"])
def test_sql_amendment_races(other):
    async def scenario(sessions):
        registry, original, key = await setup_registry(sessions)
        mid = original["mandate_id"]
        if other == "amend":
            competing = registry.create(OWNER, amend(original, key))
        elif other == "revoke":
            competing = registry.revoke(OWNER, mid, "user_requested")
        else:
            competing = registry.reserve_spend(mid, "prp_race", 1, "INR")
        results = await asyncio.gather(
            registry.create(OWNER, amend(original, key)), competing, return_exceptions=True
        )
        for result in results:
            if isinstance(result, BaseException):
                assert isinstance(result, MandateError) and result.code in {
                    "CONFLICT",
                    "MANDATE_REVOKED",
                    "MANDATE_SUPERSEDED",
                }
        latest = await registry.get(OWNER, mid)
        assert not all(isinstance(result, Exception) for result in results)
        if other == "revoke":
            assert latest["status"] == "REVOKED"
        if other == "amend":
            assert latest["version"] == 2
            assert sum(isinstance(result, MandateError) for result in results) == 1
        if other == "reserve":
            assert (latest["version"], latest["txn_count"]) in {(1, 1), (2, 0)}
        async with sessions() as session:
            assert (
                await session.scalar(text("SELECT count(*) FROM mandates WHERE status='ACTIVE'"))
                <= 1
            )

    _run_sql(scenario)
