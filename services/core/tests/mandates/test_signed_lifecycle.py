import asyncio
import copy
import hashlib
import json
import os
import runpy
import secrets
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
import yaml
from alembic.migration import MigrationContext
from alembic.operations import Operations
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi import FastAPI
from fastapi.testclient import TestClient
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from ulid import ULID

from mandit.common.crypto import b64url_encode
from mandit.grounding.interface import Merchant
from mandit.mandates import api
from mandit.mandates.expiry import expire_due
from mandit.mandates.interface import Caller, MandateRegistry
from mandit.mandates.schemas import Mandate, MandateError
from mandit.mandates.service import timestamp
from mandit.mandates.signing import digest, verify

ROOT = Path(__file__).resolve().parents[4]
OWNER = Caller("USER", "usr_test")


def sign(document, key):
    unsigned = {name: value for name, value in document.items() if name != "signature"}
    fingerprint = hashlib.sha256(
        json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).digest()
    first, second = decode_dss_signature(key.sign(fingerprint, ec.ECDSA(hashes.SHA256())))
    document["signature"] = {
        "alg": "ES256",
        "key_id": "ukey_test",
        "signed_digest": "sha256:" + fingerprint.hex(),
        "value": b64url_encode(first.to_bytes(32) + second.to_bytes(32)),
    }
    return document


@pytest.fixture
def mandate():
    return make_mandate()


def make_mandate():
    now = datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url_encode(numbers.x.to_bytes(32)),
        "y": b64url_encode(numbers.y.to_bytes(32)),
    }
    document = sign(
        {
            "mandate_id": f"man_{ULID()}",
            "version": 1,
            "supersedes": None,
            "user_id": OWNER.id,
            "agent_id": "agt_test",
            "agent_key_thumbprint": b64url_encode(hashlib.sha256(b"test-agent").digest()),
            "task_description": "Synthetic laptop purchase",
            "constraints": {
                "allowed_merchants": ["mer_test"],
                "allowed_domains": ["shop.example"],
                "allowed_categories": ["laptop"],
                "currency": "INR",
                "max_amount_per_txn_minor": 100,
                "max_amount_total_minor": 200,
                "max_txn_count": 2,
                "approval_threshold_minor": 80,
                "payment_methods": ["CARD_TOKEN"],
                "require_refund_policy": True,
                "min_returns_window_days": 7,
                "max_delivery_days": 5,
                "forbidden_line_types": [],
                "selection_rule": "NONE",
            },
            "not_before": timestamp(now),
            "expires_at": timestamp(now + timedelta(days=1)),
            "nonce": secrets.token_hex(16),
        },
        key,
    )
    return document, key, jwk


def test_schema_and_signature(mandate):
    document, _, jwk = mandate
    assert json.loads((ROOT / "schemas/mandate.v1.json").read_text()) == Mandate.model_json_schema()
    signed = Mandate.model_validate(document)
    fingerprint = bytes.fromhex(signed.signature.signed_digest.removeprefix("sha256:"))
    verify(signed, jwk, fingerprint)
    with pytest.raises(MandateError, match="MANDATE_SIGNATURE_INVALID"):
        verify(signed, {}, fingerprint)


@given(st.data())
def test_changing_a_signed_member_never_preserves_consent(data):
    document, _, jwk = make_mandate()
    modified = copy.deepcopy(document)
    paths = [(field,) for field in document if field not in {"constraints", "signature"}]
    paths += [("constraints", field) for field in document["constraints"]]
    path = data.draw(st.sampled_from(paths))
    parent = modified if len(path) == 1 else modified["constraints"]
    field = path[-1]
    original = parent[field]
    if isinstance(original, bool):
        parent[field] = not original
    elif isinstance(original, int):
        parent[field] += data.draw(st.integers(min_value=1, max_value=100))
    elif isinstance(original, list):
        parent[field] = [*original, "DIFFERENT"]
    else:
        parent[field] = str(original) + data.draw(st.text(alphabet="ABCDE", min_size=1, max_size=8))
    with pytest.raises((ValidationError, MandateError)):
        parsed = Mandate.model_validate(modified)
        verify(parsed, jwk, digest(parsed.model_dump(exclude={"signature"})))


@pytest.mark.parametrize(
    "change",
    [
        {"approval_threshold_minor": 101},
        {"max_amount_per_txn_minor": True},
        {"allowed_merchants": []},
        {"max_amount_total_minor": 99},
        {"allowed_domains": ["shop.example", "shop.example"]},
        {"currency": "EUR"},
        {"task_hint": "unsigned"},
    ],
)
def test_invalid_constraints(mandate, change):
    document, _, _ = mandate
    document["constraints"].update(change)
    with pytest.raises(ValidationError):
        Mandate.model_validate(document)


@pytest.mark.parametrize(
    "end", ["2020-01-01T00:00:00.000Z", "2099-01-01T00:00:00.000Z", "2099-99-01T00:00:00.000Z"]
)
def test_invalid_window(mandate, end):
    document, _, _ = mandate
    with pytest.raises(MandateError, match="MANDATE_MALFORMED"):
        Mandate.model_validate(document | {"expires_at": end}).validate_window(datetime.now(UTC))


def test_http_fails_closed():
    app = FastAPI()
    app.include_router(api.router)
    client = TestClient(app)
    assert client.get("/v1/mandates").status_code == 401
    app.dependency_overrides[api.get_caller] = lambda: OWNER
    assert client.get("/v1/mandates").status_code == 503
    registry = AsyncMock(spec=MandateRegistry)
    app.dependency_overrides[api.get_registry] = lambda: registry
    for content in (b"{}", b'{"version":1,"version":1}', b"x" * 65537):
        response = client.post(
            "/v1/mandates",
            content=content,
            headers={"content-type": "application/json" if content != b"{}" else "text/plain"},
        )
        assert response.status_code == 400
    assert registry.rejected.await_count == 3
    assert client.get("/v1/mandates?cursor=bad").status_code == 400
    assert client.post("/v1/mandates/man_test/revoke", json={}).status_code == 400


def test_sql_http_lifecycle(mandate):
    url = os.getenv("TEST_DATABASE_URL", "")
    if not url or "test" not in (make_url(url).database or ""):
        pytest.skip("Requires TEST_DATABASE_URL pointing to a test database")

    async def scenario():
        engine = create_async_engine(url)
        try:
            async with engine.connect() as conn:
                transaction = await conn.begin()
                try:
                    schema = "r8_test_" + secrets.token_hex(6)
                    await conn.execute(text(f"CREATE SCHEMA {schema}"))
                    await conn.execute(text(f"SET LOCAL search_path TO {schema}"))

                    def migrate(sync_connection):
                        with Operations.context(MigrationContext.configure(sync_connection)):
                            for path in sorted(
                                (ROOT / "services/core/migrations/versions").glob("[0-9]*.py")
                            ):
                                runpy.run_path(str(path))["upgrade"]()

                    await conn.run_sync(migrate)
                    await exercise(conn, *mandate)
                finally:
                    await transaction.rollback()
        finally:
            await engine.dispose()

    factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    with asyncio.Runner(loop_factory=factory) as runner:
        runner.run(scenario())


async def seed_registry(conn, sessions, document, jwk):
    await conn.execute(
        text(
            "INSERT INTO operators (operator_id,legal_name,domain,contact_email,status) "
            "VALUES ('op_r8','test','test.example','demo@example.test','VERIFIED')"
        )
    )
    await conn.execute(
        text(
            "INSERT INTO agents (agent_id,operator_id,name,version,scopes,status) "
            "VALUES ('agt_test','op_r8','test','1','{}','ACTIVE')"
        )
    )
    await conn.execute(
        text(
            "INSERT INTO agent_keys (key_id,agent_id,jwk,thumbprint,status) "
            "VALUES ('akey_r8','agt_test','{}',:thumb,'ACTIVE')"
        ),
        {"thumb": document["agent_key_thumbprint"]},
    )
    await conn.execute(
        text(
            "INSERT INTO user_keys (key_id,user_id,jwk,alg,status) "
            "VALUES ('ukey_test','usr_test',CAST(:jwk AS jsonb),'ES256','ACTIVE')"
        ),
        {"jwk": json.dumps(jwk)},
    )
    directory = AsyncMock()
    merchant = Merchant(
        "mer_test",
        "test",
        ("shop.example",),
        (),
        None,
        (),
        "https://shop.example",
        "VERIFIED",
        datetime.now(UTC),
    )
    directory.get_merchant.return_value = merchant
    return MandateRegistry(sessions, directory)


async def exercise(conn, document, key, jwk):
    sessions = async_sessionmaker(
        conn, join_transaction_mode="create_savepoint", expire_on_commit=False
    )
    registry = await seed_registry(conn, sessions, document, jwk)
    directory = registry.merchants
    merchant = directory.get_merchant.return_value
    caller = OWNER
    app = FastAPI()
    app.include_router(api.router)
    app.dependency_overrides[api.get_caller] = lambda: caller
    app.dependency_overrides[api.get_registry] = lambda: registry
    path = "/v1/mandates"
    detail = path + "/" + document["mandate_id"]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        case = yaml.safe_load((ROOT / "redteam/corpus/mandate/ATK-MAN-002.yaml").read_text())
        tampered = document | {"constraints": document["constraints"] | case["unsigned_change"]}
        assert (await client.post(path, json=tampered)).json()["error"]["code"] == case["expected"][
            "code"
        ]
        for field, value, expected in [
            ("user_id", "usr_other", "FORBIDDEN"),
            ("agent_key_thumbprint", "X" * 43, "AGENT_REVOKED"),
        ]:
            assert (await client.post(path, json=sign(document | {field: value}, key))).json()[
                "error"
            ]["code"] == expected
        assert (
            await client.post(
                path, json=sign(document.copy(), ec.generate_private_key(ec.SECP256R1()))
            )
        ).status_code == 422
        await conn.execute(text("UPDATE user_keys SET status='REVOKED' WHERE key_id='ukey_test'"))
        assert (await client.post(path, json=document)).json()["error"][
            "code"
        ] == "MANDATE_SIGNATURE_INVALID"
        await conn.execute(text("UPDATE user_keys SET status='ACTIVE' WHERE key_id='ukey_test'"))
        directory.get_merchant.return_value = None
        assert (await client.post(path, json=document)).status_code == 422
        directory.get_merchant.return_value = merchant
        expanded = sign(
            document
            | {"constraints": document["constraints"] | {"allowed_domains": ["other.example"]}},
            key,
        )
        assert (await client.post(path, json=expanded)).status_code == 422
        assert (await client.post(path, json=document | {"version": 2})).status_code == 400
        emitter = registry.events
        registry.events = AsyncMock()
        registry.events.emit.side_effect = RuntimeError("outbox unavailable")
        assert (await client.post(path, json=document)).status_code == 503
        registry.events = emitter
        assert (await client.get(detail)).status_code == 404
        created = await client.post(path, json=document)
        assert created.status_code == 201, created.text
        assert (await client.post(path, json=document)).status_code == 409
        read = (await client.get(detail)).json()
        assert {name: read[name] for name in document} == document
        assert read["remaining_minor"] == 200
        for state, amount in (("RESERVED", 10), ("COMMITTED", 20), ("RELEASED", 40)):
            await conn.execute(
                text(
                    "INSERT INTO mandate_spend "
                    "(reservation_id, mandate_id, proposal_id, amount_minor, currency, status) "
                    "VALUES (:state, :mid, :state, :amount, 'INR', :state)"
                ),
                {"mid": document["mandate_id"], "state": state, "amount": amount},
            )
        assert (await client.get(detail)).json()["remaining_minor"] == 170
        assert (await client.get(path)).json()["items"][0]["remaining_minor"] == 170
        assert (await client.get(path)).json()["items"][0]["mandate_id"] == document["mandate_id"]
        caller = Caller("AGENT", "agt_test", document["agent_key_thumbprint"])
        assert "value" not in (await client.get(detail)).json()["signature"]
        assert (await client.get(path)).status_code == 403
        caller = Caller("AGENT", "agt_test", "different")
        assert (await client.get(detail)).status_code == 404
        caller = Caller("USER", "usr_other")
        assert (await client.get(path)).json()["items"] == []
        assert (await client.get(detail)).status_code == 404
        assert (
            await client.post(detail + "/revoke", json={"reason": "user_requested"})
        ).status_code == 404
        caller = OWNER

        async def revoke():
            return (await client.post(detail + "/revoke", json={"reason": "user_requested"})).json()

        revoked = await revoke()
        assert revoked["status"] == "REVOKED" and await revoke() == revoked
        assert (await client.get(detail)).json()["status"] == "REVOKED"
        types = (
            await conn.scalars(
                text(
                    "SELECT event_draft->>'event_type' FROM event_outbox "
                    "WHERE event_draft->>'producer'='mandates'"
                )
            )
        ).all()
        assert types.count("MANDATE_REVOKED") == types.count("MANDATE_CREATED") == 1
        assert "MANDATE_REJECTED" in types

        second = sign(document | {"mandate_id": f"man_{ULID()}"}, key)
        assert (await client.post(path, json=second)).status_code == 201
        page = (await client.get(path, params={"limit": 1})).json()
        next_page = (
            await client.get(path, params={"limit": 1, "cursor": page["next_cursor"]})
        ).json()
        assert next_page["next_cursor"] is None
        assert {page["items"][0]["mandate_id"], next_page["items"][0]["mandate_id"]} == {
            document["mandate_id"],
            second["mandate_id"],
        }
        await conn.execute(text("UPDATE mandates SET expires_at = now() - interval '1 second'"))
        assert (await client.get(path + "/" + second["mandate_id"])).json()["status"] == "EXPIRED"
        assert await expire_due(sessions, limit=1) == 1
        assert await expire_due(sessions, limit=1) == 0
        expired = (
            await conn.execute(
                text(
                    "SELECT event_draft FROM event_outbox "
                    "WHERE event_draft->>'event_type' = 'MANDATE_EXPIRED'"
                )
            )
        ).scalar_one()
        assert expired["refs"] == {"mandate_id": second["mandate_id"]}
        assert (await client.get(detail)).json()["status"] == "REVOKED"
