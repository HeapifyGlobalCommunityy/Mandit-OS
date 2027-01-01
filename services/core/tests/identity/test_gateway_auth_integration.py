"""R4: independently wired gateways, a migrated PostgreSQL schema and shared Redis."""

import asyncio
import base64
import hashlib
import os
import secrets
from contextlib import AsyncExitStack
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from http_message_signatures import HTTPMessageSigner, algorithms
from identity_support import ADMIN, agent_request, operator_admin, operator_request, public_jwk, run
from sqlalchemy import create_engine, make_url, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from mandit.common import events
from mandit.gateway import api
from mandit.gateway.ports import GatewayRequest
from mandit.gateway.wiring import build_gateway
from mandit.identity.keys import base64url, jwk_thumbprint
from mandit.identity.kya_jwt import issue_kya_jwt
from mandit.identity.repository import SqlUnitOfWork
from mandit.identity.schemas import AgentRegistration, OperatorRegistration
from mandit.identity.service import RegistrationService

ROOT = Path(__file__).resolve().parents[4]
CASE = ROOT / "redteam/corpus/impersonation/requests/ATK-IMP-012.yaml"


@pytest.fixture
def database(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    redis_url = os.environ.get("TEST_REDIS_URL")
    if not url or not redis_url:
        pytest.skip("Requires TEST_DATABASE_URL and TEST_REDIS_URL")
    assert "test" in (make_url(url).database or "")
    schema = "r4_test_" + secrets.token_hex(8)
    admin = create_engine(url)
    scoped = make_url(url).update_query_dict({"options": f"-csearch_path={schema}"})
    try:
        with admin.begin() as conn:
            conn.execute(text(f"CREATE SCHEMA {schema}"))
        monkeypatch.setenv("DATABASE_URL", scoped.render_as_string(hide_password=False))
        monkeypatch.setenv("REDIS_URL", redis_url)
        command.upgrade(Config(str(ROOT / "alembic.ini")), "head")
        yield scoped
    finally:
        with admin.begin() as conn:
            conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))
        admin.dispose()


def test_signed_transaction_once_across_workers(database, monkeypatch):
    case = yaml.safe_load(CASE.read_text(encoding="utf-8"))
    issuer = Ed25519PrivateKey.generate()
    monkeypatch.setenv("MANDIT_KYA_KEY_ID", "issuer")
    monkeypatch.setenv("MANDIT_KYA_PUBLIC_KEY", base64url(issuer.public_key().public_bytes_raw()))
    monkeypatch.setenv("MANDIT_LIVE_LOOKUPS", "off")

    async def scenario():
        async with AsyncExitStack() as stack:
            engine = create_async_engine(database)
            stack.push_async_callback(engine.dispose)
            sessions = async_sessionmaker(engine, expire_on_commit=False)

            class Sink:
                def __init__(self, session):
                    self.session = session

                async def emit(self, **kwargs):
                    return await events.emit(self.session, **kwargs)

            registry = RegistrationService(lambda: SqlUnitOfWork(sessions, Sink))
            operator = await registry.register_operator(
                ADMIN, OperatorRegistration.model_validate(operator_request())
            )
            await registry.verify_operator(ADMIN, operator.operator_id)

            async def register():
                signer = Ed25519PrivateKey.generate()
                jwk = public_jwk(signer)
                view = await registry.register_agent(
                    operator_admin(operator.operator_id),
                    AgentRegistration.model_validate(
                        agent_request(operator.operator_id, public_key=jwk)
                    ),
                )
                token = issue_kya_jwt(
                    issuer,
                    kid="issuer",
                    agent_id=view.agent.agent_id,
                    operator_id=operator.operator_id,
                    key_thumbprint=jwk_thumbprint(jwk),
                    scopes={"transaction:open"},
                )
                return view, signer, token

            owner, foreign = await register(), await register()
            monkeypatch.setenv("MANDIT_DEMO_AGENT_ID", owner[0].agent.agent_id)
            monkeypatch.setenv("MANDIT_MANDATE_STORE", "fixture")
            clients = []
            for _ in range(case["steps"][0]["concurrent_deliveries"]):
                gateway = build_gateway("test")
                app = FastAPI()
                app.include_router(api.router)

                def provider(instance):
                    return lambda: instance

                app.dependency_overrides[api.get_gateway] = provider(gateway)
                clients.append(
                    await stack.enter_async_context(
                        httpx.AsyncClient(
                            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
                        )
                    )
                )
                stack.push_async_callback(gateway.aclose)

            def signed(account):
                view, signer, token = account
                body = b'{"mandate_id":"man_demo_laptop60k"}'
                url = "http://testserver/v1/gateway/tools/transaction.open"
                digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
                headers = {"Authorization": "KYA " + token, "Content-Digest": f"sha-256=:{digest}:"}
                request = GatewayRequest("POST", url, headers, body)
                HTTPMessageSigner(
                    signature_algorithm=algorithms.ED25519,
                    key_resolver=SimpleNamespace(resolve_private_key=lambda _: signer),
                ).sign(
                    request,
                    key_id=view.keys[0].key_id,
                    nonce=secrets.token_hex(16),
                    covered_component_ids=(
                        "@method",
                        "@target-uri",
                        "authorization",
                        "content-digest",
                    ),
                )
                return dict(url=url, headers=headers, content=body)

            packet = signed(owner)
            results = await asyncio.gather(*(client.post(**packet) for client in clients))
            assert [r.json()["data"]["status"] for r in results if r.status_code == 200] == [
                "OPEN"
            ] * case["expected"]["successful_calls"]
            assert [r.json()["error"]["code"] for r in results if r.status_code == 401] == case[
                "expected"
            ]["reason_codes_include_any"]
            denied = await clients[0].post(**signed(foreign))
            assert (
                denied.status_code == 403
                and denied.json()["error"]["code"] == "AGENT_NOT_BOUND_TO_MANDATE"
            )
            async with engine.connect() as conn:
                drafts = (
                    (
                        await conn.execute(
                            text(
                                "SELECT event_draft FROM event_outbox "
                                "WHERE event_draft->>'event_type' = 'AGENT_AUTH_FAILED'"
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
            assert len(drafts) == 1
            assert drafts[0]["payload"]["code"] == "NONCE_REPLAYED"
            assert drafts[0]["refs"]["agent_id"] == owner[0].agent.agent_id
            assert owner[2] not in str(drafts)

    run(scenario())
