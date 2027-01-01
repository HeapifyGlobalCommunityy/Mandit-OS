"""Exercise the gateway with real signed versions in a migrated PostgreSQL schema."""

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi import FastAPI
from test_amendments import amend, setup_registry
from test_signed_lifecycle import OWNER
from test_spend_reservation import _run_sql

from mandit.gateway import api
from mandit.gateway.errors import GatewayError
from mandit.gateway.identity_adapter import GatewayIdentityVerifier
from mandit.gateway.mandate_adapter import GatewayMandateProvider
from mandit.gateway.ports import FetchedPage
from mandit.identity.interface import AgentContext
from mandit.mandates.service import timestamp

OPEN = "/v1/gateway/tools/transaction.open"
FETCH = "/v1/gateway/tools/web.fetch"
SEARCH = "/v1/gateway/tools/merchant.search"


def test_gateway_rechecks_signed_consent_on_rest_and_mcp(monkeypatch):
    async def scenario(sessions):
        registry, document, key = await setup_registry(sessions)
        url = sessions.kw["bind"].url.render_as_string(hide_password=False)
        monkeypatch.setenv("DATABASE_URL", url)
        monkeypatch.setenv("MANDIT_PROFILE", "local")
        monkeypatch.setenv("MANDIT_LIVE_LOOKUPS", "off")
        monkeypatch.delenv("MANDIT_MANDATE_STORE", raising=False)
        agent = AgentContext(
            document["agent_id"],
            "op_r8",
            "akey_r8",
            document["agent_key_thumbprint"],
            frozenset({"transaction:open", "merchant:read", "web:fetch"}),
            "kya_test",
            datetime.now(UTC),
        )
        verify = AsyncMock(return_value=agent)
        monkeypatch.setattr(GatewayIdentityVerifier, "verify_request", verify)
        app = FastAPI()
        app.include_router(api.router)
        mid = document["mandate_id"]
        args = {"mandate_id": mid}
        site = {"url": "https://shop.example/"}
        transport = httpx.ASGITransport(app=app)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url="http://test") as client,
        ):
            missing = await client.post(OPEN, json={"mandate_id": "man_unknown"})
            assert missing.json()["error"]["code"] == "MANDATE_NOT_FOUND"
            for foreign in (
                replace(agent, agent_id="agt_other"),
                replace(agent, key_thumbprint="other"),
            ):
                verify.return_value = foreign
                response = await client.post(OPEN, json=args)
                assert response.status_code == 403
                assert response.json()["error"]["code"] == "AGENT_NOT_BOUND_TO_MANDATE"
            verify.return_value = agent
            opened = await client.post(OPEN, json=args)
            assert opened.status_code == 200, opened.text
            gateway = app.state.mandit_gateway
            txn_id = opened.json()["data"]["transaction_id"]
            txn = await gateway._transactions.get(txn_id)
            assert (txn.user_id, txn.mandate_version) == (OWNER.id, 1)
            headers = {"Mandit-Transaction-ID": txn_id}
            fetch = AsyncMock(return_value=FetchedPage(site["url"], 404, "text/plain", b""))
            gateway._fetcher.fetch = fetch
            gateway._merchants.search = AsyncMock()
            assert (await client.post(FETCH, headers=headers, json=site)).status_code == 200
            fetch.assert_awaited_once()
            fetch.reset_mock()
            child = await client.post(
                FETCH, headers=headers, json={"url": "https://child.shop.example/"}
            )
            assert child.json()["error"]["code"] == "EGRESS_DENIED"
            fetch.assert_not_awaited()
            merchant = registry.merchants.get_merchant.return_value
            registry.merchants.get_merchant.return_value = replace(
                merchant, merchant_id="mer_new", domains=("new.example",)
            )
            updated = amend(
                document,
                key,
                constraints=document["constraints"]
                | {"allowed_merchants": ["mer_new"], "allowed_domains": ["new.example"]},
            )
            await registry.create(OWNER, updated)
            packet = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "web.fetch", "arguments": site},
            }
            stale, mcp = await asyncio.gather(
                client.post(FETCH, headers=headers, json=site),
                client.post("/mcp", headers=headers, json=packet),
            )
            assert stale.status_code == 410
            assert stale.json()["error"]["code"] == "MANDATE_SUPERSEDED"
            result = mcp.json()["result"]
            assert result["isError"]
            assert result["structuredContent"]["data"]["code"] == "MANDATE_SUPERSEDED"
            assert gateway._log.records[-1].outcome == "DENIED"
            assert gateway._log.records[-1].deny_code == "MANDATE_SUPERSEDED"
            reopened = await client.post(OPEN, json=args)
            new_id = reopened.json()["data"]["transaction_id"]
            assert (await gateway._transactions.get(new_id)).mandate_version == 2
            headers = {"Mandit-Transaction-ID": new_id}
            for path, body in [
                (FETCH, site),
                (SEARCH, {"merchant_id": "mer_test", "query": "laptop"}),
            ]:
                denied = await client.post(path, headers=headers, json=body)
                assert denied.json()["error"]["code"] == "EGRESS_DENIED"
            await registry.revoke(OWNER, mid, "user_requested")
            revoked = await client.post(FETCH, headers=headers, json={"url": "https://new.example"})
            assert revoked.json()["error"]["code"] == "MANDATE_REVOKED"
            fetch.assert_not_awaited()
            gateway._merchants.search.assert_not_awaited()
        assert gateway._mandates._engine is None
        assert not hasattr(app.state, "mandit_gateway")

    _run_sql(scenario)


def test_gateway_expiry_without_worker():
    async def scenario(sessions):
        registry, document, _ = await setup_registry(sessions)

        provider = GatewayMandateProvider(None, registry.merchants)
        provider._registry = registry
        agent = AgentContext(
            document["agent_id"],
            "op_r8",
            "akey_r8",
            document["agent_key_thumbprint"],
            frozenset(),
            "kya_test",
            datetime.now(UTC),
        )

        with patch("mandit.mandates.service.datetime") as clock:
            clock.now.return_value = datetime.now(UTC) + timedelta(days=2)
            with pytest.raises(GatewayError) as caught:
                await provider.assert_usable(document["mandate_id"], agent)
            assert caught.value.code == "MANDATE_EXPIRED"

    _run_sql(scenario)


def test_supersession_precedes_future_start_for_pinned_calls():
    async def scenario(sessions):
        registry, document, key = await setup_registry(sessions)
        provider = GatewayMandateProvider(None, registry.merchants)
        provider._registry = registry
        agent = AgentContext(
            document["agent_id"],
            "op_r8",
            "akey_r8",
            document["agent_key_thumbprint"],
            frozenset(),
            "kya_test",
            datetime.now(UTC),
        )
        future = timestamp(datetime.now(UTC) + timedelta(hours=1))
        await registry.create(OWNER, amend(document, key, not_before=future))
        with pytest.raises(GatewayError) as stale:
            await provider.assert_usable(document["mandate_id"], agent, expected_version=1)
        assert (stale.value.status, stale.value.code) == (410, "MANDATE_SUPERSEDED")
        with pytest.raises(GatewayError) as fresh:
            await provider.assert_usable(document["mandate_id"], agent)
        assert (fresh.value.status, fresh.value.code) == (422, "MANDATE_NOT_YET_VALID")

    _run_sql(scenario)
