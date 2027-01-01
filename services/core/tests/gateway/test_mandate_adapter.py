"""Gateway-specific error, profile and fail-closed contracts."""

import asyncio
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mandit.gateway import api
from mandit.gateway.adapters import FixtureMandates
from mandit.gateway.errors import GatewayError
from mandit.gateway.mandate_adapter import GatewayMandateProvider
from mandit.gateway.wiring import build_gateway
from mandit.mandates.interface import MandateError, MandateRegistry


@pytest.mark.parametrize(
    "code,status",
    [
        ("NOT_FOUND", 404),
        ("MANDATE_NOT_YET_VALID", 422),
        ("MANDATE_EXPIRED", 410),
        ("MANDATE_REVOKED", 410),
        ("MANDATE_SUPERSEDED", 410),
        ("MANDATE_EXHAUSTED", 422),
        ("MANDATE_REJECTED", 422),
        ("AGENT_NOT_BOUND_TO_MANDATE", 403),
    ],
)
def test_registry_errors(code, status):
    provider = GatewayMandateProvider(None, Mock())
    provider._registry = AsyncMock(spec=MandateRegistry)
    provider._registry.assert_usable.side_effect = MandateError(code)
    agent = Mock()
    with pytest.raises(GatewayError) as caught:
        asyncio.run(provider.assert_usable("man_test", agent))
    provider._registry.assert_usable.assert_awaited_once_with(
        "man_test", agent, expected_version=None
    )
    assert caught.value.status == status
    assert caught.value.code == ("MANDATE_NOT_FOUND" if code == "NOT_FOUND" else code)
    assert caught.value.reason_class == "MANDATE"


@pytest.mark.parametrize("failure", [TimeoutError("private"), MandateError("private"), None])
def test_unavailable_registry_never_falls_back_to_fixture(monkeypatch, failure):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("MANDIT_MANDATE_STORE", raising=False)
    monkeypatch.setenv("MANDIT_DEMO_AGENT_ID", "agt_demo")
    monkeypatch.setenv("MANDIT_LIVE_LOOKUPS", "off")
    gateway = build_gateway("demo")
    assert isinstance(gateway._mandates, GatewayMandateProvider)
    assert not gateway._extra_fetch
    if failure:
        gateway._mandates._registry = AsyncMock(spec=MandateRegistry)
        gateway._mandates._registry.assert_usable.side_effect = failure
    agent = Mock(agent_id="agt_demo", scopes={"transaction:open"})
    gateway._verifier = AsyncMock()
    gateway._verifier.verify_request.return_value = agent
    gateway._transactions.open = AsyncMock()
    app = FastAPI()
    app.include_router(api.router)
    app.dependency_overrides[api.get_gateway] = lambda: gateway
    with TestClient(app) as client:
        response = client.post(
            "/v1/gateway/tools/transaction.open", json={"mandate_id": "man_demo_laptop60k"}
        )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE"
    assert "private" not in response.text
    assert gateway._log.records[-1].outcome == "ERROR"
    gateway._transactions.open.assert_not_awaited()


def test_fixtures_require_explicit_nonlocal_profile(monkeypatch):
    monkeypatch.setenv("MANDIT_LIVE_LOOKUPS", "off")
    monkeypatch.setenv("MANDIT_MANDATE_STORE", "fixture")
    for profile in ("local", "cloud"):
        with pytest.raises(RuntimeError):
            build_gateway(profile)
    for profile in ("demo", "test"):
        assert isinstance(build_gateway(profile)._mandates, FixtureMandates)
    monkeypatch.setenv("MANDIT_MANDATE_STORE", "typo")
    with pytest.raises(RuntimeError, match="MANDIT_MANDATE_STORE"):
        build_gateway("demo")
