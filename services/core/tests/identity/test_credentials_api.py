"""HTTP contract of the challenge and token routes (modules/01 sections 6.3 and 6.4)."""

import json
import re

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient
from identity_support import Registry, sign_challenge

from mandit.identity import api
from mandit.identity.credentials import MAX_OPEN_CHALLENGES
from mandit.identity.schemas import ChallengeRecord


@pytest.fixture
def client(registry: Registry) -> TestClient:
    # No principal override: these routes are PUBLIC and must not need one.
    app = FastAPI()
    app.include_router(api.router)
    app.dependency_overrides[api.get_credential_service] = lambda: registry.credentials
    return TestClient(app, raise_server_exceptions=False)


def _error(response, status: int, code: str) -> dict:
    assert response.status_code == status, response.text
    body = response.json()
    assert set(body) == {"error"}
    error = body["error"]
    assert set(error) == {"code", "message", "request_id", "details"}
    assert error["code"] == code
    assert response.headers["cache-control"] == "no-store"
    return error


def _challenge(client: TestClient, agent_id: str, key_id: str):
    return client.post(f"/v1/agents/{agent_id}/challenge", json={"key_id": key_id})


def _record(agent_id: str, key_id: str, body: dict) -> ChallengeRecord:
    from datetime import datetime

    expires = datetime.fromisoformat(body["expires_at"].replace("Z", "+00:00"))
    return ChallengeRecord(body["challenge_id"], agent_id, key_id, body["nonce"], expires)


def _token(client: TestClient, agent_id: str, key_id: str, challenge_id: str, signature: str):
    return client.post(
        f"/v1/agents/{agent_id}/token",
        json={"challenge_id": challenge_id, "key_id": key_id, "signature": signature},
    )


# --- Happy path ----------------------------------------------------------------------------


def test_challenge_then_token(client, registry):
    agent, key, signer = registry.agent()
    response = _challenge(client, agent.agent_id, key.key_id)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert set(body) == {"challenge_id", "nonce", "expires_at"}
    assert body["expires_at"] == "2026-11-23T10:01:00.123Z"

    challenge = _record(agent.agent_id, key.key_id, body)
    token = _token(
        client,
        agent.agent_id,
        key.key_id,
        challenge.challenge_id,
        sign_challenge(signer, challenge),
    )
    assert token.status_code == 200
    assert token.headers["cache-control"] == "no-store"
    issued = token.json()
    assert set(issued) == {"access_token", "token_type", "expires_in", "scope"}
    assert issued["token_type"] == "KYA"
    assert issued["expires_in"] == 900
    assert issued["scope"] == " ".join(agent.scopes)
    assert re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", issued["access_token"])


def test_routes_ignore_an_authorization_header(client, registry):
    agent, key, _ = registry.agent()
    response = client.post(
        f"/v1/agents/{agent.agent_id}/challenge",
        json={"key_id": key.key_id},
        headers={"Authorization": "Bearer something"},
    )
    assert response.status_code == 200


# --- Errors ---------------------------------------------------------------------------------


def test_fails_closed_without_a_configured_service():
    app = FastAPI()
    app.include_router(api.router)
    client = TestClient(app)
    _error(
        client.post("/v1/agents/agt_A/challenge", json={"key_id": "akey_A"}),
        503,
        "DEPENDENCY_UNAVAILABLE",
    )
    body = {"challenge_id": "chl_A", "key_id": "akey_A", "signature": "x"}
    _error(client.post("/v1/agents/agt_A/token", json=body), 503, "DEPENDENCY_UNAVAILABLE")


def test_challenge_status_codes(client, registry):
    agent, key, _ = registry.agent()
    _error(_challenge(client, "agt_MISSING", key.key_id), 404, "NOT_FOUND")
    _error(_challenge(client, "not-an-agent-id", key.key_id), 404, "NOT_FOUND")
    for _ in range(MAX_OPEN_CHALLENGES):
        assert _challenge(client, agent.agent_id, key.key_id).status_code == 200
    _error(_challenge(client, agent.agent_id, key.key_id), 429, "RATE_LIMITED")

    registry.set_key(key.key_id, status="RETIRED")
    _error(_challenge(client, agent.agent_id, key.key_id), 403, "KEY_NOT_ACTIVE")
    registry.set_agent(agent.agent_id, status="REVOKED")
    _error(_challenge(client, agent.agent_id, key.key_id), 403, "AGENT_REVOKED")


def test_suspended_operator(client, registry):
    agent, key, _ = registry.agent()
    registry.set_operator(agent.operator_id, status="SUSPENDED")
    _error(_challenge(client, agent.agent_id, key.key_id), 403, "OPERATOR_NOT_VERIFIED")


def test_token_failures_are_all_challenge_invalid(client, registry):
    agent, key, signer = registry.agent()
    body = _challenge(client, agent.agent_id, key.key_id).json()
    challenge = _record(agent.agent_id, key.key_id, body)
    genuine = sign_challenge(signer, challenge)
    forged = sign_challenge(Ed25519PrivateKey.generate(), challenge)

    unknown = _token(client, agent.agent_id, key.key_id, "chl_UNKNOWN", genuine)
    malformed_agent = _token(client, "not-an-agent-id", key.key_id, challenge.challenge_id, genuine)
    wrong_signature = _token(client, agent.agent_id, key.key_id, challenge.challenge_id, forged)
    replay = _token(client, agent.agent_id, key.key_id, challenge.challenge_id, genuine)

    messages = {
        _error(r, 401, "CHALLENGE_INVALID")["message"]
        for r in (unknown, malformed_agent, wrong_signature, replay)
    }
    assert len(messages) == 1  # one message for every cause: the route is not an oracle


def test_token_status_recheck(client, registry):
    agent, key, signer = registry.agent()
    body = _challenge(client, agent.agent_id, key.key_id).json()
    challenge = _record(agent.agent_id, key.key_id, body)
    registry.set_agent(agent.agent_id, status="REVOKED")
    response = _token(
        client,
        agent.agent_id,
        key.key_id,
        challenge.challenge_id,
        sign_challenge(signer, challenge),
    )
    _error(response, 403, "AGENT_REVOKED")


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("challenge", {}),
        ("challenge", {"key_id": "akey_A", "extra": 1}),
        ("challenge", {"key_id": "not-a-key"}),
        ("challenge", {"key_id": 5}),
        ("token", {"challenge_id": "chl_A", "key_id": "akey_A"}),
        ("token", {"challenge_id": "bad", "key_id": "akey_A", "signature": "x"}),
        ("token", {"challenge_id": "chl_A", "key_id": "akey_A", "signature": ""}),
        ("token", {"challenge_id": "chl_A", "key_id": "akey_A", "signature": "A" * 129}),
        ("token", {"challenge_id": "chl_A", "key_id": "akey_A", "signature": "x", "scope": "x"}),
    ],
)
def test_validation(client, path, body):
    error = _error(client.post(f"/v1/agents/agt_A/{path}", json=body), 400, "VALIDATION_ERROR")
    assert "fields" in error["details"]


def test_signature_is_never_echoed(client):
    secret = "S" * 129
    body = {"challenge_id": "chl_A", "key_id": "akey_A", "signature": secret}
    response = client.post("/v1/agents/agt_A/token", json=body)
    _error(response, 400, "VALIDATION_ERROR")
    assert secret not in response.text


def test_non_json_body_is_refused(client):
    response = client.post(
        "/v1/agents/agt_A/token",
        content="challenge_id=chl_A",
        headers={"Content-Type": "text/plain"},
    )
    _error(response, 400, "VALIDATION_ERROR")


def test_unexpected_failure_is_internal_error_without_detail(client, registry):
    agent, key, signer = registry.agent()
    body = _challenge(client, agent.agent_id, key.key_id).json()
    challenge = _record(agent.agent_id, key.key_id, body)
    registry.db.fail_on_emit = True
    response = _token(
        client,
        agent.agent_id,
        key.key_id,
        challenge.challenge_id,
        sign_challenge(signer, challenge),
    )
    error = _error(response, 500, "INTERNAL_ERROR")
    assert error["details"] == {}
    assert "ledger" not in json.dumps(error)
