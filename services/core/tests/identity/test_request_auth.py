import asyncio
import base64
import hashlib
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient
from http_message_signatures import HTTPMessageSigner, algorithms

from mandit.common.events import EventEmitter
from mandit.gateway import api, identity_adapter
from mandit.gateway.ports import GatewayRequest
from mandit.identity.keys import base64url, jwk_thumbprint
from mandit.identity.kya_jwt import issue_kya_jwt
from mandit.identity.request_auth import RegisteredKey, RequestAuthenticator
from mandit.identity.schemas import IdentityError

COMPONENTS = ("@method", "@target-uri", "authorization", "content-digest")


def test_durable_denials_never_accumulate_and_write_errors_propagate():
    sink = EventEmitter(durable_only=True)
    session = SimpleNamespace(add=lambda draft: None, flush=AsyncMock())
    fields = dict(
        transaction_id=None,
        event_type="AGENT_AUTH_FAILED",
        producer="identity",
        actor={"type": "SERVICE", "id": "mandit-gateway"},
        refs={},
        payload={
            "code": "UNAUTHENTICATED",
            "key_id": None,
            "route": "/v1/gateway/tools/web.fetch",
            "source_ip_hash": None,
        },
    )
    asyncio.run(sink.emit(session, **fields))
    session.flush.assert_awaited_once()
    session.flush.side_effect = RuntimeError("outbox unavailable")
    with pytest.raises(RuntimeError, match="outbox unavailable"):
        asyncio.run(sink.emit(session, **fields))
    assert sink.emitted_events == []


@pytest.fixture
def auth():
    agent = Ed25519PrivateKey.generate()
    issuer = Ed25519PrivateKey.generate()
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": base64url(agent.public_key().public_bytes_raw())}
    registered = RegisteredKey(
        "akey_test",
        jwk,
        "ACTIVE",
        "agt_test",
        "ACTIVE",
        "op_test",
        "VERIFIED",
        frozenset({"web:fetch"}),
    )
    lookup = AsyncMock(return_value=registered)
    audit = AsyncMock()
    seen = set()

    async def claim(key, nonce):
        if (key, nonce) in seen:
            return False
        seen.add((key, nonce))
        return True

    verifier = RequestAuthenticator({"issuer": issuer.public_key()}, lookup, claim, audit)
    token = issue_kya_jwt(
        issuer,
        kid="issuer",
        agent_id="agt_test",
        operator_id="op_test",
        key_thumbprint=jwk_thumbprint(jwk),
        scopes={"web:fetch", "purchase:execute"},
    )

    def signed(
        path="/mcp", body=b"{}", extra=None, components=COMPONENTS, age=0, key_id="akey_test"
    ):
        digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
        request = GatewayRequest(
            "POST",
            "http://testserver" + path,
            {
                "Authorization": "KYA " + token,
                "Content-Digest": f"sha-256=:{digest}:",
                **(extra or {}),
            },
            body,
        )
        signer = HTTPMessageSigner(
            signature_algorithm=algorithms.ED25519,
            key_resolver=SimpleNamespace(resolve_private_key=lambda _: agent),
        )
        signer.sign(
            request,
            key_id=key_id,
            created=datetime.now(UTC) - timedelta(seconds=age),
            nonce="0123456789abcdef0123456789abcdef",
            covered_component_ids=components,
        )
        return request

    return SimpleNamespace(
        verifier=verifier, lookup=lookup, audit=audit, signed=signed, row=registered
    )


def test_context_and_replay(auth):
    request = auth.signed()
    context = asyncio.run(auth.verifier.verify_request(request))
    assert context.agent_id == "agt_test" and context.key_id == "akey_test"
    assert context.scopes == {"web:fetch"}
    with pytest.raises(IdentityError, match="nonce") as rejected:
        asyncio.run(auth.verifier.verify_request(request))
    assert rejected.value.code == "NONCE_REPLAYED"
    assert auth.audit.await_args.args[:3] == ("NONCE_REPLAYED", "agt_test", "akey_test")


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("key_status", "RETIRED", "KEY_NOT_ACTIVE"),
        ("agent_status", "REVOKED", "AGENT_REVOKED"),
        ("operator_status", "SUSPENDED", "OPERATOR_NOT_VERIFIED"),
        ("agent_id", "another", "KEY_NOT_BOUND"),
    ],
)
def test_registry_state(auth, field, value, code):
    auth.lookup.return_value = replace(auth.row, **{field: value})
    with pytest.raises(IdentityError) as rejected:
        asyncio.run(auth.verifier.verify_request(auth.signed()))
    assert rejected.value.code == code
    assert auth.audit.await_count == 1


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (lambda auth: auth.signed(age=61), "TIMESTAMP_OUT_OF_WINDOW"),
        (lambda auth: auth.signed(age=-62), "TIMESTAMP_OUT_OF_WINDOW"),
        (lambda auth: auth.signed(key_id="other"), "KEY_NOT_BOUND"),
        (lambda auth: replace(auth.signed(), body=b"{ }"), "CONTENT_DIGEST_MISMATCH"),
        (lambda auth: replace(auth.signed(), method="GET"), "SIGNATURE_INVALID"),
        (
            lambda auth: auth.signed(extra={"Mandit-Transaction-ID": "txn_test"}),
            "SIGNATURE_MISSING",
        ),
        (lambda auth: replace(auth.signed(), headers={}), "UNAUTHENTICATED"),
    ],
)
def test_reject_and_audit(auth, change, code):
    with pytest.raises(IdentityError) as rejected:
        asyncio.run(auth.verifier.verify_request(change(auth)))
    assert rejected.value.code == code
    assert auth.audit.await_args.args[0] == code


@pytest.mark.parametrize("path", ["/mcp", "/v1/gateway/tools/transaction.open"])
def test_http_routes_require_signed_requests(auth, monkeypatch, path):
    monkeypatch.setattr(identity_adapter, "build_authenticator", lambda: auth.verifier)
    app = FastAPI()
    app.include_router(api.router)
    app.dependency_overrides[api.get_gateway] = lambda: SimpleNamespace(
        authenticate=identity_adapter.GatewayIdentityVerifier().verify_request,
        call=AsyncMock(return_value={"status": "OK"}),
    )
    client = TestClient(app)
    request = auth.signed(path + "?label=a%2Fb", body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
    response = client.post(request.url, headers=request.headers, content=request.body)
    assert response.status_code == 200, response.text
    repeated = client.post(request.url, headers=request.headers, content=request.body)
    assert repeated.status_code == 401 and repeated.json()["error"]["code"] == "NONCE_REPLAYED"


def test_multiple_signatures_rejected_as_signature_invalid(auth, monkeypatch):
    monkeypatch.setattr(
        "mandit.identity.request_auth._Verifier.verify",
        lambda self, req, max_age=None: [SimpleNamespace(), SimpleNamespace()],
    )
    with pytest.raises(IdentityError) as rejected:
        asyncio.run(auth.verifier.verify_request(auth.signed()))
    assert rejected.value.code == "SIGNATURE_INVALID"
    assert auth.audit.await_args.args[0] == "SIGNATURE_INVALID"
