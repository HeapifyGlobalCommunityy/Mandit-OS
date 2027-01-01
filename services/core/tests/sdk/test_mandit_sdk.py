"""Unit and RequestAuthenticator integration tests for the Mandit Python Agent SDK (R6)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from fastapi import FastAPI
from http_message_signatures import HTTPMessageVerifier, algorithms
from mandit_sdk import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    DependencyUnavailableError,
    Ed25519Signer,
    MandateError,
    ManditClient,
    NotFoundError,
    RateLimitError,
    ServerError,
    SignatureError,
    TransportError,
    ValidationError,
    exception_for_error,
)

from mandit.gateway import api as gateway_api
from mandit.gateway import identity_adapter
from mandit.gateway.ports import GatewayRequest
from mandit.identity.challenge import verify_challenge
from mandit.identity.keys import base64url, jwk_thumbprint
from mandit.identity.kya_jwt import issue_kya_jwt
from mandit.identity.request_auth import RegisteredKey, RequestAuthenticator


def test_signer_from_pem_file_and_seed_and_no_secret_in_repr(tmp_path: Path) -> None:
    private_key = Ed25519PrivateKey.generate()
    pem_bytes = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption(),
    )
    pem_path = tmp_path / "agent_key.pem"
    pem_path.write_bytes(pem_bytes)

    from_file = Ed25519Signer.from_pem_file(pem_path, key_id="akey_test1")
    seed_b64 = base64url(private_key.private_bytes_raw())
    from_seed = Ed25519Signer.from_seed_base64url(seed_b64, key_id="akey_test1")

    assert from_file.public_jwk == from_seed.public_jwk
    assert from_file.thumbprint == jwk_thumbprint(from_file.public_jwk)
    assert seed_b64 not in repr(from_file)
    assert "BEGIN PRIVATE KEY" not in repr(from_file)


def test_sign_challenge_matches_identity_verifier() -> None:
    signer = Ed25519Signer.generate(key_id="akey_chl")
    sig = signer.sign_challenge(nonce="abc123_DEF", agent_id="agt_shopper1")
    public_key = Ed25519PrivateKey.from_private_bytes(
        signer._private_key.private_bytes_raw()
    ).public_key()
    verify_challenge(
        public_key,
        nonce="abc123_DEF",
        agent_id="agt_shopper1",
        signature=sig,
    )


def test_sdk_end_to_end_with_request_authenticator_and_gateway(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    signer = Ed25519Signer.generate()
    issuer = Ed25519PrivateKey.generate()
    registered = RegisteredKey(
        key_id="akey_sdk_01",
        jwk=signer.public_jwk,
        key_status="ACTIVE",
        agent_id="agt_sdk_01",
        agent_status="ACTIVE",
        operator_id="op_sdk_01",
        operator_status="VERIFIED",
        scopes=frozenset({"transaction:open", "merchant:read"}),
    )
    seen_nonces: set[tuple[str, str]] = set()
    audit = AsyncMock()

    async def claim_nonce(key_id: str, nonce: str) -> bool:
        if (key_id, nonce) in seen_nonces:
            return False
        seen_nonces.add((key_id, nonce))
        return True

    authenticator = RequestAuthenticator(
        {"issuer": issuer.public_key()},
        AsyncMock(return_value=registered),
        claim_nonce,
        audit,
    )
    monkeypatch.setattr(identity_adapter, "build_authenticator", lambda: authenticator)

    token = issue_kya_jwt(
        issuer,
        kid="issuer",
        agent_id="agt_sdk_01",
        operator_id="op_sdk_01",
        key_thumbprint=signer.thumbprint,
        scopes={"transaction:open", "merchant:read"},
    )

    seen_calls: list[tuple[str, dict[str, str]]] = []

    async def gateway_call(
        tool_name: str, args: dict[str, object], req: GatewayRequest, agent: object
    ) -> dict[str, object]:
        seen_calls.append((tool_name, dict(req.headers)))
        if tool_name == "transaction.open":
            return {
                "status": "OK",
                "data": {"transaction_id": "txn_01SDKTEST0000000000000000"},
            }
        return {"status": "OK", "data": {"results": [{"sku": "LAP-1"}]}}

    app = FastAPI()
    app.include_router(gateway_api.router)
    app.dependency_overrides[gateway_api.get_gateway] = lambda: SimpleNamespace(
        authenticate=identity_adapter.GatewayIdentityVerifier().verify_request,
        call=gateway_call,
    )

    @app.get("/.well-known/mandit/agents/{agent_id}.jwks")
    async def jwks(agent_id: str) -> dict[str, object]:
        return {
            "agent_id": agent_id,
            "keys": [{"kid": "akey_sdk_01", **signer.public_jwk, "status": "ACTIVE"}],
        }

    @app.post("/v1/agents/{agent_id}/challenge")
    async def challenge(agent_id: str) -> dict[str, object]:
        return {
            "challenge_id": "chl_01",
            "nonce": "nonce_abc123",
            "expires_at": "2026-12-25T10:01:00.000Z",
        }

    @app.post("/v1/agents/{agent_id}/token")
    async def issue(agent_id: str, payload: dict[str, str]) -> dict[str, object]:
        verify_challenge(
            signer._private_key.public_key(),
            nonce="nonce_abc123",
            agent_id=agent_id,
            signature=payload["signature"],
        )
        return {
            "access_token": token,
            "token_type": "KYA",
            "expires_in": 900,
            "scope": "transaction:open merchant:read",
        }

    async def run() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport) as http:
            client = ManditClient(
                base_url="http://testserver",
                agent_id="agt_sdk_01",
                signer=signer,
                http_client=http,
            )
            info = await client.authenticate()
            assert info.key_id == "akey_sdk_01"
            assert token not in repr(client)
            assert token not in repr(client._credential)

            txn = await client.open_transaction(mandate_id="man_01JD3Z0000LAPTOP60K0000000")
            assert txn["data"]["transaction_id"] == "txn_01SDKTEST0000000000000000"
            assert client.transaction_id == "txn_01SDKTEST0000000000000000"

            res = await client.tool("merchant.search", {"query": "gaming laptop"})
            assert res["data"]["results"] == [{"sku": "LAP-1"}]

    with caplog.at_level(logging.DEBUG, logger="mandit_sdk"):
        asyncio.run(run())

    assert len(seen_nonces) == 2
    assert len(seen_calls) == 2
    assert "idempotency-key" in seen_calls[0][1]
    assert "idempotency-key" not in seen_calls[1][1]
    assert seen_calls[1][1]["mandit-transaction-id"] == "txn_01SDKTEST0000000000000000"
    assert token not in caplog.text
    assert signer._private_key.private_bytes_raw().hex() not in caplog.text


def test_auto_refresh_at_80_percent_and_read_retry_with_fresh_nonce() -> None:
    signer = Ed25519Signer.generate(key_id="akey_refresh")
    now = [1000.0]
    issued_tokens = 0
    seen_tool_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal issued_tokens
        if request.url.path.endswith("/challenge"):
            return httpx.Response(
                200,
                json={
                    "challenge_id": f"chl_{issued_tokens}",
                    "nonce": f"n_{issued_tokens}",
                    "expires_at": "2026-12-25T10:01:00.000Z",
                },
            )
        if request.url.path.endswith("/token"):
            issued_tokens += 1
            return httpx.Response(
                200,
                json={
                    "access_token": f"jwt_tok_{issued_tokens}",
                    "token_type": "KYA",
                    "expires_in": 100,
                    "scope": "checkout:create merchant:read",
                },
            )
        seen_tool_requests.append(request)
        if len(seen_tool_requests) == 2:
            return httpx.Response(
                503,
                json={"error": {"code": "DEPENDENCY_UNAVAILABLE", "message": "temporary"}},
            )
        return httpx.Response(200, json={"status": "OK", "data": {"ok": True}})

    async def no_sleep(_: float) -> None:
        return None

    async def run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as http:
            client = ManditClient(
                base_url="http://mandit.local",
                agent_id="agt_refresh",
                signer=signer,
                http_client=http,
                clock=lambda: now[0],
                sleep=no_sleep,
            )
            await client.authenticate()
            assert issued_tokens == 1

            # At 79s (< 80% of 100s), existing token is reused.
            now[0] = 1079.0
            await client.tool("merchant.search", {"query": "laptop"})
            assert issued_tokens == 1
            assert seen_tool_requests[0].headers["authorization"] == "KYA jwt_tok_1"

            # At 80s (80% threshold), client proactively refreshes before sending.
            now[0] = 1080.0
            await client.tool("merchant.search", {"query": "laptop"}, idempotency_key="read_1")
            assert issued_tokens == 2

    asyncio.run(run())

    first_retry = seen_tool_requests[1]
    second_retry = seen_tool_requests[2]
    assert first_retry.headers["authorization"] == "KYA jwt_tok_2"
    assert second_retry.headers["authorization"] == "KYA jwt_tok_2"
    assert first_retry.headers["idempotency-key"] == second_retry.headers["idempotency-key"]
    assert first_retry.headers["signature-input"] != second_retry.headers["signature-input"]

    verifier = HTTPMessageVerifier(
        signature_algorithm=algorithms.ED25519,
        key_resolver=SimpleNamespace(resolve_public_key=lambda _: signer._private_key.public_key()),
    )
    for req in seen_tool_requests:
        raw_req = GatewayRequest(req.method, str(req.url), req.headers, req.content)
        expected_digest = base64.b64encode(hashlib.sha256(req.content).digest()).decode("ascii")
        assert req.headers["content-digest"] == f"sha-256=:{expected_digest}:"
        (verified,) = verifier.verify(raw_req, max_age=timedelta(seconds=60))
        assert verified.parameters["alg"] == "ed25519"
        assert len(verified.nonce) == 32


def test_401_expired_refreshes_once_while_other_errors_map_to_typed_exceptions() -> None:
    signer = Ed25519Signer.generate(key_id="akey_err")
    tokens = 0
    tool_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal tokens, tool_calls
        if request.url.path.endswith("/challenge"):
            return httpx.Response(200, json={"challenge_id": "c1", "nonce": "n1"})
        if request.url.path.endswith("/token"):
            tokens += 1
            return httpx.Response(
                200,
                json={"access_token": f"tok_{tokens}", "expires_in": 900, "scope": "merchant:read"},
            )
        tool_calls += 1
        if tool_calls == 1:
            return httpx.Response(
                401,
                headers={"X-Request-ID": "req_exp"},
                json={"error": {"code": "KYA_TOKEN_EXPIRED", "message": "Expired"}},
            )
        if tool_calls == 2:
            return httpx.Response(200, json={"status": "OK", "data": {}})
        return httpx.Response(
            422,
            headers={"X-Request-ID": "req_cap"},
            json={
                "error": {
                    "code": "OVER_TXN_CAP",
                    "message": "Over cap",
                    "details": {"cap": 6000000},
                }
            },
        )

    async def run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as http:
            client = ManditClient(
                base_url="http://mandit.local",
                agent_id="agt_err",
                signer=signer,
                http_client=http,
                max_retries=0,
            )
            res = await client.tool("merchant.search", {"query": "laptop"})
            assert res == {"status": "OK", "data": {}}
            assert tokens == 2

            with pytest.raises(MandateError) as exc_info:
                await client.tool("purchase.propose", {"checkout_id": "co_1"})
            assert exc_info.value.code == "OVER_TXN_CAP"
            assert exc_info.value.status_code == 422
            assert exc_info.value.request_id == "req_cap"
            assert exc_info.value.details == {"cap": 6000000}

    asyncio.run(run())


@pytest.mark.parametrize(
    ("code", "status", "expected_cls"),
    [
        ("AGENT_REVOKED", 403, AuthenticationError),
        ("NONCE_REPLAYED", 401, SignatureError),
        ("SCOPE_DENIED", 403, AuthorizationError),
        ("MANDATE_EXHAUSTED", 422, MandateError),
        ("TOOL_ARGS_INVALID", 400, ValidationError),
        ("NOT_FOUND", 404, NotFoundError),
        ("CONFLICT", 409, ConflictError),
        ("RATE_LIMITED", 429, RateLimitError),
        ("DEPENDENCY_UNAVAILABLE", 503, DependencyUnavailableError),
        ("INTERNAL_ERROR", 500, ServerError),
    ],
)
def test_exception_mapping(code: str, status: int, expected_cls: type[Exception]) -> None:
    exc = exception_for_error(code, "failed", status_code=status)
    assert isinstance(exc, expected_cls)


def test_transport_error_exhausts_retries_cleanly() -> None:
    signer = Ed25519Signer.generate(key_id="akey_net")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/challenge"):
            return httpx.Response(200, json={"challenge_id": "c1", "nonce": "n1"})
        if request.url.path.endswith("/token"):
            return httpx.Response(
                200, json={"access_token": "tok", "expires_in": 900, "scope": "merchant:read"}
            )
        raise httpx.ConnectError("connection refused", request=request)

    async def no_sleep(_: float) -> None:
        return None

    async def run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as http:
            client = ManditClient(
                base_url="http://mandit.local",
                agent_id="agt_net",
                signer=signer,
                http_client=http,
                max_retries=1,
                sleep=no_sleep,
            )
            with pytest.raises(TransportError) as exc_info:
                await client.tool("merchant.search", {"query": json.dumps({"a": 1})})
            assert exc_info.value.code == "DEPENDENCY_UNAVAILABLE"

    asyncio.run(run())


@pytest.mark.parametrize("path", ["https://other.example/x", "//other.example/x", "relative"])
def test_invalid_path_rejected_before_login(path: str) -> None:
    async def run() -> None:
        async with ManditClient(
            base_url="https://mandit.local",
            agent_id="agt_test",
            signer=Ed25519Signer.generate(key_id="akey_test"),
        ) as client:
            with pytest.raises(ValidationError):
                await client.request("GET", path)

    asyncio.run(run())


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (None, TransportError),
        (503, DependencyUnavailableError),
        (401, AuthenticationError),
        (403, AuthorizationError),
        (404, NotFoundError),
        (409, ConflictError),
        (429, RateLimitError),
    ],
)
def test_write_sent_once_and_errors_typed(status: int | None, expected: type[Exception]) -> None:
    writes = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal writes
        if request.url.path.endswith("/challenge"):
            return httpx.Response(200, json={"challenge_id": "c", "nonce": "n"})
        if request.url.path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 900})
        writes += 1
        assert request.headers["idempotency-key"]
        if status is None:
            raise httpx.ReadTimeout("lost reply", request=request)
        return httpx.Response(status, text="gateway error")

    async def run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            client = ManditClient(
                base_url="https://mandit.local",
                agent_id="agt_test",
                signer=Ed25519Signer.generate(key_id="akey_test"),
                http_client=http,
            )
            with pytest.raises(expected):
                await client.open_transaction("mandate_1")
            assert writes == 1

    asyncio.run(run())


def test_concurrent_expiry_refreshes_once() -> None:
    tokens = 0
    barrier = asyncio.Barrier(10)

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal tokens
        if request.url.path.endswith("/challenge"):
            return httpx.Response(200, json={"challenge_id": "c", "nonce": "n"})
        if request.url.path.endswith("/token"):
            tokens += 1
            return httpx.Response(200, json={"access_token": f"tok{tokens}", "expires_in": 900})
        if request.headers["authorization"] == "KYA tok1":
            await asyncio.wait_for(barrier.wait(), timeout=5)
            return httpx.Response(401, json={"error": {"code": "KYA_TOKEN_EXPIRED"}})
        assert request.headers["authorization"] == "KYA tok2"
        return httpx.Response(200, json={})

    async def run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            client = ManditClient(
                base_url="https://mandit.local",
                agent_id="agt_test",
                signer=Ed25519Signer.generate(key_id="akey_test"),
                http_client=http,
            )
            await asyncio.gather(*(client.tool("merchant.search") for _ in range(10)))
            assert tokens == 2

    asyncio.run(run())
