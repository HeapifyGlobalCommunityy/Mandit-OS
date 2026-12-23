"""Identity R4: verify one signed gateway request before constructing an agent context."""

import base64
import hashlib
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from http_message_signatures import (
    HTTPMessageSignaturesException,
    HTTPMessageVerifier,
    HTTPSignatureKeyResolver,
    InvalidSignature,
    algorithms,
)

from .keys import jwk_thumbprint, public_key_from_jwk
from .kya_jwt import verified_issuer_claims
from .schemas import AgentContext, IdentityError


class RawRequest(Protocol):
    @property
    def method(self) -> str: ...
    @property
    def url(self) -> str: ...
    @property
    def headers(self) -> Mapping[str, str]: ...
    @property
    def body(self) -> bytes: ...
    @property
    def source_ip_hash(self) -> str | None: ...


@dataclass(frozen=True)
class RegisteredKey:
    key_id: str
    jwk: dict[str, object]
    key_status: str
    agent_id: str
    agent_status: str
    operator_id: str
    operator_status: str
    scopes: frozenset[str]


class _UnboundKey(InvalidSignature):
    pass


class _Resolver(HTTPSignatureKeyResolver):
    def __init__(self, key: RegisteredKey):
        self.key = key

    def resolve_public_key(self, key_id: str) -> Ed25519PublicKey:
        if key_id != self.key.key_id:
            raise _UnboundKey("Unexpected key id")
        return public_key_from_jwk(self.key.jwk)


class _Verifier(HTTPMessageVerifier):
    max_clock_skew = timedelta(seconds=60)

    def validate_created_and_expires(self, sig_input, max_age=None):
        created = sig_input.params.get("created")
        if type(created) is not int:
            raise IdentityError("SIGNATURE_MISSING", "Missing signature creation time")
        if abs(int(time.time()) - created) > 60:
            raise IdentityError("TIMESTAMP_OUT_OF_WINDOW", "Signature outside validity window")
        super().validate_created_and_expires(sig_input, max_age=max_age)


class RequestAuthenticator:
    def __init__(
        self,
        issuer_keys: Mapping[str, Ed25519PublicKey],
        lookup: Callable[[str], Awaitable[RegisteredKey | None]],
        claim_nonce: Callable[[str, str], Awaitable[bool]],
        audit: Callable[[str, str | None, str | None, RawRequest], Awaitable[None]],
        close: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self.issuer_keys = issuer_keys
        self.lookup = lookup
        self.claim_nonce = claim_nonce
        self.audit = audit
        self._close = close

    async def aclose(self) -> None:
        if self._close:
            await self._close()

    async def verify_request(self, request: RawRequest) -> AgentContext:
        agent_id = key_id = None
        try:
            names = [name.lower() for name, _ in request.headers.items()]
            headers = {name.lower(): value for name, value in request.headers.items()}
            required = {"@method", "@target-uri", "content-digest", "authorization"}
            required.update({"mandit-transaction-id", "x-mandit-ablation"} & headers.keys())
            if any(
                names.count(name) > 1
                for name in required | {"host", "signature-input", "signature"}
            ):
                raise IdentityError("SIGNATURE_INVALID", "Ambiguous authentication headers")
            scheme, _, token = headers.get("authorization", "").partition(" ")
            if scheme != "KYA" or not token:
                raise IdentityError("UNAUTHENTICATED", "KYA credential required")
            claims = verified_issuer_claims(token, issuer_keys=self.issuer_keys)
            agent_id = claims["sub"]
            key = await self.lookup(claims["cnf"]["jkt"])
            if (
                not key
                or key.agent_id != agent_id
                or key.operator_id != claims["op"]
                or jwk_thumbprint(key.jwk) != claims["cnf"]["jkt"]
            ):
                raise IdentityError("KEY_NOT_BOUND", "Credential not bound to the registered key")
            key_id = key.key_id
            if key.agent_status != "ACTIVE":
                raise IdentityError("AGENT_REVOKED", "Agent is not active")
            if key.operator_status != "VERIFIED":
                raise IdentityError("OPERATOR_NOT_VERIFIED", "Operator is not verified")
            if key.key_status != "ACTIVE":
                raise IdentityError("KEY_NOT_ACTIVE", "Key is not active")
            if not all(
                headers.get(name) for name in ("signature-input", "signature", "content-digest")
            ):
                raise IdentityError("SIGNATURE_MISSING", "Required signature fields are missing")
            verifier = _Verifier(
                signature_algorithm=algorithms.ED25519, key_resolver=_Resolver(key)
            )
            try:
                results = verifier.verify(request, max_age=None)
            except _UnboundKey as exc:
                raise IdentityError(
                    "KEY_NOT_BOUND", "Signature key does not match credential"
                ) from exc
            except HTTPMessageSignaturesException as exc:
                raise IdentityError("SIGNATURE_INVALID", "Invalid request signature") from exc
            if len(results) != 1:
                raise IdentityError(
                    "SIGNATURE_INVALID", "Exactly one request signature is required"
                )
            result = results[0]
            if result.parameters.get("alg") != "ed25519":
                raise IdentityError("SIGNATURE_MISSING", "Signed Ed25519 algorithm is required")
            if not {f'"{name}"' for name in required} <= result.covered_components.keys():
                raise IdentityError("SIGNATURE_MISSING", "Missing required signature coverage")
            nonce = result.nonce
            if not isinstance(nonce, str) or not re.fullmatch(r"[A-Za-z0-9._~-]{16,128}", nonce):
                raise IdentityError("SIGNATURE_MISSING", "A signed request nonce is required")
            if not await self.claim_nonce(key_id, nonce):
                raise IdentityError("NONCE_REPLAYED", "Request nonce already used")
            digest = base64.b64encode(hashlib.sha256(request.body).digest()).decode("ascii")
            if headers["content-digest"] != f"sha-256=:{digest}:":
                raise IdentityError("CONTENT_DIGEST_MISMATCH", "Body does not match Content-Digest")
            return AgentContext(
                key.agent_id,
                key.operator_id,
                key_id,
                claims["cnf"]["jkt"],
                frozenset(claims["scope"].split()) & key.scopes,
                claims["jti"],
                datetime.now(UTC),
            )
        except IdentityError as exc:
            await self.audit(exc.code, agent_id, key_id, request)
            raise
        except Exception:
            await self.audit("DEPENDENCY_UNAVAILABLE", agent_id, key_id, request)
            raise
