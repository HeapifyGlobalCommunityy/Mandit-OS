"""Ed25519 key loading, KYA challenge signing, and RFC 9421 request signing."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from http_message_signatures import HTTPMessageSigner, HTTPSignatureKeyResolver, algorithms

from .errors import ValidationError

_SAFE_CHALLENGE_PART = re.compile(r"[A-Za-z0-9_-]+")
_BASE_COVERED_COMPONENTS = ("@method", "@target-uri", "content-digest", "authorization")
_OPTIONAL_COVERED_HEADERS = ("mandit-transaction-id", "x-mandit-ablation")


def base64url(raw: bytes) -> str:
    """Encode bytes as unpadded base64url ASCII."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def content_digest_header(body: bytes) -> str:
    """Compute the RFC 9530 SHA-256 Content-Digest header value for raw body bytes."""
    digest = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
    return f"sha-256=:{digest}:"


def generate_nonce() -> str:
    """Generate a fresh 128-bit cryptographic nonce encoded as 32 lowercase hex chars."""
    return secrets.token_hex(16)


class _SignableRequest:
    """Minimal request adapter matching http_message_signatures' expected attributes."""

    def __init__(self, method: str, url: str, headers: dict[str, str], body: bytes) -> None:
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body


class _Resolver(HTTPSignatureKeyResolver):
    def __init__(self, expected_key_id: str, private_key: Ed25519PrivateKey) -> None:
        self._expected_key_id = expected_key_id
        self._private_key = private_key

    def resolve_private_key(self, key_id: str) -> Ed25519PrivateKey:
        if key_id != self._expected_key_id:
            raise ValidationError("VALIDATION_ERROR", "Signer key_id mismatch")
        return self._private_key


class Ed25519Signer:
    """Ed25519 signer for KYA challenges and RFC 9421 agent HTTP requests."""

    def __init__(self, private_key: Ed25519PrivateKey, *, key_id: str | None = None) -> None:
        self._private_key = private_key
        self._key_id = key_id

    def __repr__(self) -> str:
        # Never expose key material in repr or tracebacks.
        return f"Ed25519Signer(key_id={self._key_id!r}, thumbprint={self.thumbprint!r})"

    @property
    def key_id(self) -> str | None:
        return self._key_id

    @property
    def public_jwk(self) -> dict[str, str]:
        raw = self._private_key.public_key().public_bytes_raw()
        return {"kty": "OKP", "crv": "Ed25519", "x": base64url(raw)}

    @property
    def thumbprint(self) -> str:
        """Return the RFC 7638 SHA-256 JWK thumbprint (base64url)."""
        canonical = json.dumps(self.public_jwk, sort_keys=True, separators=(",", ":")).encode(
            "ascii"
        )
        return base64url(hashlib.sha256(canonical).digest())

    @classmethod
    def generate(cls, *, key_id: str | None = None) -> Ed25519Signer:
        """Generate an ephemeral Ed25519 signer (primarily for tests)."""
        return cls(Ed25519PrivateKey.generate(), key_id=key_id)

    @classmethod
    def from_pem_bytes(
        cls,
        pem_data: bytes | str,
        *,
        key_id: str | None = None,
        password: bytes | None = None,
    ) -> Ed25519Signer:
        """Load an Ed25519 private key from PEM bytes or text."""
        raw = pem_data.encode("utf-8") if isinstance(pem_data, str) else pem_data
        loaded = load_pem_private_key(raw, password=password)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValidationError("VALIDATION_ERROR", "Private key must be Ed25519")
        return cls(loaded, key_id=key_id)

    @classmethod
    def from_pem_file(
        cls,
        path: str | Path,
        *,
        key_id: str | None = None,
        password: bytes | None = None,
    ) -> Ed25519Signer:
        """Load an Ed25519 private key from a PEM file on disk."""
        return cls.from_pem_bytes(Path(path).read_bytes(), key_id=key_id, password=password)

    @classmethod
    def from_seed_base64url(cls, seed_b64: str, *, key_id: str | None = None) -> Ed25519Signer:
        """Load an Ed25519 private key from a 32-byte unpadded base64url seed."""
        try:
            padded = seed_b64 + "=" * (-len(seed_b64) % 4)
            seed = base64.urlsafe_b64decode(padded)
        except (binascii.Error, ValueError) as exc:
            raise ValidationError("VALIDATION_ERROR", "Invalid base64url seed") from exc
        if len(seed) != 32 or base64url(seed) != seed_b64:
            raise ValidationError("VALIDATION_ERROR", "Seed must be canonical 32-byte base64url")
        return cls(Ed25519PrivateKey.from_private_bytes(seed), key_id=key_id)

    def sign_challenge(self, *, nonce: str, agent_id: str) -> str:
        """Sign a KYA challenge string and return an unpadded base64url signature."""
        if not _SAFE_CHALLENGE_PART.fullmatch(nonce) or not _SAFE_CHALLENGE_PART.fullmatch(
            agent_id
        ):
            raise ValidationError("VALIDATION_ERROR", "Invalid challenge nonce or agent_id")
        payload = f"mandit-kya-challenge:{nonce}:{agent_id}".encode("ascii")
        return base64url(self._private_key.sign(payload))

    def sign_request(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes = b"",
        key_id: str | None = None,
        created: datetime | None = None,
        nonce: str | None = None,
    ) -> dict[str, str]:
        """Compute Content-Digest and RFC 9421 Signature-Input/Signature headers."""
        resolved_key_id = key_id or self._key_id
        if not resolved_key_id:
            raise ValidationError("VALIDATION_ERROR", "key_id is required to sign requests")
        out_headers = dict(headers)
        lowered = {k.lower() for k in out_headers}
        if "authorization" not in lowered:
            raise ValidationError(
                "VALIDATION_ERROR", "Authorization header is required before signing"
            )
        # Drop any pre-existing content-digest/signature headers case-insensitively before re-signing.
        out_headers = {
            k: v
            for k, v in out_headers.items()
            if k.lower() not in {"content-digest", "signature-input", "signature"}
        }
        out_headers["Content-Digest"] = content_digest_header(body)
        lowered = {k.lower() for k in out_headers}

        covered = list(_BASE_COVERED_COMPONENTS)
        for optional in _OPTIONAL_COVERED_HEADERS:
            if optional in lowered:
                covered.append(optional)

        signable = _SignableRequest(method.upper(), url, out_headers, body)
        signer = HTTPMessageSigner(
            signature_algorithm=algorithms.ED25519,
            key_resolver=_Resolver(resolved_key_id, self._private_key),
        )
        signer.sign(
            signable,
            key_id=resolved_key_id,
            created=(created or datetime.now(UTC)),
            nonce=(nonce or generate_nonce()),
            covered_component_ids=covered,
        )
        return signable.headers
