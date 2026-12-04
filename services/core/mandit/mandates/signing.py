import hashlib
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from mandit.common.crypto import (
    decode_fixed_base64url,
    load_es256_public_key_from_jwk,
    parse_es256_signature,
)
from mandit.common.jcs import canonicalize

from .schemas import Mandate, MandateError


def digest(document: dict[str, Any]) -> bytes:
    return hashlib.sha256(canonicalize(document)).digest()


def verify(mandate: Mandate, jwk: dict[str, Any], signed_bytes: bytes) -> None:
    try:
        if mandate.signature.signed_digest != "sha256:" + signed_bytes.hex():
            raise ValueError("Digest mismatch")
        signature = decode_fixed_base64url(mandate.signature.value, 64)
        load_es256_public_key_from_jwk(jwk).verify(
            parse_es256_signature(signature), signed_bytes, ec.ECDSA(hashes.SHA256())
        )
    except (InvalidSignature, ValueError):
        raise MandateError("MANDATE_SIGNATURE_INVALID") from None
