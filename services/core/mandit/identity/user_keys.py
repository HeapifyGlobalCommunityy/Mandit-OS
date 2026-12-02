"""Validate the public part of a console signing key before it enters the registry."""

import hashlib
import json
from collections.abc import Mapping

from cryptography.hazmat.primitives.asymmetric import ec

from .keys import base64url, decode_fixed
from .schemas import IdentityError


def validate_user_jwk(jwk: Mapping[str, object]) -> tuple[dict[str, str], str]:
    if (
        jwk.keys() - {"kty", "crv", "x", "y", "alg", "use", "key_ops", "ext"}
        or jwk.get("kty") != "EC"
        or jwk.get("crv") != "P-256"
        or jwk.get("alg", "ES256") != "ES256"
        or jwk.get("use", "sig") != "sig"
        or jwk.get("key_ops", ["verify"]) != ["verify"]
        or not isinstance(jwk.get("ext", True), bool)
    ):
        raise IdentityError("VALIDATION_ERROR", "Expected a public ES256 signing key")
    try:
        x_bytes = decode_fixed(jwk.get("x"), 32)
        y_bytes = decode_fixed(jwk.get("y"), 32)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + x_bytes + y_bytes)
    except ValueError:
        raise IdentityError("VALIDATION_ERROR", "Invalid P-256 public coordinates") from None
    public = {"crv": "P-256", "kty": "EC", "x": base64url(x_bytes), "y": base64url(y_bytes)}
    canonical = json.dumps(public, sort_keys=True, separators=(",", ":")).encode("ascii")
    return public, base64url(hashlib.sha256(canonical).digest())
