"""Centralized Ed25519 signing and public-key configuration loading for Team 5.

Consolidates key parsing, validation, environment loading, and public-key export
for the evidence ledger, component bundle verification (`policy`, `token`, `kya`),
and `SERVICE` caller key registries without ever exposing private signing seeds.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from mandit.common.crypto import Ed25519Signer, b64url_encode, decode_fixed_base64url

MANDIT_LEDGER_KEY_ID = "mandit-ledger-2026-11"
LEDGER_SIGNING_KEY_ENV = "MANDIT_LEDGER_SIGNING_KEY"
LEDGER_KEY_ID_ENV = "MANDIT_LEDGER_KEY_ID"
LEDGER_PUBLIC_KEY_ENV = "MANDIT_LEDGER_PUBLIC_KEY"
LEDGER_PUBLIC_KEYS_ENV = "MANDIT_LEDGER_PUBLIC_KEYS"
ALLOWED_BUNDLE_KEY_COMPONENTS: frozenset[str] = frozenset({"policy", "token", "kya"})

SERVICE_PUBLIC_KEYS_ENV = "MANDIT_EVIDENCE_SERVICE_PUBLIC_KEYS"
LEGACY_SERVICE_PUBLIC_KEYS_ENV = "MANDIT_SERVICE_PUBLIC_KEYS"
SERVICE_PUBLIC_KEY_ENV = "MANDIT_SERVICE_PUBLIC_KEY"
SERVICE_KEY_ID_ENV = "MANDIT_SERVICE_KEY_ID"
SERVICE_ISSUER_KEYS_ENV = "MANDIT_EVIDENCE_SERVICE_ISSUER_KEYS"
LEGACY_SERVICE_ISSUER_KEYS_ENV = "MANDIT_SERVICE_ISSUER_KEYS"
SERVICE_ISSUER_ENV = "MANDIT_SERVICE_ISSUER"
SERVICE_AUDIENCE_ENV = "MANDIT_SERVICE_AUDIENCE"
DEFAULT_SERVICE_KEY_ID = "mandit-service-2026-11"
DEFAULT_SERVICE_AUDIENCE = "mandit-core"

_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

COMPONENT_PUBLIC_KEY_SPECS: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "policy",
        "MANDIT_POLICY_PUBLIC_KEYS",
        "MANDIT_POLICY_PUBLIC_KEY",
        "MANDIT_POLICY_KEY_ID",
        "mandit-policy-2026-11",
    ),
    (
        "token",
        "MANDIT_TOKEN_PUBLIC_KEYS",
        "MANDIT_TOKEN_PUBLIC_KEY",
        "MANDIT_TOKEN_KEY_ID",
        "mandit-token-2026-11",
    ),
    (
        "kya",
        "MANDIT_KYA_PUBLIC_KEYS",
        "MANDIT_KYA_PUBLIC_KEY",
        "MANDIT_KYA_KEY_ID",
        "mandit-kya-2026-11",
    ),
)


class LedgerConfigurationError(RuntimeError):
    """Raised when required ledger signing or verification key configuration is missing/invalid."""


def validate_key_id(key_id: str, env_name: str) -> str:
    """Validate an Ed25519 key_id identifier strictly."""
    if not _KEY_ID_RE.fullmatch(key_id):
        raise LedgerConfigurationError(f"{env_name} must be 1-64 characters of [A-Za-z0-9._-]")
    return key_id


def decode_ed25519_public_key(encoded: str, label: str) -> ed25519.Ed25519PublicKey:
    """Decode a canonical unpadded base64url 32-byte raw Ed25519 public key."""
    try:
        raw = decode_fixed_base64url(encoded.strip(), 32)
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise LedgerConfigurationError(
            f"{label} must be canonical base64url of a 32-byte Ed25519 public key"
        ) from exc


def parse_public_key_map_from_env(
    environ: Mapping[str, str],
    *,
    json_env: str,
    single_pub_env: str,
    key_id_env: str,
    default_key_id: str,
    fallback_json_env: str | None = None,
) -> dict[str, ed25519.Ed25519PublicKey]:
    """Load public Ed25519 verification keys indexed by key_id from environment variables."""
    keys: dict[str, ed25519.Ed25519PublicKey] = {}

    raw_map = environ.get(json_env, "").strip()
    active_env = json_env
    if not raw_map and fallback_json_env:
        raw_map = environ.get(fallback_json_env, "").strip()
        active_env = fallback_json_env

    if raw_map:
        try:
            parsed = json.loads(raw_map)
        except json.JSONDecodeError as exc:
            raise LedgerConfigurationError(f"{active_env} must be a valid JSON object") from exc
        if not isinstance(parsed, dict):
            raise LedgerConfigurationError(
                f"{active_env} must be a JSON object mapping key_id to public key"
            )
        for kid, pub_b64 in parsed.items():
            if not isinstance(kid, str) or not isinstance(pub_b64, str):
                raise LedgerConfigurationError(
                    f"{active_env} entries must map string key_id to string public key"
                )
            normalized_kid = validate_key_id(kid.strip(), active_env)
            keys[normalized_kid] = decode_ed25519_public_key(pub_b64, f"{active_env}[{kid}]")

    single_pub = environ.get(single_pub_env, "").strip()
    if single_pub:
        kid = validate_key_id((environ.get(key_id_env) or default_key_id).strip(), key_id_env)
        keys[kid] = decode_ed25519_public_key(single_pub, single_pub_env)

    return keys


def load_ledger_signer_from_env(environ: Mapping[str, str] = os.environ) -> Ed25519Signer:
    """Load the persistent Ed25519 ledger signing key from configuration.

    Reads `MANDIT_LEDGER_SIGNING_KEY` (canonical unpadded base64url of a 32-byte Ed25519 seed)
    and optional `MANDIT_LEDGER_KEY_ID` (default `MANDIT_LEDGER_KEY_ID`). Fails closed with
    `LedgerConfigurationError` if missing or malformed; never generates an ephemeral fallback.
    """
    key_id = validate_key_id(
        environ.get(LEDGER_KEY_ID_ENV) or MANDIT_LEDGER_KEY_ID,
        LEDGER_KEY_ID_ENV,
    )
    encoded = environ.get(LEDGER_SIGNING_KEY_ENV, "").strip()
    if not encoded:
        raise LedgerConfigurationError(
            f"{LEDGER_SIGNING_KEY_ENV} is not set; ledger signing is disabled"
        )
    try:
        seed = decode_fixed_base64url(encoded, 32)
    except ValueError as exc:
        raise LedgerConfigurationError(
            f"{LEDGER_SIGNING_KEY_ENV} must be canonical base64url of a 32-byte Ed25519 seed"
        ) from exc
    return Ed25519Signer(ed25519.Ed25519PrivateKey.from_private_bytes(seed), key_id=key_id)


def load_ledger_public_keys_from_env(
    environ: Mapping[str, str] = os.environ,
) -> dict[str, ed25519.Ed25519PublicKey]:
    """Load trusted Ed25519 ledger verification public keys indexed by key_id.

    Supports:
    - `MANDIT_LEDGER_PUBLIC_KEYS`: JSON object mapping `key_id -> base64url(32-byte raw public key)`
    - `MANDIT_LEDGER_PUBLIC_KEY` (paired with `MANDIT_LEDGER_KEY_ID`)
    - `MANDIT_LEDGER_SIGNING_KEY` (derives the active signer's public key)

    Fails closed with `LedgerConfigurationError` if any configured key is malformed or none exist.
    """
    keys = parse_public_key_map_from_env(
        environ,
        json_env=LEDGER_PUBLIC_KEYS_ENV,
        single_pub_env=LEDGER_PUBLIC_KEY_ENV,
        key_id_env=LEDGER_KEY_ID_ENV,
        default_key_id=MANDIT_LEDGER_KEY_ID,
    )

    if environ.get(LEDGER_SIGNING_KEY_ENV, "").strip():
        active_signer = load_ledger_signer_from_env(environ)
        keys.setdefault(active_signer.key_id, active_signer.public_key)

    if not keys:
        raise LedgerConfigurationError(
            "No ledger verification keys configured; set MANDIT_LEDGER_PUBLIC_KEYS, "
            "MANDIT_LEDGER_PUBLIC_KEY, or MANDIT_LEDGER_SIGNING_KEY"
        )
    return keys


def load_component_public_keys_from_env(
    environ: Mapping[str, str] = os.environ,
) -> dict[str, dict[str, ed25519.Ed25519PublicKey]]:
    """Load non-ledger component verification public keys (policy, token, kya) from env.

    Reads only explicit public key variables; never derives from or exposes private seeds.
    """
    out: dict[str, dict[str, ed25519.Ed25519PublicKey]] = {}
    for component, json_env, single_env, kid_env, default_kid in COMPONENT_PUBLIC_KEY_SPECS:
        loaded = parse_public_key_map_from_env(
            environ,
            json_env=json_env,
            single_pub_env=single_env,
            key_id_env=kid_env,
            default_key_id=default_kid,
        )
        if loaded:
            out[component] = loaded
    return out


def parse_service_issuer_keys_from_env(
    environ: Mapping[str, str] = os.environ,
) -> dict[str, frozenset[str]]:
    """Load explicit `issuer -> frozenset(authorized_key_ids)` bindings from env."""
    raw_map = environ.get(SERVICE_ISSUER_KEYS_ENV, "").strip()
    active_env = SERVICE_ISSUER_KEYS_ENV
    if not raw_map:
        raw_map = environ.get(LEGACY_SERVICE_ISSUER_KEYS_ENV, "").strip()
        active_env = LEGACY_SERVICE_ISSUER_KEYS_ENV

    bindings: dict[str, set[str]] = {}
    if raw_map:
        try:
            parsed = json.loads(raw_map)
        except json.JSONDecodeError as exc:
            raise LedgerConfigurationError(f"{active_env} must be a valid JSON object") from exc
        if not isinstance(parsed, dict):
            raise LedgerConfigurationError(
                f"{active_env} must map issuer strings to key_id strings or lists"
            )
        for iss, kids_val in parsed.items():
            if not isinstance(iss, str) or not iss.strip():
                raise LedgerConfigurationError(
                    f"{active_env} issuer keys must be non-empty strings"
                )
            if isinstance(kids_val, str):
                kids_list = [kids_val]
            elif isinstance(kids_val, list) and all(isinstance(k, str) for k in kids_val):
                kids_list = kids_val
            else:
                raise LedgerConfigurationError(
                    f"{active_env}[{iss}] must be a key_id string or list of key_id strings"
                )
            validated = {
                validate_key_id(k.strip(), f"{active_env}[{iss}]") for k in kids_list if k.strip()
            }
            if not validated:
                raise LedgerConfigurationError(
                    f"{active_env}[{iss}] must contain at least one key_id"
                )
            bindings.setdefault(iss.strip(), set()).update(validated)

    single_pub = environ.get(SERVICE_PUBLIC_KEY_ENV, "").strip()
    single_iss = environ.get(SERVICE_ISSUER_ENV, "").strip()
    if single_pub and single_iss:
        kid = validate_key_id(
            (environ.get(SERVICE_KEY_ID_ENV) or DEFAULT_SERVICE_KEY_ID).strip(),
            SERVICE_KEY_ID_ENV,
        )
        bindings.setdefault(single_iss, set()).add(kid)

    return {iss: frozenset(kids) for iss, kids in bindings.items()}


def export_public_key_map_b64(
    key_map: Mapping[str, ed25519.Ed25519PublicKey],
) -> dict[str, str]:
    """Serialize a mapping of key_id -> Ed25519PublicKey as unpadded base64url strings."""
    return {
        kid: b64url_encode(pub.public_bytes(Encoding.Raw, PublicFormat.Raw))
        for kid, pub in key_map.items()
    }
