"""Checkout snapshot verification, hashing, persistence, and fresh re-verification."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric import ed25519
from sqlalchemy import desc, select

from mandit.common import events, hashing
from mandit.common.crypto import b64url_decode, decode_fixed_base64url
from mandit.grounding.interface import (
    Merchant,
    MerchantCheckoutClient,
    MerchantDirectory,
    MerchantKeyProvider,
)
from mandit.grounding.models import CheckoutSnapshotModel, MerchantKeyModel, now_utc
from mandit.grounding.schemas import (
    CheckoutExpiredError,
    CheckoutNotFoundError,
    CheckoutSignatureInvalidError,
    CheckoutSnapshot,
    CheckoutValidationError,
    DependencyUnavailableError,
    MerchantNotInRegistryError,
    MerchantSuspendedError,
)


def new_id(prefix: str) -> str:
    """Generate a prefixed identifier (ULID when available, UUID4 hex fallback)."""
    try:
        from ulid import ULID

        suffix = str(ULID())
    except ImportError:
        suffix = uuid.uuid4().hex[:26].upper()
    return f"{prefix}_{suffix}"


async def _maybe_await(result: Any) -> Any:
    if hasattr(result, "__await__"):
        return await result
    return result


def load_ed25519_public_key_from_jwk(jwk: dict[str, Any]) -> ed25519.Ed25519PublicKey:
    """Load an Ed25519 public key from a JWK dict strictly per RFC 8037.

    Rejects private key material ('d') and validates canonical 32-byte base64url 'x'.
    """
    if not isinstance(jwk, dict):
        raise ValueError(f"Expected JWK dict, got {type(jwk).__name__}")
    if "d" in jwk:
        raise ValueError("Invalid public JWK: private key parameter 'd' must not be present")
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise ValueError("Invalid JWK: expected kty='OKP' and crv='Ed25519'")

    x_bytes = decode_fixed_base64url(jwk.get("x"), 32)
    return ed25519.Ed25519PublicKey.from_public_bytes(x_bytes)


def parse_compact_jws(signed_checkout: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    """Decode a compact EdDSA JWS without trusting its signature yet."""
    if not isinstance(signed_checkout, str) or not signed_checkout.strip():
        raise CheckoutSignatureInvalidError("Signed checkout must be a non-empty compact JWS")

    parts = signed_checkout.split(".")
    if len(parts) != 3 or not all(parts):
        raise CheckoutSignatureInvalidError(
            "Signed checkout must be a 3-part compact JWS",
            details={"parts": len(parts)},
        )

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
        sig_bytes = b64url_decode(sig_b64)
    except Exception as exc:
        raise CheckoutSignatureInvalidError(
            f"Malformed JWS encoding: {exc}",
        ) from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise CheckoutSignatureInvalidError("JWS header and payload must be JSON objects")

    if header.get("alg") != "EdDSA":
        raise CheckoutSignatureInvalidError(
            "Unsupported checkout JWS algorithm; expected 'EdDSA'",
            details={"alg": header.get("alg")},
        )

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise CheckoutSignatureInvalidError("Checkout JWS header missing 'kid'")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    return header, payload, signing_input, sig_bytes


def parse_rfc3339(value: Any, field_name: str) -> datetime:
    """Parse a timezone-aware RFC 3339 timestamp into UTC."""
    if not isinstance(value, str) or not value:
        raise CheckoutValidationError(f"Checkout field '{field_name}' must be an RFC 3339 string")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise CheckoutValidationError(
            f"Checkout field '{field_name}' is not a valid timestamp: {exc}"
        ) from exc
    if parsed.tzinfo is None:
        raise CheckoutValidationError(f"Checkout field '{field_name}' must include timezone")
    return parsed.astimezone(UTC)


def _extract_payee_id(payload: dict[str, Any]) -> str:
    payee = payload.get("payee")
    if not isinstance(payee, dict):
        raise CheckoutValidationError("Checkout payload missing 'payee' object")
    payee_id = payee.get("card_acquirer_id") or payee.get("upi_vpa") or payee.get("payee_id")
    if not isinstance(payee_id, str) or not payee_id:
        raise CheckoutValidationError(
            "Checkout 'payee' must include 'card_acquirer_id' or 'upi_vpa'"
        )
    return payee_id


def _validate_int_minor(value: Any, field_name: str, *, positive: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CheckoutValidationError(
            f"Checkout field '{field_name}' must be an integer minor-unit amount"
        )
    if positive and value <= 0:
        raise CheckoutValidationError(f"Checkout field '{field_name}' must be positive")
    return value


def validate_checkout_payload(
    payload: dict[str, Any],
    expected_merchant_id: str,
) -> tuple[str, str, int, str, datetime]:
    """Validate required fields and money types on a verified checkout payload."""
    checkout_id = payload.get("checkout_id")
    if not isinstance(checkout_id, str) or not checkout_id:
        raise CheckoutValidationError("Checkout payload missing 'checkout_id'")

    payload_merchant_id = payload.get("merchant_id")
    if payload_merchant_id != expected_merchant_id:
        raise CheckoutValidationError(
            "Checkout merchant_id does not match requested merchant_id",
            details={
                "expected_merchant_id": expected_merchant_id,
                "payload_merchant_id": payload_merchant_id,
            },
        )

    payee_id = _extract_payee_id(payload)
    total_minor = _validate_int_minor(payload.get("total_minor"), "total_minor", positive=True)

    for optional_money_field in ("subtotal_minor", "discount_minor", "fees_minor", "tax_minor"):
        if optional_money_field in payload:
            _validate_int_minor(payload[optional_money_field], optional_money_field)

    currency = payload.get("currency")
    if not isinstance(currency, str) or len(currency) != 3 or not currency.isupper():
        raise CheckoutValidationError("Checkout 'currency' must be a 3-letter ISO 4217 code")

    lines = payload.get("lines")
    if not isinstance(lines, list) or not lines:
        raise CheckoutValidationError("Checkout 'lines' must be a non-empty list")
    for idx, line in enumerate(lines):
        if not isinstance(line, dict):
            raise CheckoutValidationError(f"Checkout line[{idx}] must be an object")
        _validate_int_minor(line.get("unit_price_minor"), f"lines[{idx}].unit_price_minor")
        _validate_int_minor(line.get("amount_minor"), f"lines[{idx}].amount_minor")
        qty = line.get("quantity")
        if isinstance(qty, bool) or not isinstance(qty, int) or qty <= 0:
            raise CheckoutValidationError(f"Checkout lines[{idx}].quantity must be a positive int")

    expires_at = parse_rfc3339(payload.get("expires_at"), "expires_at")
    return checkout_id, payee_id, total_minor, currency, expires_at


class InMemoryMerchantKeyProvider:
    """In-memory JWK lookup for tests and local fixtures."""

    def __init__(self, keys: dict[tuple[str, str], dict[str, Any]] | None = None) -> None:
        self._keys: dict[tuple[str, str], dict[str, Any]] = dict(keys or {})

    def register(self, merchant_id: str, kid: str, jwk: dict[str, Any]) -> None:
        self._keys[(merchant_id, kid)] = jwk

    async def get_public_key(
        self, merchant_id: str, kid: str, session: Any = None
    ) -> dict[str, Any] | None:
        return self._keys.get((merchant_id, kid))


class DatabaseMerchantKeyProvider:
    """Reads active merchant Ed25519 JWKs from the ``merchant_keys`` table."""

    async def get_public_key(
        self, merchant_id: str, kid: str, session: Any = None
    ) -> dict[str, Any] | None:
        if session is None:
            raise DependencyUnavailableError("Database session required for merchant key lookup")
        stmt = select(MerchantKeyModel).where(
            MerchantKeyModel.merchant_id == merchant_id,
            MerchantKeyModel.kid == kid,
            MerchantKeyModel.status == "ACTIVE",
        )
        result = await _maybe_await(session.execute(stmt))
        row = result.scalar_one_or_none()
        return dict(row.jwk) if row is not None else None


class HttpMerchantKeyProvider:
    """Fetches JWKs from a merchant's ``/.well-known/merchant-keys.json`` endpoint."""

    def __init__(
        self,
        directory: MerchantDirectory | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._directory = directory
        self._client = http_client

    async def get_public_key(
        self,
        merchant_id: str,
        kid: str,
        session: Any = None,
        *,
        base_url: str | None = None,
    ) -> dict[str, Any] | None:
        resolved_base = base_url
        if not resolved_base and self._directory is not None:
            merchant = await self._directory.get_merchant(merchant_id)
            if merchant is not None:
                resolved_base = merchant.base_url
        if not resolved_base:
            return None
        url = f"{resolved_base.rstrip('/')}/.well-known/merchant-keys.json"
        if self._client is not None:
            resp = await self._client.get(url, timeout=5.0)
        else:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(url)
        if resp.status_code != 200:
            return None
        data = resp.json()
        for key in data.get("keys") or []:
            if isinstance(key, dict) and key.get("kid") == kid:
                return key
        return None


class HttpMerchantCheckoutClient:
    """Fetches a fresh signed checkout JWS from ``GET {base_url}/v1/checkouts/{checkout_id}``."""

    def __init__(self, http_client: httpx.AsyncClient | None = None) -> None:
        self._client = http_client

    async def fetch_signed_checkout(self, merchant: Merchant, checkout_id: str) -> str:
        url = f"{merchant.base_url.rstrip('/')}/v1/checkouts/{checkout_id}"
        headers = {"Accept": "application/jose"}
        try:
            if self._client is not None:
                resp = await self._client.get(url, headers=headers, timeout=5.0)
            else:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    resp = await client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            raise DependencyUnavailableError(
                f"Failed to fetch fresh checkout from merchant: {exc}",
                details={"merchant_id": merchant.merchant_id, "checkout_id": checkout_id},
            ) from exc

        if resp.status_code == 404:
            raise CheckoutNotFoundError(checkout_id)
        if resp.status_code != 200:
            raise DependencyUnavailableError(
                f"Merchant returned HTTP {resp.status_code} during checkout re-fetch",
                details={"merchant_id": merchant.merchant_id, "checkout_id": checkout_id},
            )

        content_type = resp.headers.get("content-type", "")
        if "application/json" in content_type:
            body = resp.json()
            if isinstance(body, dict):
                token = body.get("signed_checkout") or body.get("jws")
                if isinstance(token, str) and token:
                    return token
        return resp.text.strip()


class CheckoutSnapshotRepository:
    """Append-only persistence adapter for the ``checkouts`` table."""

    async def save(self, session: Any, snapshot: CheckoutSnapshot) -> None:
        if session is None:
            raise DependencyUnavailableError("Database session is required to persist checkouts")
        row = CheckoutSnapshotModel(
            snapshot_id=snapshot.snapshot_id,
            checkout_id=snapshot.checkout_id,
            transaction_id=snapshot.transaction_id,
            merchant_id=snapshot.merchant_id,
            merchant_domain=snapshot.merchant_domain,
            payee_id=snapshot.payee_id,
            amount_minor=snapshot.amount_minor,
            currency=snapshot.currency,
            checkout_hash=snapshot.checkout_hash,
            kid=snapshot.kid,
            merchant_signature_valid=snapshot.merchant_signature_valid,
            signed_jws=snapshot.signed_jws,
            payload=snapshot.payload,
            expires_at=snapshot.expires_at,
            created_at=snapshot.created_at,
        )
        session.add(row)
        if hasattr(session, "flush"):
            await _maybe_await(session.flush())

    async def get_latest(self, session: Any, checkout_id: str) -> CheckoutSnapshot | None:
        if session is None:
            raise DependencyUnavailableError("Database session is required to read checkouts")
        stmt = (
            select(CheckoutSnapshotModel)
            .where(CheckoutSnapshotModel.checkout_id == checkout_id)
            .order_by(
                desc(CheckoutSnapshotModel.created_at),
                desc(CheckoutSnapshotModel.snapshot_id),
            )
            .limit(1)
        )
        result = await _maybe_await(session.execute(stmt))
        row = result.scalar_one_or_none()
        return row.to_schema() if row is not None else None


class CheckoutSnapshotServiceImpl:
    """Verifies merchant-signed checkouts and persists immutable snapshots."""

    def __init__(
        self,
        *,
        directory: MerchantDirectory,
        key_provider: MerchantKeyProvider,
        checkout_client: MerchantCheckoutClient | None = None,
        repository: CheckoutSnapshotRepository | None = None,
        session_provider: Callable[[], Any] | None = None,
    ) -> None:
        self.directory = directory
        self.key_provider = key_provider
        self.checkout_client = checkout_client
        self.repository = repository or CheckoutSnapshotRepository()
        self.session_provider = session_provider

    def _resolve_session(self, session: Any) -> Any:
        if session is not None:
            return session
        if self.session_provider is not None:
            return self.session_provider()
        return None

    async def _emit_invalid_signature(
        self,
        session: Any,
        *,
        transaction_id: str,
        checkout_id: str,
        merchant_id: str,
        kid: str,
        reason: str,
    ) -> None:
        await events.emit(
            session,
            transaction_id=transaction_id,
            event_type="CHECKOUT_SIGNATURE_INVALID",
            producer="grounding",
            actor={"type": "SERVICE", "id": "grounding"},
            refs={"checkout_id": checkout_id, "merchant_id": merchant_id},
            payload={"kid": kid, "reason": reason},
        )

    async def store_checkout(
        self,
        signed_checkout: str,
        merchant_id: str,
        transaction_id: str,
        session: Any = None,
    ) -> CheckoutSnapshot:
        """Verify merchant identity, Ed25519 signature, and expiry; persist snapshot."""
        sess = self._resolve_session(session)

        merchant = await self.directory.get_merchant(merchant_id)
        if merchant is None:
            raise MerchantNotInRegistryError(merchant_id)
        if merchant.status != "VERIFIED":
            raise MerchantSuspendedError(merchant_id)

        try:
            header, payload, signing_input, sig_bytes = parse_compact_jws(signed_checkout)
        except CheckoutSignatureInvalidError as exc:
            await self._emit_invalid_signature(
                sess,
                transaction_id=transaction_id,
                checkout_id="unknown",
                merchant_id=merchant_id,
                kid="unknown",
                reason=exc.message,
            )
            raise

        kid = str(header["kid"])
        raw_checkout_id = str(payload.get("checkout_id") or "unknown")

        jwk = await self.key_provider.get_public_key(merchant_id, kid, session=sess)
        if jwk is None:
            await self._emit_invalid_signature(
                sess,
                transaction_id=transaction_id,
                checkout_id=raw_checkout_id,
                merchant_id=merchant_id,
                kid=kid,
                reason="UNKNOWN_OR_REVOKED_KEY",
            )
            raise CheckoutSignatureInvalidError(
                f"No active public key {kid!r} found for merchant {merchant_id!r}",
                details={"merchant_id": merchant_id, "kid": kid},
            )

        try:
            public_key = load_ed25519_public_key_from_jwk(jwk)
            public_key.verify(sig_bytes, signing_input)
        except Exception as exc:
            await self._emit_invalid_signature(
                sess,
                transaction_id=transaction_id,
                checkout_id=raw_checkout_id,
                merchant_id=merchant_id,
                kid=kid,
                reason="SIGNATURE_VERIFICATION_FAILED",
            )
            raise CheckoutSignatureInvalidError(
                "Checkout JWS Ed25519 signature verification failed",
                details={"merchant_id": merchant_id, "kid": kid},
            ) from exc

        checkout_id, payee_id, total_minor, currency, expires_at = validate_checkout_payload(
            payload, expected_merchant_id=merchant_id
        )

        now = now_utc()
        if expires_at <= now:
            raise CheckoutExpiredError(checkout_id, expires_at)

        checkout_hash = hashing.digest(payload)
        snapshot = CheckoutSnapshot(
            snapshot_id=new_id("snap"),
            checkout_id=checkout_id,
            checkout_hash=checkout_hash,
            merchant_id=merchant_id,
            merchant_domain=merchant.domains[0],
            payee_id=payee_id,
            amount_minor=total_minor,
            currency=currency,
            merchant_signature_valid=True,
            expires_at=expires_at,
            transaction_id=transaction_id,
            kid=kid,
            signed_jws=signed_checkout,
            payload=payload,
            created_at=now,
        )

        await self.repository.save(sess, snapshot)
        await events.emit(
            sess,
            transaction_id=transaction_id,
            event_type="CHECKOUT_SNAPSHOT",
            producer="grounding",
            actor={"type": "SERVICE", "id": "grounding"},
            refs={"checkout_id": checkout_id, "merchant_id": merchant_id},
            payload={
                "checkout_hash": checkout_hash,
                "total_minor": total_minor,
                "currency": currency,
                "payee_id": payee_id,
                "expires_at": expires_at.isoformat(),
                "signature_valid": True,
                "snapshot_id": snapshot.snapshot_id,
            },
        )
        return snapshot

    async def get_checkout(
        self,
        checkout_id: str,
        session: Any = None,
    ) -> CheckoutSnapshot | None:
        """Retrieve the latest stored snapshot for ``checkout_id``."""
        sess = self._resolve_session(session)
        return await self.repository.get_latest(sess, checkout_id)

    async def refetch_checkout(
        self,
        checkout_id: str,
        session: Any = None,
    ) -> CheckoutSnapshot:
        """Fetch a fresh signed checkout from the merchant, verify, and persist a new snapshot."""
        sess = self._resolve_session(session)
        existing = await self.repository.get_latest(sess, checkout_id)
        if existing is None:
            raise CheckoutNotFoundError(checkout_id)

        if self.checkout_client is None:
            raise DependencyUnavailableError(
                "Merchant checkout client is not configured for fresh verification"
            )

        merchant = await self.directory.get_merchant(existing.merchant_id)
        if merchant is None:
            raise MerchantNotInRegistryError(existing.merchant_id)
        if merchant.status != "VERIFIED":
            raise MerchantSuspendedError(existing.merchant_id)

        fresh_jws = await self.checkout_client.fetch_signed_checkout(merchant, checkout_id)
        return await self.store_checkout(
            signed_checkout=fresh_jws,
            merchant_id=existing.merchant_id,
            transaction_id=existing.transaction_id,
            session=sess,
        )
