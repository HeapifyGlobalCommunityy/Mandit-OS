"""Async Mandit agent SDK client with KYA auth, auto-refresh, signing, and idempotency."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx
from ulid import ULID

from .errors import (
    AuthenticationError,
    DependencyUnavailableError,
    ManditError,
    TransportError,
    ValidationError,
    exception_for_error,
)
from .signing import Ed25519Signer

logger = logging.getLogger("mandit_sdk")

_READ_ONLY_TOOLS = frozenset(
    {
        "merchant.search",
        "merchant.get_product",
        "web.fetch",
        "purchase.status",
    }
)
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_TRANSIENT_STATUSES = frozenset({502, 503, 504})


@dataclass(frozen=True)
class CredentialInfo:
    """Non-secret metadata about the active KYA credential."""

    token_type: str
    expires_in: int
    scopes: frozenset[str]
    key_id: str


@dataclass(frozen=True, repr=False)
class _Credential:
    access_token: str = field(repr=False)
    expires_in: int
    scopes: frozenset[str]
    key_id: str
    issued_at: float
    refresh_at: float

    def __repr__(self) -> str:
        return (
            f"_Credential(key_id={self.key_id!r}, expires_in={self.expires_in}, "
            f"scopes={sorted(self.scopes)!r})"
        )


def _parse_error_response(response: httpx.Response) -> ManditError:
    request_id = response.headers.get("x-request-id")
    code = f"HTTP_{response.status_code}"
    if response.status_code in (400, 422):
        code = "VALIDATION_ERROR"
    elif response.status_code >= 500:
        code = "INTERNAL_ERROR"
    if response.status_code == 503:
        code = "DEPENDENCY_UNAVAILABLE"
    message = f"HTTP {response.status_code}"
    details: dict[str, Any] = {}
    try:
        payload = response.json()
    except ValueError:
        payload = None
    if isinstance(payload, Mapping) and isinstance(payload.get("error"), Mapping):
        err = payload["error"]
        if isinstance(err.get("code"), str) and err["code"]:
            code = err["code"]
        if isinstance(err.get("message"), str) and err["message"]:
            message = err["message"]
        if isinstance(err.get("request_id"), str) and err["request_id"]:
            request_id = err["request_id"]
        if isinstance(err.get("details"), Mapping):
            details = dict(err["details"])
    return exception_for_error(
        code,
        message,
        status_code=response.status_code,
        request_id=request_id,
        details=details,
    )


class ManditClient:
    """Signed HTTP client for Mandit agents (modules/01 section 5.4)."""

    def __init__(
        self,
        *,
        base_url: str,
        agent_id: str,
        signer: Ed25519Signer,
        key_id: str | None = None,
        timeout: float = 30.0,
        max_retries: int = 2,
        refresh_fraction: float = 0.8,
        http_client: httpx.AsyncClient | None = None,
        clock: Callable[[], float] | None = None,
        wall_clock: Callable[[], datetime] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        if not base_url or not base_url.startswith(("http://", "https://")):
            raise ValidationError("VALIDATION_ERROR", "base_url must be an http(s) URL")
        if not agent_id:
            raise ValidationError("VALIDATION_ERROR", "agent_id is required")
        if not 0 < refresh_fraction <= 1.0:
            raise ValidationError("VALIDATION_ERROR", "refresh_fraction must be in (0, 1]")
        if max_retries < 0:
            raise ValidationError("VALIDATION_ERROR", "max_retries must be >= 0")

        self._base_url = base_url.rstrip("/")
        self._agent_id = agent_id
        self._signer = signer
        self._explicit_key_id = key_id or signer.key_id
        self._resolved_key_id = self._explicit_key_id
        self._max_retries = max_retries
        self._refresh_fraction = refresh_fraction
        self._owns_client = http_client is None
        self._http = http_client or httpx.AsyncClient(timeout=timeout)
        self._clock = clock or time.monotonic
        self._wall_clock = wall_clock or (lambda: datetime.now(UTC))
        self._sleep = sleep or asyncio.sleep
        self._auth_lock = asyncio.Lock()
        self._credential: _Credential | None = None
        self.transaction_id: str | None = None

    def __repr__(self) -> str:
        return (
            f"ManditClient(base_url={self._base_url!r}, agent_id={self._agent_id!r}, "
            f"key_id={self._resolved_key_id!r}, authenticated={self._credential is not None})"
        )

    async def __aenter__(self) -> ManditClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    @property
    def key_id(self) -> str | None:
        return self._resolved_key_id

    @property
    def credential_info(self) -> CredentialInfo | None:
        cred = self._credential
        if cred is None:
            return None
        return CredentialInfo(
            token_type="KYA",
            expires_in=cred.expires_in,
            scopes=cred.scopes,
            key_id=cred.key_id,
        )

    async def _resolve_key_id(self) -> str:
        if self._resolved_key_id:
            return self._resolved_key_id
        url = f"{self._base_url}/.well-known/mandit/agents/{self._agent_id}.jwks"
        try:
            response = await self._http.get(url, headers={"X-Request-ID": f"req_{ULID()}"})
        except httpx.TransportError as exc:
            raise TransportError(
                "DEPENDENCY_UNAVAILABLE", "Failed to fetch agent JWKS directory"
            ) from exc
        if response.status_code >= 400:
            raise _parse_error_response(response)
        try:
            body = response.json()
        except ValueError as exc:
            raise DependencyUnavailableError(
                "DEPENDENCY_UNAVAILABLE", "Invalid agent JWKS directory response"
            ) from exc
        expected_x = self._signer.public_jwk["x"]
        for entry in body.get("keys", []) if isinstance(body, Mapping) else []:
            if (
                isinstance(entry, Mapping)
                and entry.get("status") == "ACTIVE"
                and entry.get("x") == expected_x
                and isinstance(entry.get("kid"), str)
                and entry["kid"]
            ):
                self._resolved_key_id = entry["kid"]
                return self._resolved_key_id
        raise AuthenticationError(
            "KEY_NOT_BOUND", "Signer public key is not an active key in the agent directory"
        )

    async def _post_json_public(self, path: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        url = f"{self._base_url}{path}"
        headers = {
            "Content-Type": "application/json",
            "X-Request-ID": f"req_{ULID()}",
        }
        try:
            response = await self._http.post(
                url,
                content=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
                headers=headers,
            )
        except httpx.TransportError as exc:
            raise TransportError("DEPENDENCY_UNAVAILABLE", "Authentication request failed") from exc
        if response.status_code >= 400:
            raise _parse_error_response(response)
        try:
            data = response.json()
        except ValueError as exc:
            raise DependencyUnavailableError(
                "DEPENDENCY_UNAVAILABLE", "Invalid JSON from identity endpoint"
            ) from exc
        if not isinstance(data, dict):
            raise DependencyUnavailableError(
                "DEPENDENCY_UNAVAILABLE", "Unexpected identity response shape"
            )
        return data

    async def _authenticate_locked(self) -> CredentialInfo:
        kid = await self._resolve_key_id()
        challenge = await self._post_json_public(
            f"/v1/agents/{self._agent_id}/challenge",
            {"key_id": kid},
        )
        challenge_id = challenge.get("challenge_id")
        nonce = challenge.get("nonce")
        if not isinstance(challenge_id, str) or not isinstance(nonce, str):
            raise DependencyUnavailableError(
                "DEPENDENCY_UNAVAILABLE", "Malformed challenge response"
            )
        signature = self._signer.sign_challenge(nonce=nonce, agent_id=self._agent_id)
        token_body = await self._post_json_public(
            f"/v1/agents/{self._agent_id}/token",
            {
                "challenge_id": challenge_id,
                "key_id": kid,
                "signature": signature,
            },
        )
        access_token = token_body.get("access_token")
        expires_in = token_body.get("expires_in")
        scope_str = token_body.get("scope", "")
        if (
            not isinstance(access_token, str)
            or not access_token
            or type(expires_in) is not int
            or expires_in <= 0
            or not isinstance(scope_str, str)
        ):
            raise DependencyUnavailableError("DEPENDENCY_UNAVAILABLE", "Malformed token response")
        now = self._clock()
        scopes = frozenset(scope_str.split())
        self._credential = _Credential(
            access_token=access_token,
            expires_in=expires_in,
            scopes=scopes,
            key_id=kid,
            issued_at=now,
            refresh_at=now + (self._refresh_fraction * expires_in),
        )
        logger.debug(
            "Issued KYA credential for agent=%s key_id=%s expires_in=%s",
            self._agent_id,
            kid,
            expires_in,
        )
        return CredentialInfo(
            token_type="KYA",
            expires_in=expires_in,
            scopes=scopes,
            key_id=kid,
        )

    async def authenticate(self) -> CredentialInfo:
        """Perform challenge-response authentication to obtain a fresh KYA JWT."""
        async with self._auth_lock:
            return await self._authenticate_locked()

    async def _ensure_credential(self) -> _Credential:
        async with self._auth_lock:
            cred = self._credential
            if cred is None or self._clock() >= cred.refresh_at:
                await self._authenticate_locked()
            assert self._credential is not None
            return self._credential

    async def open_transaction(self, mandate_id: str) -> dict[str, Any]:
        """Open a transaction under a mandate and remember its transaction_id."""
        result = await self.tool(
            "transaction.open",
            {"mandate_id": mandate_id},
            mutating=True,
        )
        data = result.get("data")
        if isinstance(data, Mapping) and isinstance(data.get("transaction_id"), str):
            self.transaction_id = data["transaction_id"]
        return result

    async def tool(
        self,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        transaction_id: str | None = None,
        idempotency_key: str | None = None,
        mutating: bool | None = None,
    ) -> dict[str, Any]:
        """Call a Gateway tool with signed headers and KYA authentication."""
        if not tool_name:
            raise ValidationError("VALIDATION_ERROR", "tool_name is required")
        is_mutating = (tool_name not in _READ_ONLY_TOOLS) if mutating is None else mutating
        extra_headers: dict[str, str] = {}
        active_txn = transaction_id if transaction_id is not None else self.transaction_id
        if active_txn and tool_name != "transaction.open":
            extra_headers["Mandit-Transaction-ID"] = active_txn
        response = await self.request(
            "POST",
            f"/v1/gateway/tools/{tool_name}",
            json_body=dict(arguments or {}),
            headers=extra_headers,
            mutating=is_mutating,
            idempotency_key=idempotency_key,
        )
        try:
            body = response.json()
        except ValueError as exc:
            raise DependencyUnavailableError(
                "DEPENDENCY_UNAVAILABLE", "Gateway returned non-JSON body"
            ) from exc
        if not isinstance(body, dict):
            raise DependencyUnavailableError(
                "DEPENDENCY_UNAVAILABLE", "Gateway returned unexpected body type"
            )
        return body

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        mutating: bool | None = None,
        idempotency_key: str | None = None,
    ) -> httpx.Response:
        """Send an RFC 9421 + KYA-signed HTTP request, refreshing and retrying safely."""
        if not path.startswith("/") or path.startswith(("//", "/\\")):
            raise ValidationError("VALIDATION_ERROR", "Expected a path starting with a single /")
        if json_body is not None and body is not None:
            raise ValidationError("VALIDATION_ERROR", "Specify either json_body or body, not both")
        upper_method = method.upper()
        raw_body = (
            json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            if json_body is not None
            else (body or b"")
        )
        is_mutating = (upper_method in _MUTATING_METHODS) if mutating is None else mutating
        idem_key = idempotency_key or (f"idem_{ULID()}" if is_mutating else None)
        target_url = f"{self._base_url}{path}"
        retry_limit = 0 if is_mutating else self._max_retries

        retried_expiry = False
        attempt = 0
        while True:
            cred = await self._ensure_credential()
            base_headers = dict(headers or {})
            if json_body is not None and not any(k.lower() == "content-type" for k in base_headers):
                base_headers["Content-Type"] = "application/json"
            if idem_key is not None and not any(
                k.lower() == "idempotency-key" for k in base_headers
            ):
                base_headers["Idempotency-Key"] = idem_key
            base_headers.setdefault("X-Request-ID", f"req_{ULID()}")
            # Overwrite any caller-supplied Authorization cleanly.
            base_headers = {k: v for k, v in base_headers.items() if k.lower() != "authorization"}
            base_headers["Authorization"] = f"KYA {cred.access_token}"

            built = self._http.build_request(
                upper_method,
                target_url,
                params=params,
                content=raw_body,
                headers=base_headers,
            )
            signed_headers = self._signer.sign_request(
                method=built.method,
                url=str(built.url),
                headers=dict(built.headers),
                body=raw_body,
                key_id=cred.key_id,
                created=self._wall_clock(),
            )
            for key, value in signed_headers.items():
                built.headers[key] = value

            try:
                response = await self._http.send(built, follow_redirects=False)
            except httpx.TransportError as exc:
                if attempt < retry_limit:
                    await self._sleep(0.1 * (2**attempt))
                    attempt += 1
                    continue
                raise TransportError(
                    "DEPENDENCY_UNAVAILABLE", "HTTP request to Mandit failed"
                ) from exc

            if response.status_code == 401:
                parsed = _parse_error_response(response)
                if parsed.code == "KYA_TOKEN_EXPIRED":
                    if self._credential is cred:
                        self._credential = None
                    if not retried_expiry and not is_mutating:
                        retried_expiry = True
                        continue
                raise parsed

            if response.status_code in _TRANSIENT_STATUSES and attempt < retry_limit:
                await self._sleep(0.1 * (2**attempt))
                attempt += 1
                continue

            if response.status_code >= 400:
                raise _parse_error_response(response)
            return response
