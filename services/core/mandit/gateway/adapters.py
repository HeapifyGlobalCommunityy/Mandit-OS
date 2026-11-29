"""Adapters behind the gateway ports.

HTTP adapters (merchant API, page fetcher) are real. The rest are Phase 1 stand-ins, used only
outside the cloud profile (``wiring.py`` refuses it):

- ``FixtureAgentVerifier``: one dev agent and a static token, until Team 1's ``verify_request``
  (KYA JWT + RFC 9421 signature + nonce) exists. It proves nothing about key possession.
- ``FixtureMandates``: mandates from a file, until the mandates module exists. No signature check.
- In-memory transactions, tool-call log and rate limiter (the spec's Redis bucket comes later).
- ``Unavailable``: Team 3 checkouts and proposals, Team 4 decisions and payments. Every call fails
  closed with 503 until those are wired.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import httpx
import yaml
from ulid import ULID

from mandit.common import events as common_events
from mandit.grounding.interface import Merchant
from mandit.identity.schemas import AgentContext
from mandit.safety.interface import EgressPolicy, EgressRefused, resolve_checked

from .errors import GatewayError, identity_error, unavailable
from .ports import (
    CheckoutSnapshot,
    DecisionView,
    EventSink,
    FetchedPage,
    GatewayRequest,
    MandateView,
    PaymentView,
    ProposalCreate,
    ProposalView,
    ToolCallRecord,
    Transaction,
)

FIXTURES = Path(__file__).parent / "fixtures" / "local.yaml"
MIN_DEV_TOKEN_LENGTH = 32
PRODUCER = "mandit-gateway"


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def load_fixtures(path: Path = FIXTURES) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping")
    return data


# --- identity ------------------------------------------------------------------------------------
class FixtureAgentVerifier:
    """Accepts ``Authorization: KYA <token>`` for one dev agent. Refuses everything without a
    configured token of at least 32 characters."""

    def __init__(
        self, token: str | None, agent: Mapping[str, Any], clock: Callable[[], datetime] = _now
    ) -> None:
        self._digest = (
            hashlib.sha256(token.encode()).digest()
            if token and len(token) >= MIN_DEV_TOKEN_LENGTH
            else None
        )
        self._agent = agent
        self._clock = clock

    async def verify_request(self, request: GatewayRequest) -> AgentContext:
        scheme, _, credential = request.headers.get("authorization", "").partition(" ")
        if scheme != "KYA" or not credential:
            raise identity_error("UNAUTHENTICATED", "KYA credential required")
        presented = hashlib.sha256(credential.encode()).digest()
        if self._digest is None or not hmac.compare_digest(presented, self._digest):
            raise identity_error("KYA_TOKEN_INVALID", "Invalid KYA credential")
        a = self._agent
        return AgentContext(
            agent_id=a["agent_id"],
            operator_id=a["operator_id"],
            key_id=a["key_id"],
            key_thumbprint=a["key_thumbprint"],
            scopes=frozenset(a["scopes"]),
            credential_id=f"kya_dev_{ULID()}",
            verified_at=self._clock(),
        )


# --- mandates ------------------------------------------------------------------------------------
@dataclass(frozen=True)
class FixtureMandate:
    view: MandateView
    agent_key_thumbprint: str | None
    status: str
    not_before: datetime
    expires_at: datetime


class FixtureMandates:
    def __init__(
        self, mandates: list[Mapping[str, Any]], clock: Callable[[], datetime] = _now
    ) -> None:
        self._by_id: dict[str, FixtureMandate] = {}
        for m in mandates:
            c = m["constraints"]
            view = MandateView(
                mandate_id=m["mandate_id"],
                user_id=m["user_id"],
                agent_id=m["agent_id"],
                allowed_merchants=tuple(c["allowed_merchants"]),
                allowed_domains=tuple(d.lower() for d in c["allowed_domains"]),
            )
            self._by_id[view.mandate_id] = FixtureMandate(
                view=view,
                agent_key_thumbprint=m.get("agent_key_thumbprint"),
                status=m.get("status", "ACTIVE"),
                not_before=_aware(m["not_before"]),
                expires_at=_aware(m["expires_at"]),
            )
        self._clock = clock

    async def assert_usable(self, mandate_id: str, agent: AgentContext) -> MandateView:
        m = self._by_id.get(mandate_id)
        now = self._clock()
        if m is None:
            raise _mandate(404, "MANDATE_NOT_FOUND", "Mandate does not exist")
        if m.status != "ACTIVE":
            raise _mandate(410, "MANDATE_REVOKED", "Mandate is not active")
        if now < m.not_before:
            raise _mandate(422, "MANDATE_NOT_YET_VALID", "Mandate is not valid yet")
        if now >= m.expires_at:
            raise _mandate(410, "MANDATE_EXPIRED", "Mandate has expired")
        thumb = m.agent_key_thumbprint
        if m.view.agent_id != agent.agent_id or (thumb and thumb != agent.key_thumbprint):
            raise _mandate(403, "AGENT_NOT_BOUND_TO_MANDATE", "Mandate is bound to another agent")
        return m.view


def _mandate(status: int, code: str, message: str) -> GatewayError:
    return GatewayError(status, code, message, reason_class="MANDATE")


def _aware(value: Any) -> datetime:
    parsed = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    if parsed.tzinfo is None:
        raise ValueError("fixture timestamps must carry a time zone")
    return parsed


# --- transactions, addresses, log, rate limit, events --------------------------------------------
class InMemoryTransactions:
    def __init__(self, events: EventSink, clock: Callable[[], datetime] = _now) -> None:
        self._rows: dict[str, Transaction] = {}
        self._events = events
        self._clock = clock

    async def open(self, mandate: MandateView, agent: AgentContext) -> Transaction:
        txn = Transaction(
            f"txn_{ULID()}",
            mandate.mandate_id,
            agent.agent_id,
            mandate.user_id,
            "OPEN",
            self._clock(),
        )
        self._rows[txn.transaction_id] = txn
        refs = {"mandate_id": txn.mandate_id, "agent_id": txn.agent_id, "user_id": txn.user_id}
        await self._events.emit(
            "TRANSACTION_OPENED",
            txn.transaction_id,
            refs,
            {"opened_at": _iso(txn.opened_at)},
            {"type": "AGENT", "id": agent.agent_id},
        )
        return txn

    async def get(self, transaction_id: str) -> Transaction | None:
        return self._rows.get(transaction_id)


class FixtureAddressBook:
    def __init__(self, addresses: Mapping[str, Mapping[str, Mapping[str, Any]]]) -> None:
        self._addresses = addresses

    async def resolve(self, user_id: str, ship_to_ref: str) -> dict[str, Any] | None:
        found = self._addresses.get(user_id, {}).get(ship_to_ref)
        return dict(found) if found is not None else None


class InMemoryToolCallLog:
    def __init__(self) -> None:
        self.records: list[ToolCallRecord] = []

    async def record(self, record: ToolCallRecord) -> None:
        self.records.append(record)


class TokenBucketLimiter:
    """Per-key bucket holding ``per_minute`` tokens, refilled continuously."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._buckets: dict[str, tuple[float, float]] = {}
        self._clock = clock

    def allow(self, key: str, per_minute: int) -> bool:
        now = self._clock()
        tokens, last = self._buckets.get(key, (float(per_minute), now))
        tokens = min(float(per_minute), tokens + (now - last) * per_minute / 60.0)
        if tokens < 1.0:
            self._buckets[key] = (tokens, now)
            return False
        self._buckets[key] = (tokens - 1.0, now)
        return True


class CommonEventSink:
    """``mandit.common.events`` without a session: in memory until the outbox is wired."""

    async def emit(
        self,
        event_type: str,
        transaction_id: str | None,
        refs: dict[str, str],
        payload: dict[str, Any],
        actor: dict[str, str],
    ) -> None:
        await common_events.emit(
            None,
            transaction_id=transaction_id,
            event_type=event_type,
            producer=PRODUCER,
            actor=actor,
            refs=refs,
            payload=payload,
        )


# --- not yet available ---------------------------------------------------------------------------
class Unavailable:
    """Stands in for a module that does not exist yet; every call fails closed with 503."""

    def __init__(self, what: str) -> None:
        self._what = what

    async def store_checkout(self, signed: str, merchant_id: str, txn: str) -> CheckoutSnapshot:
        raise unavailable(self._what)

    async def create_proposal(self, req: ProposalCreate, agent: AgentContext) -> ProposalView:
        raise unavailable(self._what)

    async def verify(self, proposal_id: str) -> None:
        raise unavailable(self._what)

    async def get(self, proposal_id: str) -> ProposalView | None:
        raise unavailable(self._what)

    async def evaluate(self, proposal_id: str) -> DecisionView:
        raise unavailable(self._what)

    async def latest_for_proposal(self, proposal_id: str) -> DecisionView | None:
        raise unavailable(self._what)

    async def execute(self, proposal_id: str, idempotency_key: str) -> PaymentView:
        raise unavailable(self._what)

    async def get_by_proposal(self, proposal_id: str) -> PaymentView | None:
        raise unavailable(self._what)


# --- HTTP ----------------------------------------------------------------------------------------
async def _read_limited(resp: httpx.Response, max_bytes: int) -> bytes:
    chunks, size = [], 0
    async for chunk in resp.aiter_bytes():
        size += len(chunk)
        if size > max_bytes:
            raise GatewayError(413, "PAYLOAD_TOO_LARGE", "Upstream content exceeds the size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _mime(resp: httpx.Response) -> str:
    return (
        str(resp.headers.get("content-type", "application/octet-stream")).split(";", 1)[0].strip()
    )


class HttpMerchantClient:
    """Mock merchant API (modules/03 section 4). Only registry ``base_url`` values are called.

    Service authentication to the merchant (REFERENCE section 8.3) is not sent yet.
    """

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        max_bytes: int = 2_000_000,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._transport = transport

    async def _send(self, method: str, url: str, **kwargs: Any) -> FetchedPage:
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                async with client.stream(method, url, **kwargs) as resp:
                    if resp.status_code == 404:
                        raise GatewayError(404, "NOT_FOUND", "Not found at the merchant")
                    if not 200 <= resp.status_code < 300:
                        raise unavailable("The merchant")
                    body = await _read_limited(resp, self._max_bytes)
                    return FetchedPage(str(resp.request.url), resp.status_code, _mime(resp), body)
        except httpx.HTTPError as exc:
            raise unavailable("The merchant") from exc

    async def search(
        self, merchant: Merchant, query: str, category: str | None, limit: int
    ) -> FetchedPage:
        params: dict[str, Any] = {"q": query, "limit": limit}
        if category:
            params["category"] = category
        return await self._send("GET", f"{merchant.base_url}/v1/catalog/products", params=params)

    async def get_product(self, merchant: Merchant, sku: str) -> FetchedPage:
        url = f"{merchant.base_url}/v1/catalog/products/{quote(sku, safe='')}"
        return await self._send("GET", url)

    async def create_checkout(self, merchant: Merchant, body: dict[str, Any]) -> str:
        page = await self._send("POST", f"{merchant.base_url}/v1/checkouts", json=body)
        jws = page.body.decode("ascii", errors="replace").strip()
        if jws.count(".") != 2 or len(jws) > 64_000:
            raise unavailable("The merchant")
        return jws


Resolver = Callable[[str, int, EgressPolicy], Any]


class GuardedPageFetcher:
    """``web.fetch`` transport: static HTML over HTTP(S), no script execution.

    Every hop is checked against the caller's allowlist and the egress guard, then connected to
    the vetted address (no DNS rebinding); the host name is kept for ``Host`` and TLS SNI.
    """

    def __init__(
        self,
        policy: EgressPolicy,
        *,
        resolve: Resolver = resolve_checked,
        timeout: float = 10.0,
        max_bytes: int = 5_000_000,
        max_redirects: int = 3,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._policy = policy
        self._resolve = resolve
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._max_redirects = max_redirects
        self._transport = transport

    async def fetch(self, url: str, allowed: Callable[[str], bool]) -> FetchedPage:
        current = url
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                for _ in range(self._max_redirects + 1):
                    request = await self._build(client, current, allowed)
                    resp = await client.send(request, stream=True)
                    try:
                        location = resp.headers.get("location")
                        if resp.status_code in (301, 302, 303, 307, 308) and location:
                            current = urljoin(current, location)
                            continue
                        body = await _read_limited(resp, self._max_bytes)
                        return FetchedPage(current, resp.status_code, _mime(resp), body)
                    finally:
                        await resp.aclose()
        except httpx.HTTPError as exc:
            raise unavailable("The page") from exc
        raise unavailable("The page (too many redirects)")

    async def _build(
        self, client: httpx.AsyncClient, url: str, allowed: Callable[[str], bool]
    ) -> httpx.Request:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https") or not host or not allowed(host):
            raise _egress()
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            addr = await self._resolve(host, port, self._policy)
        except EgressRefused as exc:
            raise _egress() from exc
        literal = f"[{addr}]" if ipaddress.ip_address(addr).version == 6 else addr
        target = urlunsplit((parts.scheme, f"{literal}:{port}", parts.path or "/", parts.query, ""))
        default = port == (443 if parts.scheme == "https" else 80)
        headers = {
            "Host": host if default else f"{host}:{port}",
            "User-Agent": "mandit-gateway/0.1",
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9",
        }
        extensions = {"sni_hostname": host} if parts.scheme == "https" else {}
        return client.build_request("GET", target, headers=headers, extensions=extensions)


def _egress() -> GatewayError:
    return GatewayError(403, "EGRESS_DENIED", "Destination not allowed", reason_class="SAFETY")
