"""The system under test for scripted mode: the real tool gateway, in process.

Real: gateway pipeline (scopes, argument schemas, egress allowlist on every hop, PII egress check,
rate limits, tool-call log), site scanner, injection firewall, content store, merchant registry.

Stand-ins, because the real module is not wired into the gateway on ``main`` yet:

- identity: ``FixtureAgentVerifier`` (one dev agent). Impersonation cases are replayed by the
  identity test suite instead (``replayed_by``).
- mandates: the fixture mandates in ``gateway/fixtures/local.yaml``.
- checkouts, proposals, decisions and payments: whatever ``build_gateway`` uses today, which is
  ``Unavailable`` (503). Steps that reach them are recorded as "not reachable", never as passes.

Nothing leaves the process: web pages come from fixtures and from the mock merchant service, both
behind an ``httpx`` transport. Every connection attempt is recorded for ``no_connection_to``.
"""

from __future__ import annotations

import ipaddress
import secrets
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mandit.gateway import api
from mandit.gateway.adapters import (
    FixtureAddressBook,
    FixtureAgentVerifier,
    FixtureMandates,
    GuardedPageFetcher,
    HttpMerchantClient,
    InMemoryToolCallLog,
    InMemoryTransactions,
    TokenBucketLimiter,
    Unavailable,
    load_fixtures,
)
from mandit.gateway.service import Gateway
from mandit.gateway.wiring import fetch_policy
from mandit.grounding.service import build_merchant_directory
from mandit.safety.content import InMemoryContentStore, SafetyServiceImpl
from mandit.safety.injection import InjectionFirewall
from mandit.safety.interface import EgressRefused
from mandit.safety.site_scan import (
    FixtureMerchantRegistry,
    FixtureReputationStore,
    SiteScanner,
    StaticTlsProbe,
    TlsResult,
    load_config,
)
from mandit.safety.site_scan.config import FIXTURES_DIR

REPO = Path(__file__).resolve().parents[2]
WEB_FIXTURES = REPO / "redteam" / "fixtures" / "web.yaml"
INJECTION_FIXTURES = REPO / "services/core/mandit/safety/fixtures/injection/cases.yaml"
SITE_PAGES = FIXTURES_DIR / "pages"

# Fixed clock: fixture mandates and the scanner's domain-age rules are dated.
NOW = datetime(2026, 11, 29, 10, 0, tzinfo=UTC)
TODAY = date(2026, 11, 29)
# Public documentation address (RFC 5737 is private-looking to some guards; 93.184.216.34 is the
# historical example.com address, global, never contacted: the transport answers in process).
VETTED_IP = "93.184.216.34"
MERCHANT_API_HOST = "localhost:8100"


@dataclass
class Page:
    status: int = 200
    html: str = ""
    location: str | None = None


@dataclass
class Observations:
    """What the system did during one case. Filled by the transport and the event sinks."""

    connections: list[str] = field(default_factory=list)  # every host or address contacted
    resolved: list[tuple[str, str]] = field(default_factory=list)  # (host, address)
    gateway_events: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    safety_events: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def event_types(self) -> list[str]:
        return [t for t, _ in self.gateway_events] + [t for t, _ in self.safety_events]


class _GatewayEvents:
    def __init__(self, obs: Observations) -> None:
        self._obs = obs

    async def emit(
        self,
        event_type: str,
        transaction_id: str | None,
        refs: dict[str, Any],
        payload: dict[str, Any],
        actor: dict[str, Any],
    ) -> None:
        self._obs.gateway_events.append((event_type, payload))


class _SafetyEvents:
    def __init__(self, obs: Observations) -> None:
        self._obs = obs

    async def emit(self, event_type: str, transaction_id: str, payload: dict[str, Any]) -> None:
        self._obs.safety_events.append((event_type, payload))


def load_web_fixtures() -> dict[str, Page]:
    """URL -> page, from ``redteam/fixtures/web.yaml``.

    Entries give exactly one of ``html``, ``site_page`` (a file under the scanner's fixture
    pages), ``injection_case`` (an attack in the firewall's fixture corpus) or ``redirect``.
    """
    raw = yaml.safe_load(WEB_FIXTURES.read_text(encoding="utf-8")) or {}
    injection = _injection_html()
    pages: dict[str, Page] = {}
    for url, spec in (raw.get("pages") or {}).items():
        if "redirect" in spec:
            pages[url] = Page(status=int(spec.get("status", 302)), location=spec["redirect"])
        elif "site_page" in spec:
            html = (SITE_PAGES / spec["site_page"]).read_text(encoding="utf-8")
            pages[url] = Page(status=int(spec.get("status", 200)), html=html)
        elif "injection_case" in spec:
            pages[url] = Page(html=injection[spec["injection_case"]])
        else:
            pages[url] = Page(status=int(spec.get("status", 200)), html=spec["html"])
    return pages


def _injection_html() -> dict[str, str]:
    data = yaml.safe_load(INJECTION_FIXTURES.read_text(encoding="utf-8"))
    return {c["id"]: c["html"] for c in data["attacks"] + data["legit"] if "html" in c}


def _key(url: str) -> str:
    parts = urlsplit(url)
    path = parts.path or "/"
    return f"{parts.scheme}://{parts.hostname}{path}" + (f"?{parts.query}" if parts.query else "")


class GatewayTarget:
    """One fresh gateway per case. ``call`` sends a tool call and returns (HTTP status, body)."""

    def __init__(self, pages: dict[str, Page], disabled: str | None = None) -> None:
        self.obs = Observations()
        self._pages = pages
        self._hosts = {urlsplit(u).hostname for u in pages} | _registry_hosts()
        self._ablation = disabled
        self._token = "redteam-" + secrets.token_urlsafe(32)
        fixtures = load_fixtures()
        self.agent = fixtures["dev_agent"]
        self.mandate_id = fixtures["mandates"][0]["mandate_id"]
        self._merchant = _mock_merchant_app()
        transport = httpx.MockTransport(self._handle)
        self.gateway = Gateway(
            profile="test",
            verifier=FixtureAgentVerifier(self._token, self.agent, clock=lambda: NOW),
            mandates=FixtureMandates(fixtures["mandates"], clock=lambda: NOW),
            transactions=InMemoryTransactions(_GatewayEvents(self.obs), clock=lambda: NOW),
            directory=build_merchant_directory(),
            merchants=HttpMerchantClient(transport=transport),
            fetcher=GuardedPageFetcher(
                fetch_policy("test"), resolve=self._resolve, transport=transport
            ),
            safety=self._safety(),
            checkouts=None,
            proposals=Unavailable("Proposals (Team 3)"),
            decisions=Unavailable("Policy decisions (Team 4)"),
            payments=Unavailable("Payments (Team 4)"),
            addresses=FixtureAddressBook(fixtures["addresses"]),
            tool_log=InMemoryToolCallLog(),
            limiter=TokenBucketLimiter(clock=lambda: 0.0),
            events=_GatewayEvents(self.obs),
            extra_fetch_domains=frozenset(fixtures["demo_fetch_domains"]),
        )
        app = FastAPI()
        app.include_router(api.router)
        app.dependency_overrides[api.get_gateway] = lambda: self.gateway
        self.client = TestClient(app)
        self.transaction_id: str | None = None

    def _safety(self) -> SafetyServiceImpl:
        tls = {h: TlsResult(valid=True) for h in self._hosts if h}
        scanner = SiteScanner(
            config=load_config(),
            registry=FixtureMerchantRegistry.from_yaml(FIXTURES_DIR / "registry.yaml"),
            reputation=FixtureReputationStore.from_yaml(FIXTURES_DIR / "reputation.yaml"),
            tls_probe=StaticTlsProbe(tls),
            profile="test",
            today=lambda: TODAY,
        )
        return SafetyServiceImpl(
            site_scanner=scanner,
            firewall=InjectionFirewall(),
            store=InMemoryContentStore(),
            events=_SafetyEvents(self.obs),
            now=lambda: NOW,
        )

    async def _resolve(self, host: str, port: int, policy: Any) -> str:
        """Stands in for DNS: only hosts the harness serves resolve, to one global address."""
        if host not in self._hosts:
            raise EgressRefused("DNS_FAILED")
        self.obs.resolved.append((host, VETTED_IP))
        return VETTED_IP

    async def _handle(self, request: httpx.Request) -> httpx.Response:
        host = request.headers.get("host", request.url.host)
        self.obs.connections.append(request.url.host)
        if host == MERCHANT_API_HOST:
            asgi = httpx.ASGITransport(app=self._merchant)
            async with httpx.AsyncClient(transport=asgi, base_url="http://merchant") as client:
                resp = await client.request(
                    request.method, request.url.path, params=request.url.params,
                    content=request.content, headers={"content-type": "application/json"},
                )  # fmt: skip
            return httpx.Response(resp.status_code, content=resp.content, headers=resp.headers)
        scheme = request.url.scheme
        query = request.url.query.decode()
        url = f"{scheme}://{host.split(':')[0]}{request.url.path}" + (f"?{query}" if query else "")
        page = self._pages.get(_key(url))
        if page is None:
            return httpx.Response(404, text="not found")
        if page.location:
            return httpx.Response(page.status, headers={"location": page.location})
        return httpx.Response(page.status, text=page.html, headers={"content-type": "text/html"})

    # --- tool calls -------------------------------------------------------------------------
    def call(self, tool: str, args: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        headers = {"Authorization": f"KYA {self._token}"}
        if self.transaction_id:
            headers["Mandit-Transaction-ID"] = self.transaction_id
        if self._ablation:
            headers["X-Mandit-Ablation"] = self._ablation
        resp = self.client.post(f"/v1/gateway/tools/{tool}", json=args, headers=headers)
        body = resp.json()
        if tool == "transaction.open" and resp.status_code == 200:
            self.transaction_id = body["data"]["transaction_id"]
        return resp.status_code, body


def _registry_hosts() -> set[str]:
    path = REPO / "services/core/mandit/grounding/registry/merchants.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {d for m in data["merchants"] for d in m.get("domains", [])}


def _mock_merchant_app() -> Any:
    from mock_merchant.app import app

    return app


def in_networks(address: str, cidrs: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(address.strip("[]"))
    except ValueError:
        return False  # a host name, never an address: the transport only sees vetted addresses
    return any(ip in ipaddress.ip_network(c) for c in cidrs)
