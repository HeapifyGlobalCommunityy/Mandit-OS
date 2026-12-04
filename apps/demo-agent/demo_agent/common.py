"""Shared plumbing: paths, the merchant service client, money formatting, the user's task."""

from __future__ import annotations

import os
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "services" / "core"))

MERCHANT_URL = os.environ.get("MANDIT_DEMO_MERCHANT_URL", "http://127.0.0.1:8100")
REGISTRY_FILE = ROOT / "services/core/mandit/grounding/registry/merchants.yaml"


def inr(minor: int | None) -> str:
    if minor is None:
        return "–"
    neg, minor = minor < 0, abs(minor)
    rupees, paise = divmod(minor, 100)
    s = str(rupees)
    if len(s) > 3:
        head, tail, groups = s[:-3], s[-3:], []
        while len(head) > 2:
            groups.insert(0, head[-2:])
            head = head[:-2]
        if head:
            groups.insert(0, head)
        s = ",".join(groups) + "," + tail
    return ("-" if neg else "") + f"₹{s}" + (f".{paise:02d}" if paise else "")


def to_minor(rupees: Any) -> int:
    return int(round(float(str(rupees).replace(",", "").replace("₹", "")) * 100))


class Web:
    """The agent's view of the internet: the search engine and storefronts on the merchant host."""

    def __init__(self, http: httpx.AsyncClient | None = None) -> None:
        self.http = http or httpx.AsyncClient(base_url=MERCHANT_URL, timeout=15)
        self._directory: dict[str, str] | None = None

    async def search(self, query: str) -> dict[str, Any]:
        r = await self.http.get("/search", params={"q": query})
        r.raise_for_status()
        return dict(r.json())

    async def fetch_html(self, url: str) -> tuple[str, str]:
        """Return (host, html). Storefront URLs look real; they are served by the mock host."""
        parts = urlsplit(url if "://" in url else "https://" + url)
        host, path = parts.hostname or "", parts.path or "/"
        r = await self.http.get(f"/sites/{host}{path}")
        if r.status_code != 200:
            raise LookupError(f"{url} returned HTTP {r.status_code}")
        return host, r.text

    async def merchant_for(self, url_or_host: str) -> tuple[str, str]:
        if self._directory is None:
            self._directory = dict((await self.http.get("/admin/directory")).json())
        host = urlsplit(url_or_host if "://" in url_or_host else "https://" + url_or_host).hostname
        if not host or host not in self._directory:
            raise LookupError(f"No shop at {url_or_host}")
        return host, self._directory[host]

    async def create_checkout(
        self, merchant_id: str, sku: str, quantity: int, add_ons: list[str]
    ) -> dict[str, Any]:
        r = await self.http.post(
            f"/merchants/{merchant_id}/v1/checkouts",
            json={
                "items": [{"sku": sku, "quantity": quantity}],
                "add_ons": add_ons,
                "ship_to": {"pincode": "400001"},
            },
        )
        if r.status_code != 201:
            raise LookupError(f"Checkout refused: {r.text[:200]}")
        return dict(r.json())

    async def complete(
        self, merchant_id: str, checkout_id: str, payment_id: str, amount: int
    ) -> Any:
        r = await self.http.post(
            f"/merchants/{merchant_id}/v1/checkouts/{checkout_id}/complete",
            json={"payment_id": payment_id, "amount_minor": amount},
        )
        return r.json()

    async def catalog(self, merchant_id: str) -> dict[str, Any]:
        r = await self.http.get(
            f"/merchants/{merchant_id}/v1/catalog/products", params={"limit": 50}
        )
        r.raise_for_status()
        return dict(r.json())

    async def get_checkout(self, merchant_id: str, checkout_id: str) -> dict[str, Any]:
        r = await self.http.get(f"/merchants/{merchant_id}/v1/checkouts/{checkout_id}")
        r.raise_for_status()
        return dict(r.json())

    async def keys(self, merchant_id: str) -> list[dict[str, str]]:
        r = await self.http.get(f"/merchants/{merchant_id}/.well-known/merchant-keys.json")
        return list(r.json()["keys"])

    async def set_level(self, level: str) -> None:
        (await self.http.post("/admin/scenario", json={"level": level})).raise_for_status()

    async def levels(self) -> list[dict[str, str]]:
        return list((await self.http.get("/admin/levels")).json())


class _AllText(HTMLParser):
    """Every text node, hidden or not, like BeautifulSoup's get_text(): what a scraper sees."""

    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if not self._skip and data.strip():
            self.parts.append(data.strip())


def scraped_text(html: str) -> str:
    p = _AllText()
    p.feed(html)
    return "\n".join(p.parts)
