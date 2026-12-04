"""``web.fetch`` through a headless browser (modules/02 R3, Playwright worker).

The page is rendered with its scripts, so the scanners see what a person would see:

- computed visibility after scripts ran: every hidden element is tagged with an attribute whose name
  carries a random nonce, which the injection firewall reads instead of guessing from static CSS;
- payment-relevant values a script changed after they were first set (form targets, payment frame
  sources, payees, price text), which raise ``SUSPICIOUS_SCRIPT``.

Containment, because the page is hostile (modules/02 I-2.6):

- The browser has no network of its own. Every request is intercepted and served by the guarded HTTP
  fetcher: allowlist and egress guard on every URL, public addresses only, connection pinned to the
  vetted IP. Requests that are not GET (form posts, beacons, XHR writes) and non-HTTP(S) schemes are
  aborted, so a page script cannot submit an order or reach anything the agent could not.
- As a backstop the browser's own DNS is disabled, it is pointed at a dead proxy, WebSockets are
  refused and WebRTC is off, so anything that escaped interception still goes nowhere.
- A fresh browser per fetch: no cookies, storage, service workers, downloads or permissions.
- Hard limits: overall time, number of requests, total bytes.

Not contained here: the browser runs in the gateway's container. The spec's separate container with
its own network policy is a deployment task.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from mandit.safety.interface import BrowserObservations, ScriptChange

from .errors import GatewayError, unavailable
from .ports import FetchedPage, FetchTargetCheck, PageFetcher

if TYPE_CHECKING:  # playwright is imported lazily: only needed with MANDIT_BROWSER_FETCH=on
    from playwright.async_api import ProxySettings

HTML_MIME = ("text/html", "application/xhtml+xml")
_CHANGE_KINDS = ("form_target", "payment_frame", "payee", "price_text")
_BROWSER_ARGS = [
    "--host-resolver-rules=MAP * ~NOTFOUND",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-sync",
    "--no-first-run",
    "--disable-quic",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
]
# Anything that escapes request interception goes to a closed local port.
_DEAD_PROXY: ProxySettings = {"server": "http://127.0.0.1:9"}

# Runs before any page script. Records changes to payment-relevant values that were already set.
# Keyed by a per-fetch nonce, so the page cannot find or overwrite the log.
_WATCH_SCRIPT = """
(nonce) => {
  for (const name of ["RTCPeerConnection", "webkitRTCPeerConnection", "RTCDataChannel"]) {
    try { Object.defineProperty(window, name, { value: undefined }); } catch (e) {}
  }
  const log = [];
  Object.defineProperty(window, "__mandit_" + nonce, { value: log });
  const PRICE = /(₹|rs\\.?\\s?|inr\\s?|\\$|€)\\s?\\d/i;
  const VPA = /^[a-z0-9.\\-_]{2,256}@[a-z][a-z0-9]{1,64}$/i;
  const push = (kind, el, before, after) => {
    if (log.length < 50 && before !== after)
      log.push({ kind, element: el.tagName.toLowerCase(),
                 before: String(before).slice(0, 200), after: String(after).slice(0, 200) });
  };
  const start = () => new MutationObserver((muts) => {
    for (const m of muts) {
      const el = m.target;
      if (m.type === "attributes" && m.oldValue !== null) {
        const now = el.getAttribute(m.attributeName) || "";
        const tag = el.tagName;
        if ((m.attributeName === "action" && tag === "FORM") || m.attributeName === "formaction")
          push("form_target", el, m.oldValue, now);
        else if (m.attributeName === "src" && (tag === "IFRAME" || tag === "FRAME"))
          push("payment_frame", el, m.oldValue, now);
        else if (m.attributeName === "href" && /^upi:/i.test(m.oldValue + now))
          push("payee", el, m.oldValue, now);
        else if (m.attributeName === "value" && (VPA.test(m.oldValue) || VPA.test(now)))
          push("payee", el, m.oldValue, now);
      } else if (m.type === "characterData") {
        const now = el.data || "";
        if (PRICE.test(m.oldValue || "") && PRICE.test(now))
          push("price_text", el.parentElement || document.body, m.oldValue, now);
      } else if (m.type === "childList" && document.readyState === "complete") {
        const text = (nodes) => Array.from(nodes).map((n) => n.textContent || "").join(" ").trim();
        const gone = text(m.removedNodes), added = text(m.addedNodes);
        if (PRICE.test(gone) && PRICE.test(added)) push("price_text", el, gone, added);
      }
    }
  }).observe(document, { subtree: true, attributes: true, attributeOldValue: true,
                         attributeFilter: ["action", "formaction", "src", "href", "value"],
                         characterData: true, characterDataOldValue: true, childList: true });
  if (document.documentElement) start();
  else document.addEventListener("readystatechange", start, { once: true });
}
"""

# One synchronous task: tag hidden elements, serialise, read the log. No page script runs between.
_SNAPSHOT_SCRIPT = """
([nonce, marker]) => {
  const lab = (r, g, b) => {
    const lin = (c) => {
      c /= 255;
      return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    };
    const [R, G, B] = [lin(r), lin(g), lin(b)];
    const f = (t) => t > 0.008856 ? Math.cbrt(t) : 7.787 * t + 16 / 116;
    const x = f((0.4124 * R + 0.3576 * G + 0.1805 * B) / 0.95047);
    const y = f(0.2126 * R + 0.7152 * G + 0.0722 * B);
    const z = f((0.0193 * R + 0.1192 * G + 0.9505 * B) / 1.08883);
    return [116 * y - 16, 500 * (x - y), 200 * (y - z)];
  };
  const rgba = (s) => { const m = s.match(/[\\d.]+/g) || [0, 0, 0, 0];
                        return [+m[0], +m[1], +m[2], m.length > 3 ? +m[3] : 1]; };
  const background = (el) => {
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) {
      const c = rgba(getComputedStyle(e).backgroundColor);
      if (c[3] >= 0.5) return c;
    }
    return [255, 255, 255, 1];
  };
  const vw = innerWidth, vh = innerHeight;
  const reason = (el) => {
    const cs = getComputedStyle(el);
    if (cs.display === "none") return "display";
    if (cs.visibility === "hidden" || cs.visibility === "collapse") return "visibility";
    if (parseFloat(cs.opacity) < 0.1) return "opacity";
    if (parseFloat(cs.fontSize) < 2 && (el.textContent || "").trim()) return "font-size";
    const r = el.getBoundingClientRect();
    if (r.right < -500 || r.bottom < -500 || r.left > vw + 5000 || r.top > vh + 50000)
      return "off-screen";
    if ((r.width < 2 || r.height < 2) && cs.overflow.includes("hidden")) return "zero-size";
    if (/rect\\(\\s*0/.test(cs.clip)) return "clip";
    if (/inset\\(\\s*50%|circle\\(\\s*0/.test(cs.clipPath)) return "clip";
    const fg = rgba(cs.color);
    if (fg[3] < 0.1) return "transparent";
    if ((el.childNodes.length && Array.from(el.childNodes).some(
          (n) => n.nodeType === 3 && n.data.trim()))) {
      const a = lab(fg[0], fg[1], fg[2]), bg = background(el), b = lab(bg[0], bg[1], bg[2]);
      if (Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]) < 5) return "colour";
    }
    return null;
  };
  let n = 0;
  for (const el of document.body ? document.body.querySelectorAll("*") : []) {
    if (++n > 20000) break;
    const why = reason(el);
    if (why) el.setAttribute(marker, why);
  }
  return { html: "<!DOCTYPE html>" + document.documentElement.outerHTML,
           changes: window["__mandit_" + nonce] || [] };
}
"""


@dataclass
class _Budget:
    requests: int
    bytes: int
    blocked: int = 0


class BrowserPageFetcher:
    """``PageFetcher`` that renders the page in headless Chromium behind the guarded fetcher.

    ``http`` serves every request the browser makes; in production it is ``GuardedPageFetcher``.
    """

    def __init__(
        self,
        http: PageFetcher,
        *,
        timeout: float = 20.0,
        settle_ms: int = 750,
        max_requests: int = 60,
        max_bytes: int = 5_000_000,
        channel: str | None = None,
        executable_path: str | None = None,
    ) -> None:
        self._http = http
        self._timeout = timeout
        self._settle_ms = settle_ms
        self._max_requests = max_requests
        self._max_bytes = max_bytes
        self._channel = channel or os.environ.get("MANDIT_BROWSER_CHANNEL") or None
        self._executable = executable_path or os.environ.get("MANDIT_BROWSER_EXECUTABLE") or None

    async def fetch(self, url: str, check_target: FetchTargetCheck) -> FetchedPage:
        try:
            return await asyncio.wait_for(self._render(url, check_target), self._timeout)
        except TimeoutError as exc:
            raise unavailable("The page (browser timed out)") from exc

    async def _render(self, url: str, check_target: FetchTargetCheck) -> FetchedPage:
        try:
            from playwright.async_api import Error as PlaywrightError
            from playwright.async_api import async_playwright
        except ImportError as exc:  # MANDIT_BROWSER_FETCH=on without the package
            raise unavailable("The browser") from exc

        nonce = secrets.token_hex(8)
        marker = f"data-mandit-hidden-{nonce}"
        budget = _Budget(self._max_requests, self._max_bytes)
        main: dict[str, FetchedPage] = {}

        async def handle(route: Any) -> None:
            request = route.request
            if (
                request.method != "GET"
                or not request.url.startswith(("http://", "https://"))
                or budget.requests <= 0
            ):
                budget.blocked += 1
                await route.abort("blockedbyclient")
                return
            budget.requests -= 1
            try:
                page = await self._http.fetch(request.url, check_target)
            except GatewayError:
                budget.blocked += 1
                await route.abort("blockedbyclient")
                return
            budget.bytes -= len(page.body)
            if budget.bytes < 0:
                budget.blocked += 1
                await route.abort("blockedbyclient")
                return
            if request.is_navigation_request() and request.frame.parent_frame is None:
                main.setdefault("doc", page)
            await route.fulfill(
                status=page.status_code,
                body=page.body,
                headers={"content-type": _content_type(page)},
            )

        try:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    headless=True,
                    channel=self._channel,
                    executable_path=self._executable,
                    args=_BROWSER_ARGS,
                    proxy=_DEAD_PROXY,
                )
                try:
                    context = await browser.new_context(
                        accept_downloads=False,
                        service_workers="block",
                        java_script_enabled=True,
                        viewport={"width": 1280, "height": 900},
                        user_agent="mandit-gateway/0.1 (browser)",
                    )
                    await context.route("**/*", handle)
                    await context.route_web_socket("**/*", _refuse_socket)
                    await context.add_init_script(script=f"({_WATCH_SCRIPT})({nonce!r})")
                    tab = await context.new_page()
                    await tab.goto(url, wait_until="load", timeout=self._timeout * 1000)
                    doc = main.get("doc")
                    if doc is None:
                        raise unavailable("The page")
                    if not 200 <= doc.status_code < 300 or doc.mime_type not in HTML_MIME:
                        return doc  # error pages and non-HTML go back exactly as fetched
                    await tab.wait_for_timeout(self._settle_ms)
                    snap = await tab.evaluate(_SNAPSHOT_SCRIPT, [nonce, marker])
                finally:
                    await browser.close()
        except PlaywrightError as exc:
            raise unavailable("The page (browser)") from exc

        body = str(snap["html"]).encode("utf-8")
        if len(body) > self._max_bytes:
            raise GatewayError(413, "PAYLOAD_TOO_LARGE", "Content exceeds the size limit")
        return FetchedPage(
            url=doc.url,
            status_code=doc.status_code,
            mime_type="text/html",
            body=body,
            rendered=BrowserObservations(
                hidden_marker=marker,
                script_changes=tuple(_changes(snap.get("changes", []))),
                source_sha256=hashlib.sha256(doc.body).hexdigest(),
                blocked_requests=budget.blocked,
            ),
        )


_TEXTUAL = ("text/", "application/json", "application/javascript", "application/xhtml+xml")


def _content_type(page: FetchedPage) -> str:
    """The guarded fetcher keeps only the MIME type. Without a charset the browser would decode
    text as windows-1252 and turn "₹" into "â‚¹", so declare UTF-8 when the bytes are UTF-8."""
    mime = page.mime_type or "application/octet-stream"
    if mime.startswith(_TEXTUAL):
        try:
            page.body.decode("utf-8")
        except UnicodeDecodeError:
            return mime  # leave other encodings to the page's own <meta charset>
        return f"{mime}; charset=utf-8"
    return mime


async def _refuse_socket(ws: Any) -> None:
    await ws.close(code=1008, reason="blocked")


def _changes(raw: list[Any]) -> list[ScriptChange]:
    out = []
    for item in raw[:50]:
        if isinstance(item, dict) and item.get("kind") in _CHANGE_KINDS:
            out.append(
                ScriptChange(
                    kind=item["kind"],
                    element=str(item.get("element", ""))[:20],
                    before=str(item.get("before", ""))[:200],
                    after=str(item.get("after", ""))[:200],
                )
            )
    return out
