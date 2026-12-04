"""MANDIT_BROWSER_FETCH selects the web.fetch transport; static HTML stays the default."""

import pytest

from mandit.gateway.adapters import GuardedPageFetcher
from mandit.gateway.browser import BrowserPageFetcher
from mandit.gateway.wiring import build_page_fetcher


def test_static_fetch_is_the_default(monkeypatch):
    monkeypatch.delenv("MANDIT_BROWSER_FETCH", raising=False)
    assert isinstance(build_page_fetcher("test"), GuardedPageFetcher)


def test_browser_fetch_on(monkeypatch):
    monkeypatch.setenv("MANDIT_BROWSER_FETCH", "on")
    assert isinstance(build_page_fetcher("test"), BrowserPageFetcher)


def test_unknown_value_fails_closed(monkeypatch):
    monkeypatch.setenv("MANDIT_BROWSER_FETCH", "maybe")
    with pytest.raises(RuntimeError, match="'on' or 'off'"):
        build_page_fetcher("test")
