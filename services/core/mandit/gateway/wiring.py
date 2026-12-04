"""Builds the gateway for a profile. Phase 1: refused in the cloud profile (see adapters.py)."""

from __future__ import annotations

import os
from functools import lru_cache

from mandit.grounding.service import build_merchant_directory
from mandit.safety.interface import EgressPolicy
from mandit.safety.service import build_safety_service

from .adapters import (
    CommonEventSink,
    FixtureAddressBook,
    FixtureMandates,
    GuardedPageFetcher,
    HttpMerchantClient,
    InMemoryToolCallLog,
    InMemoryTransactions,
    TokenBucketLimiter,
    Unavailable,
    load_fixtures,
)
from .identity_adapter import GatewayIdentityVerifier
from .ports import PageFetcher
from .service import ABLATION_PROFILES, Gateway

PROFILES = ("local", "test", "demo", "cloud")
# Compose mock merchants listen on 8100 over HTTP on private addresses (local/test/demo only).
MOCK_PORTS = frozenset({80, 443, 8100})
MOCK_PRIVATE_SUFFIXES = ("mock.mandit.local",)


def current_profile() -> str:
    profile = os.environ.get("MANDIT_PROFILE", "local")
    if profile not in PROFILES:
        raise RuntimeError(f"MANDIT_PROFILE must be one of {PROFILES}, got {profile!r}")
    return profile


def fetch_policy(profile: str) -> EgressPolicy:
    if profile == "cloud":
        return EgressPolicy()
    return EgressPolicy(allowed_ports=MOCK_PORTS, private_host_suffixes=MOCK_PRIVATE_SUFFIXES)


def build_page_fetcher(profile: str) -> PageFetcher:
    """``MANDIT_BROWSER_FETCH=on`` renders pages in headless Chromium (needs ``python -m
    playwright install chromium``); anything else keeps static HTML over guarded HTTP."""
    http = GuardedPageFetcher(fetch_policy(profile))
    choice = os.environ.get("MANDIT_BROWSER_FETCH", "off").strip().lower()
    if choice == "off":
        return http
    if choice != "on":
        raise RuntimeError(f"MANDIT_BROWSER_FETCH must be 'on' or 'off', not {choice!r}")
    from .browser import BrowserPageFetcher

    return BrowserPageFetcher(http)


@lru_cache(maxsize=4)
def build_gateway(profile: str) -> Gateway:
    if profile == "cloud":
        raise RuntimeError("gateway has no mandate store or persistent tool-call log yet")
    fx = load_fixtures()
    demo_agent = os.environ.get("MANDIT_DEMO_AGENT_ID")
    mandates = [
        {**row, "agent_id": demo_agent} if row["mandate_id"] == "man_demo_laptop60k" else row
        for row in fx["mandates"]
        if row["mandate_id"] != "man_demo_laptop60k" or demo_agent
    ]
    events = CommonEventSink()
    extra = frozenset(fx["demo_fetch_domains"]) if profile in ABLATION_PROFILES else frozenset()
    return Gateway(
        profile=profile,
        verifier=GatewayIdentityVerifier(),
        mandates=FixtureMandates(mandates),
        transactions=InMemoryTransactions(events),
        directory=build_merchant_directory(),
        merchants=HttpMerchantClient(),
        fetcher=build_page_fetcher(profile),
        safety=build_safety_service(profile),
        checkouts=None,
        proposals=Unavailable("Proposals (Team 3)"),
        decisions=Unavailable("Policy decisions (Team 4)"),
        payments=Unavailable("Payments (Team 4)"),
        addresses=FixtureAddressBook(fx["addresses"]),
        tool_log=InMemoryToolCallLog(),
        limiter=TokenBucketLimiter(),
        events=events,
        extra_fetch_domains=extra,
    )
