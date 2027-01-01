"""Builds the gateway for a profile. Phase 1: refused in the cloud profile (see adapters.py)."""

from __future__ import annotations

import os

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
from .mandate_adapter import GatewayMandateProvider
from .ports import MandateProvider, PageFetcher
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


def build_gateway(profile: str) -> Gateway:
    if profile == "cloud":
        raise RuntimeError("gateway has no persistent tool-call log yet")
    store = os.environ.get("MANDIT_MANDATE_STORE", "postgres")
    if store not in {"postgres", "fixture"}:
        raise RuntimeError("MANDIT_MANDATE_STORE must be 'postgres' or 'fixture'")
    if store == "fixture" and profile not in ABLATION_PROFILES:
        raise RuntimeError("fixture mandates require the test or demo profile")
    directory = build_merchant_directory()
    fx = load_fixtures()
    mandates: MandateProvider
    extra: frozenset[str] = frozenset()
    if store == "fixture":
        demo_agent = os.environ.get("MANDIT_DEMO_AGENT_ID")
        mandates = FixtureMandates(
            [{**row, "agent_id": demo_agent} for row in fx["mandates"] if demo_agent]
        )
        extra = frozenset(fx["demo_fetch_domains"])
    else:
        mandates = GatewayMandateProvider(os.environ.get("DATABASE_URL"), directory)
    events = CommonEventSink()
    return Gateway(
        profile=profile,
        verifier=GatewayIdentityVerifier(),
        mandates=mandates,
        transactions=InMemoryTransactions(events),
        directory=directory,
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
