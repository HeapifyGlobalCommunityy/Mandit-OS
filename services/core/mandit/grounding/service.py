"""Grounding wiring (modules/03): merchant registry and checkout snapshot service."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from .checkout import (
    CheckoutSnapshotRepository,
    CheckoutSnapshotServiceImpl,
    DatabaseMerchantKeyProvider,
    HttpMerchantCheckoutClient,
)
from .interface import (
    CheckoutSnapshotService,
    MerchantCheckoutClient,
    MerchantDirectory,
    MerchantKeyProvider,
)
from .registry.yaml_directory import DEFAULT_REGISTRY_PATH, YamlMerchantDirectory


@lru_cache(maxsize=1)
def build_merchant_directory() -> MerchantDirectory:
    """Phase 1 wiring: a YAML file. The cloud profile is refused until the table adapter exists."""
    if os.environ.get("MANDIT_PROFILE", "local") == "cloud":
        raise RuntimeError("merchant registry has no production adapter yet")
    path = os.environ.get("MANDIT_REGISTRY_FILE")
    return YamlMerchantDirectory.from_yaml(Path(path) if path else DEFAULT_REGISTRY_PATH)


def build_checkout_service(
    *,
    directory: MerchantDirectory | None = None,
    key_provider: MerchantKeyProvider | None = None,
    checkout_client: MerchantCheckoutClient | None = None,
) -> CheckoutSnapshotService:
    """Construct the CheckoutSnapshotService with default database and HTTP adapters."""
    return CheckoutSnapshotServiceImpl(
        directory=directory or build_merchant_directory(),
        key_provider=key_provider or DatabaseMerchantKeyProvider(),
        checkout_client=checkout_client or HttpMerchantCheckoutClient(),
        repository=CheckoutSnapshotRepository(),
    )
