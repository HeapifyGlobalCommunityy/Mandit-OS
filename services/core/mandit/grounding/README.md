# grounding

Local design notes for this module. Spec: see [03-grounding-and-verification.md](../../../../docs/modules/03-grounding-and-verification.md).

## Implemented components

1. **Merchant Registry** (`registry/yaml_directory.py`, `api.py`)
   - Phase 1 file-backed `YamlMerchantDirectory` implementing `MerchantDirectory`.
   - Routes: `GET /v1/merchants/{merchant_id}` and `GET /v1/merchants?domain=`.

2. **Checkout Snapshots** (`checkout.py`, `models.py`, `schemas.py`, `api.py`, migration `0006_checkouts.py`)
   - Verifies merchant identity (`VERIFIED` status in `MerchantDirectory`), pinned `EdDSA` JWS header, and Ed25519 signature against `MerchantKeyProvider` (`merchant_keys` table or injected provider).
   - Validates `merchant_id` binding, integer minor-unit monetary fields, currency, and `expires_at` against UTC server time.
   - Computes canonical JCS SHA-256 `checkout_hash` (`common.hashing.digest`) and persists append-only rows to `checkouts`.
   - Emits `CHECKOUT_SNAPSHOT` on success and `CHECKOUT_SIGNATURE_INVALID` on signature/key failures via `common.events.emit`.
   - Supports stored retrieval (`get_checkout`) and fresh TOCTOU re-verification (`refetch_checkout`) via `MerchantCheckoutClient`.
   - Routes (`checkouts_router`): `POST /v1/checkouts/snapshots`, `GET /v1/checkouts/snapshots/{checkout_id}`, `POST /v1/checkouts/snapshots/{checkout_id}/refetch`.
