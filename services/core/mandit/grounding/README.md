# grounding

Local design notes for Team 3 Grounding and Verification. Spec: see [03-grounding-and-verification.md](../../../../docs/modules/03-grounding-and-verification.md).

## Implemented components (R1–R12)

1. **Mock Merchant Service** (`services/mock-merchant/mock_merchant/app.py`) — R1
   - Signed catalog, signed policies (`GET /v1/policies`), signed checkouts (`POST /v1/checkouts` & `GET /v1/checkouts/{id}` with `Accept: application/jose` raw compact JWS or JSON), JWKS (`/.well-known/merchant-keys.json`), and storefront injection fixtures.
2. **Merchant Registry** (`registry/yaml_directory.py`, `api.py`) — R2
   - Phase 1 `YamlMerchantDirectory` implementing `MerchantDirectory` (`/v1/merchants`).
3. **Checkout Snapshots** (`checkout.py`, `models.py`, `schemas.py`, `api.py`, `0006_checkouts.py`) — R3
   - Ed25519 JWS signature verification, `VERIFIED` merchant status check, UTC expiry check, JCS SHA-256 hashing, append-only `checkouts` persistence, TOCTOU `refetch_checkout`, `CHECKOUT_SNAPSHOT` / `CHECKOUT_SIGNATURE_INVALID` events.
4. **Proposal Intake** (`proposal.py`, `0009_grounding_pipeline.py`, `api.py`) — R4
   - Validates checkout and mandate existence, computes canonical `proposal_hash` (excluding untrusted `stated` claims), persists `proposals`, emits `PROPOSAL_SUBMITTED`.
5. **Claim Construction & Verification** (`claims.py`) — R5, R6
   - Deterministically builds and verifies all 9 claims against catalog, checkout, calculator, registry, policies, and Team 1 `mandates.matching.match`; computes heuristic confidence (`§7.3`); emits `CLAIM_VERIFIED`.
6. **Deterministic Calculator** (`calculator.py`) — R7
   - Integer minor-unit arithmetic and `Decimal` `ROUND_HALF_UP` tax (`calc-1.0.0`), line arithmetic and `CURRENCY_MISMATCH` checks.
7. **Grounded Fact Ledger** (`facts.py`, `0003_grounding.py`, `api.py`) — R8
   - Append-only `facts` persistence enforcing all 6 mandatory attributes (`source_type`, `source_ref`, `source_hash`, `observed_at`, `status`, `confidence`), `FACT_RECORDED` event, `GET /v1/facts/{fact_id}`.
8. **Trust Score, Abstentions, Selection Sanity, Re-verification** (`config/trust-1.0.0.yaml`, `trust_score.py`, `abstentions.py`, `selection.py`, `verify.py`) — R9–R12
   - Computes `(G, C, S, R, P)` Trust Score with `trust-1.0.0.yaml` weights and Team 2 `RiskSummary`, raises structured abstentions (`ABSTENTION_RAISED`), detects pricier alternatives against authoritative catalog prices (`SU-07`), and supports `verify(proposal_id, refresh=True)` (`VERIFICATION_COMPLETED`, `TRUST_SCORE_COMPUTED`).
