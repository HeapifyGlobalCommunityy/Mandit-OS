# Scoped Payment Token Service

## Version binding and invalidation

Apply migrations 0010 and 0011 before deploying the policy, payments and token services together.
Stop old issuers and redeemers first. New decisions bind the evaluated mandate ID and version;
reservations, token rows and signed claims carry that same version. Tokens also bind the agent
and expire no later than the mandate. Legacy decisions without bindings require fresh evaluation.

With `DATABASE_URL` configured, schedule `python -m mandit.tokens.invalidation` from `services/core`.
Each invocation retires up to 100 unbound legacy tokens and processes up to 100 outstanding
revocation, supersession and expiry events. Run repeatedly to drain existing rows. Schedule
`python -m mandit.mandates.expiry` separately. Agent revocation requires the R5 event producer.
The worker reads `event_outbox` independently of the ledger appender. Retain relevant drafts
until both `tokens_processed_at` and `appended_at` are set. On failure retry the command:
each event's acknowledgement, token revocations, eligible releases and audit events commit together.

Redemption rechecks the current mandate, agent/key and reservation in the caller's database
transaction even if delivery is delayed. Only `ISSUED` tokens are revoked. Reservations attached
to in-flight or uncertain payments stay held for payment reconciliation. Never infer an old
approval from the latest mandate. Drain in-flight payments before rolling back these migrations.

`services/core/mandit/tokens/` implements the Scoped Payment Token Service for Mandit OS per `docs/modules/04-policy-and-payments.md` §7 and `docs/REFERENCE.md` §6 & §9.

## Capabilities

1. **EdDSA / JWS Signed Tokens**:
   - Single-use, Ed25519-signed compact JWS with header `alg: EdDSA` and `typ: mandit-pay+jwt`.
   - Claims: `jti`, `iss`, `aud`, `proposal_id`, `mandate_id`, `decision_id`, `merchant_id`, `payee_id`, `amount_minor`, `currency`, `checkout_hash`, `rail`, `max_uses: 1`, `iat`, `exp` (10 minutes), `nonce`.
   - Never exposed or logged to the agent (INV-09).
2. **Atomic Compare-And-Set Redemption**:
   - Single-use guaranteed via `UPDATE payment_tokens SET status='REDEEMING', idem_key=:idem WHERE token_id=:jti AND status='ISSUED' ... RETURNING ...`.
   - Idempotent retries with the same `idempotency_key` return the original success response.
   - Distinct keys on already redeeming/redeemed tokens fail with `TOKEN_ALREADY_REDEEMED`.
3. **Defense in Depth**:
   - Checks decision outcome is `ALLOW` and unexpired.
   - Re-verifies agent status (`is_active`).
   - Verifies spend reservation against mandate and proposal.
   - Re-fetches checkout to catch TOCTOU cart/price tampering (`CHECKOUT_CHANGED`).
   - Database uniqueness constraint prevents multiple tokens per proposal.
4. **Endpoints**:
   - `POST /v1/payment-tokens/redeem`: Mock PSP atomic redemption (requires `Authorization: Service <jwt>`).
   - `POST /v1/payment-tokens/validate`: Verification without consumption.
   - `GET /v1/payment-tokens/{token_id}`: Metadata and status only (no JWS).
   - `POST /v1/payment-tokens/{token_id}/revoke`: Administrative/orchestrator revocation.

## Service Authentication Integration Contract

Per `docs/REFERENCE.md §8.3` and `docs/modules/04-policy-and-payments.md §7.3`:

- **Endpoint**: `POST /v1/payment-tokens/redeem`
- **Protocol**: `Authorization: Service <jwt>` (signed with calling PSP's Ed25519 key, valid for at most 300 seconds).
- **Core Bootstrap Responsibility**:
  The Core application assembler / bootstrap owner must register the Mock PSP's public key during application startup:
  ```python
  from mandit.tokens.service_auth import get_service_auth_verifier

  # During root application startup:
  verifier = get_service_auth_verifier()
  verifier.register_trusted_key("psp-2026-11", psp_public_key)
  ```
- **Fail-Closed Default**: If no trusted key is registered, all `/redeem` calls return `401 UNAUTHORIZED`.
- **Replay Scope**: The `Service <jwt>` authenticates calling service identity and can be reused within its 300s window (no request-level replay cache). Individual payment tokens are protected against reuse at the database level via atomic CAS.
