# Evidence Module (`mandit.evidence`)

Design note for Team 5 (Evidence and Experience — Backend). Full specification: [module 05](../../../../docs/modules/05-evidence-and-experience.md) and [System Reference](../../../../docs/REFERENCE.md).

## 1. Core Invariants

- **Boundary E (Append-only ledger):** Application roles can only append to `ledger_events`, `ledger_payloads`, and `snapshots`. `UPDATE`, `DELETE`, and `TRUNCATE` are revoked at the database role level (`mandit_app`), and `ledger_events` is additionally protected by the `ledger_no_mutation` BEFORE UPDATE OR DELETE trigger (`raise_immutable()`).
- **INV-10 (Decision provenance):** Every `ALLOW`, `STEP_UP`, `RETRIEVE_MORE`, and `BLOCK` policy decision produces a ledger event and a human-readable explanation.
- **INV-11 (Deterministic replay):** Replaying a stored transaction using its frozen `decision_inputs` snapshot and pinned `policy_version` reproduces the same outcome and `rules_fired` without re-executing payment.

## 2. Database Tables (`0005_evidence_ledger.py`)

| Table | Purpose |
|---|---|
| `transactions` | Correlation root (`transaction_id`, `mandate_id`, `agent_id`, `user_id`, `status`, `final_outcome`, `opened_at`, `closed_at`). |
| `ledger_events` | Global append-only hash chain (`seq` PK without autoincrement, `event_id`, `prev_hash`, `event_hash`, `payload_hash`, `signer_key_id`, `signature`, `occurred_at`). |
| `ledger_payloads` | Content-addressed payload store keyed by `payload_hash` (`sha256:<hex>`), separated for Phase 2 crypto-shredding. |
| `snapshots` | Immutable frozen input snapshots (`decision_inputs`, `mandate`, `checkout`, `content`, `verification`) with SHA-256 digest. |
| `replays` | Audit records comparing original vs replayed policy outcomes (`match`, `diff`). |
| `event_outbox` | Transactional outbox populated by `mandit.common.events.emit()` (`EventOutboxModel`). |

## 3. Signing Key Bootstrap & Rotation

- Signing keys are **never** ephemerally generated as a fallback. `load_ledger_signer_from_env()` and `LedgerService.from_env()` load the persistent 32-byte Ed25519 seed from `MANDIT_LEDGER_SIGNING_KEY` (unpadded base64url) and `MANDIT_LEDGER_KEY_ID` (default `mandit-ledger-2026-11`), failing closed with `LedgerConfigurationError` if missing or malformed.
- Verification resolves each event's Ed25519 public key by `signer_key_id` via `trusted_keys` (mapping or resolver callable) or `load_ledger_public_keys_from_env()` (`MANDIT_LEDGER_PUBLIC_KEYS` JSON map for rotation, `MANDIT_LEDGER_PUBLIC_KEY`, or the configured signing key), failing closed with `LEDGER_SIGNATURE_INVALID` for missing/unknown `signer_key_id`.

## 4. Write Path & Hash Chain

1. Producing modules call `mandit.common.events.emit(session, ...)` inside their own database transaction, inserting an `event_draft` row into `event_outbox`.
2. The ledger append path (`append_event()`) acquires a PostgreSQL transaction-scoped advisory lock (`pg_advisory_xact_lock`) to serialize sequence assignment across concurrent producers (no-op fallback on SQLite in unit tests).
3. It reads the latest `(seq, event_hash)` from `ledger_events` (starting at `seq = 1`, `prev_hash = GENESIS = "sha256:" + "0" * 64`).
4. It computes `payload_hash = digest(payload)` via RFC 8785 JCS + SHA-256, then computes `event_hash = digest(...)` over `{seq, prev_hash, event_id, transaction_id, event_type, schema_version, producer, actor, refs, payload_hash, occurred_at}` with `occurred_at` normalized to canonical UTC ISO-8601 (`...Z`).
5. It signs `event_hash.encode("utf-8")` using the configured Ed25519 key, inserts into `ledger_payloads` idempotently (`ON CONFLICT DO NOTHING`), and inserts the new row into `ledger_events`.

## 5. Verification & Tamper Codes

`verify(session, transaction_id=None, seq_range=None)` verifies chain continuity and cryptographic integrity, returning `ChainVerification` (`VERIFIED` or `TAMPERED`):

- **Global verification (`transaction_id is None and seq_range is None`):** Walks all events from `seq = 1` (`GENESIS`).
- **Transaction-scoped verification (`transaction_id is not None`):** Establishes the full global chain prefix from `seq = 1` (`GENESIS`) through the transaction's latest `seq` and performs full verification on **every** event in that global window (including intervening events from other transactions) to prove end-to-end provenance.

| Code | Condition |
|---|---|
| `LEDGER_SEQ_GAP` | Missing `seq` number or non-contiguous sequence in the global chain. |
| `LEDGER_CHAIN_BROKEN` | `prev_hash` does not match `GENESIS` (at `seq = 1`) or the prior event's `event_hash`. |
| `LEDGER_PAYLOAD_MISMATCH` | Stored payload is missing or `digest(payload) != payload_hash`. |
| `LEDGER_HASH_MISMATCH` | Recomputed canonical `event_hash` does not match stored `event_hash`. |
| `LEDGER_SIGNATURE_INVALID` | `signer_key_id` is missing/unknown or Ed25519 signature verification fails. |

## 6. Module Layout & Incremental PR Plan

- `models.py` — SQLAlchemy 2.0 ORM mappings for migration `0005` + re-exported `EventOutboxModel`.
- `schemas.py` — Pydantic v2 DTOs (`LedgerEventEnvelope`, `ChainVerification`, `ChainFailure`, `TransactionRecord`, `SnapshotRecord`, `ReplayResult`, `Explanation`).
- `interface.py` — Published `EvidenceService` `Protocol`.
- `service.py` — Key bootstrap, hash-chain append, and verification implementation.
- `api.py` — FastAPI router (to be implemented in PR #3).

### 5-PR Delivery Plan

1. **PR #1 (G1 — Core Ledger):** Design note, models, interface, schemas, persistent key bootstrap, hash-chain `append_event()` and `verify()`, unit/tamper/concurrency tests.
2. **PR #2 (Event Schemas):** `schemas/events/*.json` and per-type schema validation in `common.events.emit()`.
3. **PR #3 (Transactions, Outbox Relay & API):** Outbox relay worker, `transactions` lifecycle, snapshots API, and `/v1/evidence/*` + `/internal/v1/evidence/events` FastAPI routes.
4. **PR #4 (Replay & Explanations):** Deterministic policy replay (`REPLAY_PERFORMED` / `REPLAY_DIVERGED`) and template-based explanation generation (`EXPLANATION_GENERATED`).
5. **PR #5 (Bundle Export & Offline Verifier):** `/v1/evidence/{transaction_id}/bundle` and standalone `tools/verify_bundle.py`.
