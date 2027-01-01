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

## 4. Write Path, Outbox Drainer & Hash Chain

1. Producing modules call `mandit.common.events.emit(session, ...)` inside their own database transaction, inserting an `event_draft` row into `event_outbox` (`appended_at IS NULL`).
2. `outbox.drain_batch()` / `outbox.drain_once()` (and stateful `OutboxDrainer.run()` with clean shutdown) queries unpublished rows ordered deterministically by `(created_at ASC, outbox_id ASC)` using PostgreSQL `SELECT ... FOR UPDATE SKIP LOCKED` (with a safe fallback on SQLite) so concurrent workers process disjoint batches without contention.
3. For each row, the drainer validates the draft structure, checks `ledger_events.event_id` idempotently (marking `appended_at` on already-appended duplicates without re-inserting), calls `append_event()` inside a per-row savepoint, and sets `appended_at` in the same transaction. Malformed/poison rows are logged, reported in `DrainResult.failures`, left unappended (`appended_at IS NULL`) rather than silently lost, and quarantined in `OutboxDrainer.poison_outbox_ids` so healthy rows are never blocked.
4. `append_event()` acquires a PostgreSQL transaction-scoped advisory lock (`pg_advisory_xact_lock`) to serialize sequence assignment across concurrent writers (no-op fallback on SQLite in unit tests).
5. It reads the latest `(seq, event_hash)` from `ledger_events` (starting at `seq = 1`, `prev_hash = GENESIS = "sha256:" + "0" * 64`), computes `payload_hash = digest(payload)` via RFC 8785 JCS + SHA-256, computes `event_hash = digest(...)` over `{seq, prev_hash, event_id, transaction_id, event_type, schema_version, producer, actor, refs, payload_hash, occurred_at}` with `occurred_at` normalized to canonical UTC ISO-8601 (`...Z`), signs `event_hash.encode("utf-8")` with Ed25519, inserts into `ledger_payloads` idempotently (`ON CONFLICT DO NOTHING`), and inserts into `ledger_events`.

## 5. Transactions, `chain()`, and Immutable Snapshots

- **Transaction lifecycle (`open_transaction`, `close_transaction`):** `open_transaction()` inserts the `transactions` correlation root (`txn_<ULID>`, status `OPEN`) using the caller-supplied `user_id` (enforcing module boundaries—never querying `mandates` directly), and emits `TRANSACTION_OPENED` idempotently when called with an existing `transaction_id`. `close_transaction()` transitions `OPEN` -> terminal status (`PAID`, `BLOCKED`, `ABANDONED`, `FAILED`) and emits `TRANSACTION_CLOSED` idempotently for matching terminal repeats while rejecting conflicting updates.
- **Chain queries (`chain()`):** Retrieves events for a `transaction_id` strictly ordered by `seq ASC`, hydrated with `ledger_payloads`, supporting optional filtering by `event_type`, `seq_range`, `offset`, and `limit` (failing closed with `LedgerIntegrityError` if a payload row is missing).
- **Immutable snapshots (`snapshot`, `load_snapshot`):** `snapshot()` canonicalizes the input object via JCS SHA-256 `digest()`, deduplicates identical `(transaction_id, kind, digest)` captures idempotently (verifying stored integrity first), and persists `SnapshotModel` (`snap_<ULID>`). `load_snapshot()` loads with `populate_existing=True`, recomputes `digest(body)`, and fails closed with `SnapshotNotFoundError` (`SNAPSHOT_NOT_FOUND`) or `SnapshotIntegrityError` (`SNAPSHOT_DIGEST_MISMATCH`) on tampering.

## 6. Deterministic Replay (`replay()`) & Explanations (`explain()`)

- **Deterministic Replay (`replay.py`):** Implements `INV-11` strictly from recorded `DECISION_MADE` ledger events and verified `decision_inputs` snapshots loaded via `load_snapshot()`. Reconstructs `FrozenDecisionInputs`, asserts `snap.digest == payload.inputs_hash`, looks up the pinned `policy_version` (failing closed with `PolicyVersionUnavailableError` / `POLICY_VERSION_UNAVAILABLE` if unknown), runs pure `decide()` with zero I/O or wall-clock access, compares `outcome`, `stage`, `rules_fired`, reason codes, and `trust_score`, persists a `ReplayModel` row (`rpl_<ULID>`), and emits `REPLAY_PERFORMED` (`match: true`) on match or `REPLAY_DIVERGED` with structured `diff` on mismatch.
- **Template-Driven Explanations (`explain.py` & `templates/explain-1.0.0.yaml`):** Implements `INV-10` deterministically without LLMs. Formats integer minor-unit amounts (`format_minor`), cites causal ledger `event_id`s / `seq`s, redacts credentials/tokens/emails/PII via `sanitize_text()`, never echoes untrusted agent `rationale_untrusted` or `summary` fields, maps every `REFERENCE.md` Appendix B code cleanly with a safe fallback template for unknown codes, appends `"No payment token was issued."` for un-tokenized blocks, and emits `EXPLANATION_GENERATED` when a `decision_id` exists.

## 7. Verification & Tamper Codes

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

## 8. HTTP API, Auth & Error Mapping (`api.py`)

`mandit.evidence.api.router` (mounted in `mandit.devserver`) exposes all Team 5 endpoints per `docs/modules/05-evidence-and-experience.md` §6 and `docs/REFERENCE.md` §9.5:

| Method | Path | Caller Role(s) | Behavior |
|---|---|---|---|
| `POST` | `/v1/transactions` | `AGENT`, `SERVICE` | Opens a transaction (`txn_<ULID>`, status `OPEN`) and emits `TRANSACTION_OPENED` (`201`). |
| `GET` | `/v1/transactions` | `USER` (own), `USER (auditor)`, `SERVICE` | Database-filtered & keyset-paginated list (`status`, `outcome`, `merchant_id`, `from`, `to`, `cursor`, `limit`), including `chain_status` when `LedgerService` is configured (`200`). |
| `GET` | `/v1/transactions/{transaction_id}` | `USER` (owner), auditor, `SERVICE` | Returns enriched transaction summary (`200`). |
| `POST` | `/internal/v1/evidence/events` | `SERVICE` | Validates event against PR #2 schemas and appends directly (`201 {event_id, seq, event_hash}`). |
| `GET` | `/v1/evidence/{transaction_id}` | `USER` (owner), auditor, `SERVICE` | Returns sanitized event chain (filterable by `event_type`, `from_seq`, `to_seq`, `offset`, `limit`) and snapshot metadata (`200`). |
| `GET` | `/v1/evidence/{transaction_id}/verify` | `USER` (owner), auditor, `SERVICE` | Verifies chain provenance and emits `LEDGER_VERIFIED` or `LEDGER_TAMPER_DETECTED` (`200`). |
| `POST` | `/v1/evidence/{transaction_id}/replay` | `USER` (owner), auditor, `SERVICE` | Replays stored decision(s) (`INV-11`), persists `ReplayModel`, emits `REPLAY_PERFORMED`/`REPLAY_DIVERGED` (`200`). |
| `GET` | `/v1/evidence/{transaction_id}/explanation` | `USER` (owner), auditor, `SERVICE` | Generates deterministic redacted explanation (`INV-10`) and emits `EXPLANATION_GENERATED` (`200`). |
| `GET` | `/v1/evidence/{transaction_id}/bundle` | `USER` (owner), auditor, `SERVICE` | Exports verified self-verifiable JSON bundle with sanitized payloads/snapshots and configured public verification keys (`ledger`, and optional `policy`, `token`, `kya`) (`200`). |
| `GET` | `/v1/ledger/verify` | `USER (auditor)`, `SERVICE` | Verifies global chain or `from_seq`..`to_seq` range and emits `LEDGER_VERIFIED`/`LEDGER_TAMPER_DETECTED` (`200`). |

- **Fail-Closed Auth & Dependencies:** Unconfigured `get_caller` -> `401 UNAUTHENTICATED`; unconfigured DB session or `LedgerService` -> `503 DEPENDENCY_UNAVAILABLE`; cross-user or insufficient-role access -> `403 FORBIDDEN`; missing transaction/decision/snapshot -> `404`; `SnapshotIntegrityError` / conflicts -> `409`; `PolicyVersionUnavailableError` -> `422`; invalid inputs / schema errors -> `400` / `422` using the standard `{ "error": { code, message, request_id, details } }` envelope (`REFERENCE.md §7.6`).
- **Response Sanitization:** HTTP responses never expose raw private/signing keys, bearer/JWT tokens, or forbidden untrusted text keys (`rationale_untrusted`, `summary`, `token_jws`, etc.).

## 9. Module Layout & Incremental PR Plan

- `models.py` — SQLAlchemy 2.0 ORM mappings for migration `0005` + re-exported `EventOutboxModel`.
- `schemas.py` — Pydantic v2 DTOs (`LedgerEventEnvelope`, `ChainVerification`, `ChainFailure`, `TransactionRecord`, `SnapshotRecord`, `ReplayResult`, `Explanation`).
- `keys.py` — Centralized Ed25519 key parsing, environment loading, and base64url export across ledger signing, bundle public-key export, and `SERVICE` caller key verification.
- `interface.py` — Published `EvidenceService` `Protocol` matching `LedgerService` signatures.
- `service.py` — Key bootstrap, hash-chain append/verify (including `TRANSACTION_CLOSED` ordered `event_hashes` commitment), fail-closed incremental prefix cache (`verify_prefix_cached()`), transaction lifecycle, `chain()` queries, immutable snapshots, and `LedgerService` facade (with optional component public keys for bundle export).
- `outbox.py` — Transactional `OutboxDrainer`, `drain_batch()`, and `drain_once()` relay worker (`FOR UPDATE SKIP LOCKED` + poison isolation).
- `replay.py` — Deterministic policy decision replay (`replay()`, `ReplayModel` persistence, `REPLAY_PERFORMED` / `REPLAY_DIVERGED` emission).
- `explain.py` & `templates/explain-1.0.0.yaml` — Template-based redacted explanation generator (`explain()`, `EXPLANATION_GENERATED` emission).
- `api.py` — FastAPI router for `/v1/transactions*`, `/v1/evidence/*`, `/v1/ledger/verify`, and `/internal/v1/evidence/events` (enforcing snapshot references during bundle export and cached incremental prefix checks in summaries).
- `runtime.py` — Runtime dependency wiring (`EvidenceRuntime`, fail-closed issuer-to-`key_id` bound `SERVICE` auth, optional `AGENT`/`USER` verifiers, `DATABASE_URL` session lifecycle, and guarded `OutboxDrainer` background worker startup/shutdown).

> **Note:** `tools/verify_bundle.py` provides standalone offline cryptographic and structural verification of exported JSON bundles using an explicit external trust anchor (`python tools/verify_bundle.py --trusted-keys trusted_keys.json [--allow-legacy-uncommitted] [--json] <bundle.json>`). Unsigned derived blocks (`transaction`, `explanation`, server `verification`) are checked strictly as informational `metadata_warnings` and never alter cryptographic verification conclusions.

### 5-PR Delivery Plan (Complete)

1. **PR #1 (G1 — Core Ledger, Merged):** Design note, models, interface, schemas, persistent key bootstrap, hash-chain `append_event()` and `verify()`, unit/tamper/concurrency tests.
2. **PR #2 (Event Schemas, Merged):** `schemas/events/*.json`, `schemas/ledger-event.v1.json`, and strict fail-closed validation in `common.events.emit()`.
3. **PR #3 (Transactions, Outbox Drainer & Snapshots, Merged):** `OutboxDrainer` / `drain_once()`, `open_transaction()` / `close_transaction()`, `chain()`, and JCS-verified `snapshot()` / `load_snapshot()`.
4. **PR #4 (Replay & Explanations):** Deterministic policy replay (`replay()`, `REPLAY_PERFORMED` / `REPLAY_DIVERGED`) and template-based redacted explanation generation (`explain()`, `EXPLANATION_GENERATED`).
5. **PR #5 (API, Bundle Export & E2E Integration — Current):** FastAPI HTTP endpoints (`api.py`), `devserver.py` router mounting, bundle export, and full API + PostgreSQL 16 integration tests.
