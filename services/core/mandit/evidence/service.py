"""Core hash-chain append and verification service for the Evidence Ledger (Team 5).

Implements PR #1 (Gate G1) and PR #3:
- Persistent Ed25519 key bootstrap from environment configuration (fail-closed)
- Key-ID (`signer_key_id`) public-key resolution supporting key rotation
- Canonical JCS + SHA-256 event hashing and Ed25519 signing/verification
- Append-only ledger writes serialized via PostgreSQL pg_advisory_xact_lock
- Full global-window and transaction-provenance verification detecting all 5 tamper codes
- Transaction lifecycle (`open_transaction`, `close_transaction`), `chain()` queries,
  and immutable JCS-hashed snapshots (`snapshot`, `load_snapshot`)
"""

import copy
import inspect
import json
import os
import re
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, cast

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from ulid import ULID

from mandit.common import events, hashing
from mandit.common.crypto import (
    Ed25519Signer,
    b64url_decode,
    b64url_encode,
    decode_fixed_base64url,
)
from mandit.evidence.models import (
    LedgerEventModel,
    LedgerPayloadModel,
    SnapshotModel,
    TransactionModel,
    ensure_tz,
)
from mandit.evidence.schemas import (
    ChainFailure,
    ChainStatus,
    ChainVerification,
    Explanation,
    LedgerEventEnvelope,
    ReplayResult,
    SnapshotRecord,
    TransactionRecord,
    TransactionStatus,
)
from mandit.identity.schemas import AgentContext

GENESIS = "sha256:" + "0" * 64
MANDIT_LEDGER_KEY_ID = "mandit-ledger-2026-11"
LEDGER_SIGNING_KEY_ENV = "MANDIT_LEDGER_SIGNING_KEY"
LEDGER_KEY_ID_ENV = "MANDIT_LEDGER_KEY_ID"
LEDGER_PUBLIC_KEY_ENV = "MANDIT_LEDGER_PUBLIC_KEY"
LEDGER_PUBLIC_KEYS_ENV = "MANDIT_LEDGER_PUBLIC_KEYS"
LEDGER_ADVISORY_LOCK_ID = 505_001
ALLOWED_BUNDLE_KEY_COMPONENTS: frozenset[str] = frozenset({"policy", "token", "kya"})

_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

KeyResolver = (
    Mapping[str, ed25519.Ed25519PublicKey] | Callable[[str], ed25519.Ed25519PublicKey | None]
)


class LedgerConfigurationError(RuntimeError):
    """Raised when required ledger signing or verification key configuration is missing/invalid."""


class EvidenceError(RuntimeError):
    """Base error for Evidence Ledger domain and integrity failures."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class TransactionNotFoundError(EvidenceError, LookupError):
    """Raised when referencing an unknown transaction_id."""

    def __init__(self, transaction_id: str) -> None:
        super().__init__("TRANSACTION_NOT_FOUND", f"Transaction '{transaction_id}' not found")


class TransactionConflictError(EvidenceError, ValueError):
    """Raised on conflicting transaction or snapshot state transitions."""


class SnapshotNotFoundError(EvidenceError, LookupError):
    """Raised when loading an unknown snapshot_id."""

    def __init__(self, snapshot_id: str) -> None:
        super().__init__("SNAPSHOT_NOT_FOUND", f"Snapshot '{snapshot_id}' not found")


class SnapshotIntegrityError(EvidenceError):
    """Raised when a loaded snapshot's stored body fails JCS SHA-256 verification."""

    def __init__(self, *, snapshot_id: str, expected: str, actual: str) -> None:
        self.snapshot_id = snapshot_id
        self.expected = expected
        self.actual = actual
        super().__init__(
            "SNAPSHOT_DIGEST_MISMATCH",
            f"Snapshot '{snapshot_id}' digest mismatch: expected {expected}, got {actual}",
        )


class LedgerIntegrityError(EvidenceError):
    """Raised when querying the ledger hits a missing payload or broken invariant."""


def _validate_key_id(key_id: str, env_name: str) -> str:
    if not _KEY_ID_RE.fullmatch(key_id):
        raise LedgerConfigurationError(f"{env_name} must be 1-64 characters of [A-Za-z0-9._-]")
    return key_id


def _decode_public_key(encoded: str, label: str) -> ed25519.Ed25519PublicKey:
    try:
        raw = decode_fixed_base64url(encoded.strip(), 32)
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise LedgerConfigurationError(
            f"{label} must be canonical base64url of a 32-byte Ed25519 public key"
        ) from exc


def load_ledger_signer_from_env(environ: Mapping[str, str] = os.environ) -> Ed25519Signer:
    """Load the persistent Ed25519 ledger signing key from configuration.

    Reads `MANDIT_LEDGER_SIGNING_KEY` (canonical unpadded base64url of a 32-byte Ed25519 seed)
    and optional `MANDIT_LEDGER_KEY_ID` (default `MANDIT_LEDGER_KEY_ID`). Fails closed with
    `LedgerConfigurationError` if missing or malformed; never generates an ephemeral fallback.
    """
    key_id = _validate_key_id(
        environ.get(LEDGER_KEY_ID_ENV) or MANDIT_LEDGER_KEY_ID,
        LEDGER_KEY_ID_ENV,
    )
    encoded = environ.get(LEDGER_SIGNING_KEY_ENV, "").strip()
    if not encoded:
        raise LedgerConfigurationError(
            f"{LEDGER_SIGNING_KEY_ENV} is not set; ledger signing is disabled"
        )
    try:
        seed = decode_fixed_base64url(encoded, 32)
    except ValueError as exc:
        raise LedgerConfigurationError(
            f"{LEDGER_SIGNING_KEY_ENV} must be canonical base64url of a 32-byte Ed25519 seed"
        ) from exc
    return Ed25519Signer(ed25519.Ed25519PrivateKey.from_private_bytes(seed), key_id=key_id)


def load_ledger_public_keys_from_env(
    environ: Mapping[str, str] = os.environ,
) -> dict[str, ed25519.Ed25519PublicKey]:
    """Load trusted Ed25519 ledger verification public keys indexed by key_id.

    Supports:
    - `MANDIT_LEDGER_PUBLIC_KEYS`: JSON object mapping `key_id -> base64url(32-byte raw public key)`
    - `MANDIT_LEDGER_PUBLIC_KEY` (paired with `MANDIT_LEDGER_KEY_ID`)
    - `MANDIT_LEDGER_SIGNING_KEY` (derives the active signer's public key)

    Fails closed with `LedgerConfigurationError` if any configured key is malformed or none exist.
    """
    keys: dict[str, ed25519.Ed25519PublicKey] = {}

    raw_map = environ.get(LEDGER_PUBLIC_KEYS_ENV, "").strip()
    if raw_map:
        try:
            parsed = json.loads(raw_map)
        except json.JSONDecodeError as exc:
            raise LedgerConfigurationError(
                f"{LEDGER_PUBLIC_KEYS_ENV} must be a valid JSON object"
            ) from exc
        if not isinstance(parsed, dict):
            raise LedgerConfigurationError(
                f"{LEDGER_PUBLIC_KEYS_ENV} must be a JSON object mapping key_id to public key"
            )
        for kid, pub_b64 in parsed.items():
            if not isinstance(kid, str) or not isinstance(pub_b64, str):
                raise LedgerConfigurationError(
                    f"{LEDGER_PUBLIC_KEYS_ENV} entries must map string key_id to string public key"
                )
            _validate_key_id(kid, LEDGER_PUBLIC_KEYS_ENV)
            keys[kid] = _decode_public_key(pub_b64, f"{LEDGER_PUBLIC_KEYS_ENV}[{kid}]")

    single_pub = environ.get(LEDGER_PUBLIC_KEY_ENV, "").strip()
    if single_pub:
        kid = _validate_key_id(
            environ.get(LEDGER_KEY_ID_ENV) or MANDIT_LEDGER_KEY_ID,
            LEDGER_KEY_ID_ENV,
        )
        keys[kid] = _decode_public_key(single_pub, LEDGER_PUBLIC_KEY_ENV)

    if environ.get(LEDGER_SIGNING_KEY_ENV, "").strip():
        active_signer = load_ledger_signer_from_env(environ)
        keys.setdefault(active_signer.key_id, active_signer.public_key)

    if not keys:
        raise LedgerConfigurationError(
            "No ledger verification keys configured; set MANDIT_LEDGER_PUBLIC_KEYS, "
            "MANDIT_LEDGER_PUBLIC_KEY, or MANDIT_LEDGER_SIGNING_KEY"
        )
    return keys


def load_component_public_keys_from_env(
    environ: Mapping[str, str] = os.environ,
) -> dict[str, dict[str, ed25519.Ed25519PublicKey]]:
    """Load non-ledger component verification public keys (policy, token, kya) from env.

    Reads only explicit public key variables; never derives from or exposes private seeds.
    """
    specs: tuple[tuple[str, str, str, str, str], ...] = (
        (
            "policy",
            "MANDIT_POLICY_PUBLIC_KEYS",
            "MANDIT_POLICY_PUBLIC_KEY",
            "MANDIT_POLICY_KEY_ID",
            "mandit-policy-2026-11",
        ),
        (
            "token",
            "MANDIT_TOKEN_PUBLIC_KEYS",
            "MANDIT_TOKEN_PUBLIC_KEY",
            "MANDIT_TOKEN_KEY_ID",
            "mandit-token-2026-11",
        ),
        (
            "kya",
            "MANDIT_KYA_PUBLIC_KEYS",
            "MANDIT_KYA_PUBLIC_KEY",
            "MANDIT_KYA_KEY_ID",
            "mandit-kya-2026-11",
        ),
    )
    out: dict[str, dict[str, ed25519.Ed25519PublicKey]] = {}
    for component, json_env, single_env, kid_env, default_kid in specs:
        loaded: dict[str, ed25519.Ed25519PublicKey] = {}
        raw_map = environ.get(json_env, "").strip()
        if raw_map:
            try:
                parsed = json.loads(raw_map)
            except json.JSONDecodeError as exc:
                raise LedgerConfigurationError(f"{json_env} must be a valid JSON object") from exc
            if not isinstance(parsed, dict):
                raise LedgerConfigurationError(
                    f"{json_env} must be a JSON object mapping key_id to public key"
                )
            for kid, pub_b64 in parsed.items():
                if not isinstance(kid, str) or not isinstance(pub_b64, str):
                    raise LedgerConfigurationError(
                        f"{json_env} entries must map string key_id to string public key"
                    )
                _validate_key_id(kid, json_env)
                loaded[kid] = _decode_public_key(pub_b64, f"{json_env}[{kid}]")

        single_pub = environ.get(single_env, "").strip()
        if single_pub:
            kid = _validate_key_id(environ.get(kid_env) or default_kid, kid_env)
            loaded[kid] = _decode_public_key(single_pub, single_env)

        if loaded:
            out[component] = loaded
    return out


async def _maybe_await(value: Any) -> Any:
    """Await SQLAlchemy AsyncSession calls while also supporting sync Session in unit tests."""
    if inspect.isawaitable(value):
        return await value
    return value


async def _dialect_name(session: Any) -> str:
    """Return the SQLAlchemy dialect name ('postgresql', 'sqlite', ...) for a session."""
    if hasattr(session, "connection"):
        conn = await _maybe_await(session.connection())
        return str(conn.dialect.name)
    bind = session.get_bind()
    return str(bind.dialect.name)


def normalize_occurred_at(occurred_at: datetime | str | None) -> datetime:
    """Normalize a timestamp to a timezone-aware UTC datetime."""
    if occurred_at is None:
        return datetime.now(UTC)
    if isinstance(occurred_at, str):
        parsed = datetime.fromisoformat(occurred_at.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    if occurred_at.tzinfo is None:
        return occurred_at.replace(tzinfo=UTC)
    return occurred_at.astimezone(UTC)


def format_occurred_at(occurred_at: datetime | str) -> str:
    """Format a timestamp to canonical UTC ISO-8601 ('...Z') with microsecond precision."""
    dt = normalize_occurred_at(occurred_at)
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def sign_event_hash(signer: Ed25519Signer, event_hash: str) -> str:
    """Sign a canonical event_hash string using Ed25519 and return unpadded base64url."""
    sig_bytes = signer.private_key.sign(event_hash.encode("utf-8"))
    return b64url_encode(sig_bytes)


def verify_event_signature(
    signer: Ed25519Signer | ed25519.Ed25519PublicKey,
    event_hash: str,
    signature_b64: str,
) -> bool:
    """Verify an unpadded base64url Ed25519 signature over event_hash.encode('utf-8')."""
    if not signature_b64:
        return False
    public_key = signer.public_key if isinstance(signer, Ed25519Signer) else signer
    try:
        sig_bytes = b64url_decode(signature_b64)
        public_key.verify(sig_bytes, event_hash.encode("utf-8"))
        return True
    except Exception:
        return False


def compute_event_hash(
    *,
    seq: int,
    prev_hash: str,
    event_id: str,
    transaction_id: str | None,
    event_type: str,
    schema_version: int,
    producer: str,
    actor: dict[str, str],
    refs: dict[str, str],
    payload_hash: str,
    occurred_at: datetime | str,
) -> str:
    """Compute the canonical JCS SHA-256 event hash per docs/modules/05 §5.2."""
    return hashing.digest(
        {
            "seq": seq,
            "prev_hash": prev_hash,
            "event_id": event_id,
            "transaction_id": transaction_id,
            "event_type": event_type,
            "schema_version": schema_version,
            "producer": producer,
            "actor": actor,
            "refs": refs,
            "payload_hash": payload_hash,
            "occurred_at": format_occurred_at(occurred_at),
        }
    )


async def _acquire_ledger_lock(session: Any, dialect: str) -> None:
    """Serialize ledger appends in PostgreSQL; no-op on SQLite."""
    if dialect == "postgresql":
        await _maybe_await(
            session.execute(
                text("SELECT pg_advisory_xact_lock(:lock_id)"),
                {"lock_id": LEDGER_ADVISORY_LOCK_ID},
            )
        )


async def _insert_payload_idempotent(
    session: Any,
    dialect: str,
    payload_hash: str,
    payload: dict[str, Any],
) -> None:
    """Insert into ledger_payloads without failing if payload_hash already exists."""
    if dialect == "postgresql":
        stmt = (
            pg_insert(LedgerPayloadModel)
            .values(payload_hash=payload_hash, payload=payload)
            .on_conflict_do_nothing(index_elements=["payload_hash"])
        )
        await _maybe_await(session.execute(stmt))
        return

    if dialect == "sqlite":
        stmt_sqlite = (
            sqlite_insert(LedgerPayloadModel)
            .values(payload_hash=payload_hash, payload=payload)
            .on_conflict_do_nothing(index_elements=["payload_hash"])
        )
        await _maybe_await(session.execute(stmt_sqlite))
        return

    existing = await _maybe_await(session.get(LedgerPayloadModel, payload_hash))
    if existing is None:
        session.add(LedgerPayloadModel(payload_hash=payload_hash, payload=payload))


async def append_event(
    session: Any,
    *,
    event_id: str | None = None,
    transaction_id: str | None = None,
    event_type: str,
    schema_version: int = 1,
    producer: str,
    actor: dict[str, str],
    refs: dict[str, str],
    payload: dict[str, Any],
    occurred_at: datetime | None = None,
    signer: Ed25519Signer | None = None,
) -> LedgerEventEnvelope:
    """Append a single hash-chained, Ed25519-signed event to the evidence ledger."""
    active_signer = signer if signer is not None else load_ledger_signer_from_env()
    resolved_event_id = event_id or f"evt_{uuid.uuid4().hex}"
    resolved_occurred_at = normalize_occurred_at(occurred_at)
    dialect = await _dialect_name(session)

    await _acquire_ledger_lock(session, dialect)

    head_stmt = (
        select(LedgerEventModel.seq, LedgerEventModel.event_hash)
        .order_by(LedgerEventModel.seq.desc())
        .limit(1)
    )
    head_res = await _maybe_await(session.execute(head_stmt))
    head = head_res.first()
    if head is None:
        seq = 1
        prev_hash = GENESIS
    else:
        seq = int(head[0]) + 1
        prev_hash = str(head[1])

    payload_hash = hashing.digest(payload)
    event_hash = compute_event_hash(
        seq=seq,
        prev_hash=prev_hash,
        event_id=resolved_event_id,
        transaction_id=transaction_id,
        event_type=event_type,
        schema_version=schema_version,
        producer=producer,
        actor=actor,
        refs=refs,
        payload_hash=payload_hash,
        occurred_at=resolved_occurred_at,
    )
    signature = sign_event_hash(active_signer, event_hash)

    await _insert_payload_idempotent(session, dialect, payload_hash, payload)

    event_row = LedgerEventModel(
        seq=seq,
        event_id=resolved_event_id,
        transaction_id=transaction_id,
        event_type=event_type,
        schema_version=schema_version,
        producer=producer,
        actor=actor,
        refs=refs,
        payload_hash=payload_hash,
        prev_hash=prev_hash,
        event_hash=event_hash,
        signer_key_id=active_signer.key_id,
        signature=signature,
        occurred_at=resolved_occurred_at,
    )
    session.add(event_row)
    await _maybe_await(session.flush())

    return LedgerEventEnvelope(
        event_id=resolved_event_id,
        seq=seq,
        transaction_id=transaction_id,
        event_type=event_type,
        schema_version=schema_version,
        producer=producer,
        actor=actor,
        refs=refs,
        payload=payload,
        payload_hash=payload_hash,
        prev_hash=prev_hash,
        event_hash=event_hash,
        signer_key_id=active_signer.key_id,
        signature=signature,
        occurred_at=resolved_occurred_at,
    )


def _check_global_sequence_and_links(rows: list[LedgerEventModel]) -> list[ChainFailure]:
    """Verify gapless seq starting at 1 and prev_hash linkage across the global chain."""
    failures: list[ChainFailure] = []
    expected_seq = 1
    expected_prev_hash = GENESIS

    for row in rows:
        if row.seq != expected_seq:
            failures.append(
                ChainFailure(
                    seq=expected_seq,
                    code="LEDGER_SEQ_GAP",
                    expected=str(expected_seq),
                    actual=str(row.seq),
                    event_id=row.event_id,
                    detail=f"Expected seq {expected_seq}, got {row.seq}",
                )
            )
        elif row.prev_hash != expected_prev_hash:
            failures.append(
                ChainFailure(
                    seq=row.seq,
                    code="LEDGER_CHAIN_BROKEN",
                    expected=expected_prev_hash,
                    actual=row.prev_hash,
                    event_id=row.event_id,
                    detail="prev_hash does not match prior event_hash",
                )
            )
        expected_seq = row.seq + 1
        expected_prev_hash = row.event_hash

    return failures


def _check_range_sequence_and_links(
    window_by_seq: dict[int, LedgerEventModel],
    first_seq: int,
    last_seq: int,
) -> list[ChainFailure]:
    """Verify continuity and boundary links for an explicit seq_range slice."""
    failures: list[ChainFailure] = []

    for seq in range(first_seq, last_seq + 1):
        row = window_by_seq.get(seq)
        if row is None:
            failures.append(
                ChainFailure(
                    seq=seq,
                    code="LEDGER_SEQ_GAP",
                    expected=str(seq),
                    actual="MISSING",
                    detail=f"Missing event at seq {seq}",
                )
            )
            continue

        if seq == 1:
            expected_prev = GENESIS
        else:
            prev_row = window_by_seq.get(seq - 1)
            if prev_row is None:
                failures.append(
                    ChainFailure(
                        seq=seq - 1,
                        code="LEDGER_SEQ_GAP",
                        expected=str(seq - 1),
                        actual="MISSING",
                        event_id=row.event_id,
                        detail=f"Missing predecessor event at seq {seq - 1}",
                    )
                )
                continue
            expected_prev = prev_row.event_hash

        if row.prev_hash != expected_prev:
            failures.append(
                ChainFailure(
                    seq=row.seq,
                    code="LEDGER_CHAIN_BROKEN",
                    expected=expected_prev,
                    actual=row.prev_hash,
                    event_id=row.event_id,
                    detail="prev_hash does not match prior event_hash",
                )
            )

    next_row = window_by_seq.get(last_seq + 1)
    last_row = window_by_seq.get(last_seq)
    if next_row is not None and last_row is not None and next_row.prev_hash != last_row.event_hash:
        failures.append(
            ChainFailure(
                seq=next_row.seq,
                code="LEDGER_CHAIN_BROKEN",
                expected=last_row.event_hash,
                actual=next_row.prev_hash,
                event_id=next_row.event_id,
                detail="Following event prev_hash does not match slice tail event_hash",
            )
        )

    return failures


def _build_key_resolver(
    *,
    trusted_keys: KeyResolver | None,
    signer: Ed25519Signer | None,
) -> Callable[[str], ed25519.Ed25519PublicKey | None]:
    """Build a fail-closed key resolver mapping signer_key_id -> Ed25519PublicKey."""
    if trusted_keys is not None:
        if callable(trusted_keys):
            return trusted_keys
        key_map = dict(trusted_keys)
        return key_map.get

    if signer is not None:
        return lambda key_id: signer.public_key if key_id == signer.key_id else None

    env_keys = load_ledger_public_keys_from_env()
    return env_keys.get


def _check_event_integrity(
    row: LedgerEventModel,
    payload_row: LedgerPayloadModel | None,
    resolve_key: Callable[[str], ed25519.Ed25519PublicKey | None],
) -> list[ChainFailure]:
    """Verify payload digest, event_hash recomputation, and key-ID Ed25519 signature."""
    failures: list[ChainFailure] = []

    if payload_row is None:
        failures.append(
            ChainFailure(
                seq=row.seq,
                code="LEDGER_PAYLOAD_MISMATCH",
                expected=row.payload_hash,
                actual="MISSING",
                event_id=row.event_id,
                detail="Referenced ledger_payloads row is missing",
            )
        )
    else:
        actual_payload_hash = hashing.digest(payload_row.payload)
        if actual_payload_hash != row.payload_hash:
            failures.append(
                ChainFailure(
                    seq=row.seq,
                    code="LEDGER_PAYLOAD_MISMATCH",
                    expected=row.payload_hash,
                    actual=actual_payload_hash,
                    event_id=row.event_id,
                    detail="Payload JCS digest does not match payload_hash",
                )
            )

    occurred_at = ensure_tz(row.occurred_at) or row.occurred_at
    expected_event_hash = compute_event_hash(
        seq=row.seq,
        prev_hash=row.prev_hash,
        event_id=row.event_id,
        transaction_id=row.transaction_id,
        event_type=row.event_type,
        schema_version=row.schema_version,
        producer=row.producer,
        actor=row.actor,
        refs=row.refs,
        payload_hash=row.payload_hash,
        occurred_at=occurred_at,
    )
    if expected_event_hash != row.event_hash:
        failures.append(
            ChainFailure(
                seq=row.seq,
                code="LEDGER_HASH_MISMATCH",
                expected=expected_event_hash,
                actual=row.event_hash,
                event_id=row.event_id,
                detail="Recomputed event_hash does not match stored event_hash",
            )
        )

    public_key = resolve_key(row.signer_key_id) if row.signer_key_id else None
    if public_key is None:
        failures.append(
            ChainFailure(
                seq=row.seq,
                code="LEDGER_SIGNATURE_INVALID",
                expected="known signer_key_id",
                actual=row.signer_key_id or "MISSING",
                event_id=row.event_id,
                detail=f"Unknown or missing signer_key_id '{row.signer_key_id}'",
            )
        )
    elif not verify_event_signature(public_key, row.event_hash, row.signature):
        failures.append(
            ChainFailure(
                seq=row.seq,
                code="LEDGER_SIGNATURE_INVALID",
                expected="valid Ed25519 signature",
                actual=row.signature,
                event_id=row.event_id,
                detail="Ed25519 signature verification failed",
            )
        )

    return failures


async def verify(
    session: Any,
    transaction_id: str | None = None,
    seq_range: tuple[int, int] | None = None,
    *,
    trusted_keys: KeyResolver | None = None,
    signer: Ed25519Signer | None = None,
) -> ChainVerification:
    """Verify ledger chain continuity, hashes, payloads, and key-resolved signatures.

    - Global (`transaction_id is None and seq_range is None`): verifies the entire global chain
      from `seq = 1` (`GENESIS`).
    - Transaction-scoped (`transaction_id is not None`): establishes the full global chain
      prefix from `seq = 1` through the transaction's latest `seq` and verifies every event in
      that window (including intervening events from other transactions) to prove provenance.
    - Range-scoped (`seq_range is not None` without `transaction_id`): verifies continuity and
      boundary links across `seq_range`.
    """
    resolve_key = _build_key_resolver(trusted_keys=trusted_keys, signer=signer)

    stmt = (
        select(LedgerEventModel)
        .order_by(LedgerEventModel.seq.asc())
        .execution_options(populate_existing=True)
    )
    if transaction_id is not None:
        stmt = stmt.where(LedgerEventModel.transaction_id == transaction_id)
    if seq_range is not None:
        stmt = stmt.where(
            LedgerEventModel.seq >= seq_range[0],
            LedgerEventModel.seq <= seq_range[1],
        )

    result = await _maybe_await(session.execute(stmt))
    target_rows = list(result.scalars().all())
    if not target_rows:
        return ChainVerification(
            transaction_id=transaction_id,
            status="VERIFIED",
            checked_events=0,
            first_seq=None,
            last_seq=None,
            failures=[],
        )

    first_seq = int(target_rows[0].seq)
    last_seq = int(target_rows[-1].seq)

    if transaction_id is not None:
        # Prove provenance from GENESIS (seq = 1) through the transaction's latest seq,
        # verifying every intervening global event as well.
        prefix_stmt = (
            select(LedgerEventModel)
            .where(LedgerEventModel.seq <= last_seq)
            .order_by(LedgerEventModel.seq.asc())
            .execution_options(populate_existing=True)
        )
        prefix_res = await _maybe_await(session.execute(prefix_stmt))
        rows_to_check = list(prefix_res.scalars().all())
        failures = _check_global_sequence_and_links(rows_to_check)
        checked_count = len(rows_to_check)
    elif seq_range is None:
        rows_to_check = target_rows
        failures = _check_global_sequence_and_links(rows_to_check)
        checked_count = len(rows_to_check)
    else:
        win_stmt = (
            select(LedgerEventModel)
            .where(
                LedgerEventModel.seq >= max(1, first_seq - 1),
                LedgerEventModel.seq <= last_seq + 1,
            )
            .order_by(LedgerEventModel.seq.asc())
            .execution_options(populate_existing=True)
        )
        win_res = await _maybe_await(session.execute(win_stmt))
        window_rows = list(win_res.scalars().all())
        window_by_seq = {int(r.seq): r for r in window_rows}
        failures = _check_range_sequence_and_links(window_by_seq, first_seq, last_seq)
        rows_to_check = [r for r in window_rows if first_seq <= r.seq <= last_seq]
        checked_count = len(rows_to_check)

    payload_hashes = {row.payload_hash for row in rows_to_check}
    payload_by_hash: dict[str, LedgerPayloadModel] = {}
    if payload_hashes:
        payload_stmt = (
            select(LedgerPayloadModel)
            .where(LedgerPayloadModel.payload_hash.in_(payload_hashes))
            .execution_options(populate_existing=True)
        )
        payload_res = await _maybe_await(session.execute(payload_stmt))
        payload_by_hash = {p.payload_hash: p for p in payload_res.scalars().all()}

    for row in rows_to_check:
        failures.extend(
            _check_event_integrity(row, payload_by_hash.get(row.payload_hash), resolve_key)
        )

    status: ChainStatus = "VERIFIED" if not failures else "TAMPERED"
    return ChainVerification(
        transaction_id=transaction_id,
        status=status,
        checked_events=checked_count,
        first_seq=first_seq,
        last_seq=last_seq,
        failures=failures,
    )


class LedgerService:
    """Configured core ledger service holding persistent signing and verification keys."""

    def __init__(
        self,
        *,
        signer: Ed25519Signer,
        trusted_keys: KeyResolver | None = None,
        component_public_keys: Mapping[str, Mapping[str, ed25519.Ed25519PublicKey]] | None = None,
    ) -> None:
        self._signer = signer
        if trusted_keys is None:
            self._trusted_keys: KeyResolver = {signer.key_id: signer.public_key}
        elif callable(trusted_keys):
            self._trusted_keys = trusted_keys
        else:
            merged = dict(trusted_keys)
            merged.setdefault(signer.key_id, signer.public_key)
            self._trusted_keys = merged

        self._component_public_keys: dict[str, dict[str, ed25519.Ed25519PublicKey]] = {}
        if component_public_keys:
            for component, key_map in component_public_keys.items():
                if component not in ALLOWED_BUNDLE_KEY_COMPONENTS:
                    raise ValueError(
                        f"Unsupported bundle public key component '{component}'; "
                        f"expected one of {sorted(ALLOWED_BUNDLE_KEY_COMPONENTS)}"
                    )
                if not key_map:
                    continue
                self._component_public_keys[component] = {
                    str(kid): pub for kid, pub in key_map.items()
                }

    @classmethod
    def from_env(cls, environ: Mapping[str, str] = os.environ) -> "LedgerService":
        """Instantiate from environment configuration; fails closed when key config is missing."""
        signer = load_ledger_signer_from_env(environ)
        trusted = load_ledger_public_keys_from_env(environ)
        trusted.setdefault(signer.key_id, signer.public_key)
        component_keys = load_component_public_keys_from_env(environ)
        return cls(
            signer=signer,
            trusted_keys=trusted,
            component_public_keys=component_keys,
        )

    async def append_event(
        self,
        session: Any,
        *,
        event_id: str | None = None,
        transaction_id: str | None = None,
        event_type: str,
        schema_version: int = 1,
        producer: str,
        actor: dict[str, str],
        refs: dict[str, str],
        payload: dict[str, Any],
        occurred_at: datetime | None = None,
    ) -> LedgerEventEnvelope:
        """Append a signed, hash-chained event using the configured persistent signer."""
        return await append_event(
            session,
            event_id=event_id,
            transaction_id=transaction_id,
            event_type=event_type,
            schema_version=schema_version,
            producer=producer,
            actor=actor,
            refs=refs,
            payload=payload,
            occurred_at=occurred_at,
            signer=self._signer,
        )

    async def verify(
        self,
        session: Any,
        transaction_id: str | None = None,
        seq_range: tuple[int, int] | None = None,
    ) -> ChainVerification:
        """Verify ledger events by resolving each event's `signer_key_id`."""
        return await verify(
            session,
            transaction_id=transaction_id,
            seq_range=seq_range,
            trusted_keys=self._trusted_keys,
        )

    async def open_transaction(
        self,
        session: Any,
        mandate_id: str,
        agent: AgentContext,
        *,
        user_id: str,
        transaction_id: str | None = None,
        opened_at: datetime | None = None,
    ) -> TransactionRecord:
        """Create a transaction correlation root and emit `TRANSACTION_OPENED`."""
        return await open_transaction(
            session,
            mandate_id,
            agent,
            user_id=user_id,
            transaction_id=transaction_id,
            opened_at=opened_at,
        )

    async def close_transaction(
        self,
        session: Any,
        transaction_id: str,
        status: TransactionStatus,
        *,
        final_outcome: str | None = None,
        actor: dict[str, str] | None = None,
        closed_at: datetime | None = None,
    ) -> TransactionRecord:
        """Close an open transaction and emit `TRANSACTION_CLOSED`."""
        return await close_transaction(
            session,
            transaction_id,
            status,
            final_outcome=final_outcome,
            actor=actor,
            closed_at=closed_at,
        )

    async def chain(
        self,
        session: Any,
        transaction_id: str,
        *,
        event_type: str | None = None,
        seq_range: tuple[int, int] | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[LedgerEventEnvelope]:
        """Return hydrated ledger events for a transaction ordered strictly by `seq ASC`."""
        return await chain(
            session,
            transaction_id,
            event_type=event_type,
            seq_range=seq_range,
            limit=limit,
            offset=offset,
        )

    async def snapshot(
        self,
        session: Any,
        *,
        transaction_id: str,
        kind: str,
        obj: dict[str, Any],
        snapshot_id: str | None = None,
        created_at: datetime | None = None,
    ) -> SnapshotRecord:
        """Persist an immutable JCS-hashed snapshot inside the caller's transaction."""
        return await snapshot(
            session,
            transaction_id=transaction_id,
            kind=kind,
            obj=obj,
            snapshot_id=snapshot_id,
            created_at=created_at,
        )

    async def load_snapshot(
        self,
        session: Any,
        snapshot_id: str,
    ) -> SnapshotRecord:
        """Load a snapshot and fail closed if missing or its digest fails verification."""
        return await load_snapshot(session, snapshot_id)

    async def replay(
        self,
        session: Any,
        transaction_id: str,
        *,
        decision_id: str | None = None,
        evaluator: Any = None,
        policy_registry: Mapping[str, Any] | None = None,
        actor: dict[str, str] | None = None,
        emit_events: bool = True,
    ) -> ReplayResult:
        """Deterministically replay stored policy decision(s) for a transaction (`INV-11`)."""
        from mandit.evidence.replay import replay as _replay

        return await _replay(
            session,
            transaction_id,
            decision_id=decision_id,
            evaluator=evaluator,
            policy_registry=policy_registry,
            actor=actor,
            emit_events=emit_events,
        )

    async def explain(
        self,
        session: Any,
        transaction_id: str,
        *,
        template_version: str = "explain-1.0.0",
        emit_event: bool = True,
        actor: dict[str, str] | None = None,
    ) -> Explanation:
        """Generate a deterministic, template-driven explanation from ledger evidence (`INV-10`)."""
        from mandit.evidence.explain import explain as _explain

        return await _explain(
            session,
            transaction_id,
            template_version=template_version,
            emit_event=emit_event,
            actor=actor,
        )

    def export_public_keys_b64(self) -> dict[str, str]:
        """Export trusted ledger verification public keys as unpadded base64url strings."""
        if not isinstance(self._trusted_keys, Mapping):
            pk_bytes = self._signer.public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
            return {self._signer.key_id: b64url_encode(pk_bytes)}
        exported: dict[str, str] = {}
        for kid, pub_key in self._trusted_keys.items():
            raw = pub_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
            exported[kid] = b64url_encode(raw)
        return exported

    def export_bundle_public_keys_b64(self) -> dict[str, dict[str, str]]:
        """Export available public verification keys for ledger and auxiliary components."""
        bundle_keys: dict[str, dict[str, str]] = {"ledger": self.export_public_keys_b64()}
        for component in sorted(ALLOWED_BUNDLE_KEY_COMPONENTS):
            key_map = self._component_public_keys.get(component)
            if not key_map:
                continue
            bundle_keys[component] = {
                kid: b64url_encode(pub.public_bytes(Encoding.Raw, PublicFormat.Raw))
                for kid, pub in key_map.items()
            }
        return bundle_keys


_CLOSED_TRANSACTION_STATUSES: frozenset[str] = frozenset({"PAID", "BLOCKED", "ABANDONED", "FAILED"})


def _transaction_to_record(row: TransactionModel) -> TransactionRecord:
    return TransactionRecord(
        transaction_id=row.transaction_id,
        mandate_id=row.mandate_id,
        agent_id=row.agent_id,
        user_id=row.user_id,
        status=cast(TransactionStatus, row.status),
        final_outcome=row.final_outcome,
        opened_at=ensure_tz(row.opened_at) or row.opened_at,
        closed_at=ensure_tz(row.closed_at) if row.closed_at is not None else None,
    )


def _snapshot_to_record(row: SnapshotModel) -> SnapshotRecord:
    return SnapshotRecord(
        snapshot_id=row.snapshot_id,
        transaction_id=row.transaction_id,
        kind=row.kind,
        digest=row.digest,
        body=dict(row.body),
        created_at=ensure_tz(row.created_at) or row.created_at,
    )


async def open_transaction(
    session: Any,
    mandate_id: str,
    agent: AgentContext,
    *,
    user_id: str,
    transaction_id: str | None = None,
    opened_at: datetime | None = None,
) -> TransactionRecord:
    """Create a `transactions` correlation root and emit `TRANSACTION_OPENED`."""
    if not mandate_id or not mandate_id.strip():
        raise ValueError("mandate_id must be a non-empty string")
    if not user_id or not user_id.strip():
        raise ValueError("user_id must be a non-empty string")
    if transaction_id is not None and not transaction_id.strip():
        raise ValueError("transaction_id must be a non-empty string when provided")

    if transaction_id is not None:
        existing_res = await _maybe_await(
            session.execute(
                select(TransactionModel)
                .where(TransactionModel.transaction_id == transaction_id)
                .execution_options(populate_existing=True)
            )
        )
        existing = existing_res.scalar_one_or_none()
        if existing is not None:
            if (
                existing.mandate_id != mandate_id
                or existing.agent_id != agent.agent_id
                or existing.user_id != user_id
            ):
                raise TransactionConflictError(
                    "TRANSACTION_CONFLICT",
                    f"Transaction '{transaction_id}' already exists with conflicting metadata",
                )
            return _transaction_to_record(existing)

    resolved_txn_id = transaction_id or f"txn_{ULID()}"
    resolved_opened_at = normalize_occurred_at(opened_at)

    row = TransactionModel(
        transaction_id=resolved_txn_id,
        mandate_id=mandate_id,
        agent_id=agent.agent_id,
        user_id=user_id,
        status="OPEN",
        final_outcome=None,
        opened_at=resolved_opened_at,
        closed_at=None,
    )
    session.add(row)
    await _maybe_await(session.flush())

    await events.emit(
        session,
        transaction_id=resolved_txn_id,
        event_type="TRANSACTION_OPENED",
        producer="evidence",
        actor={"type": "AGENT", "id": agent.agent_id},
        refs={
            "mandate_id": mandate_id,
            "agent_id": agent.agent_id,
            "user_id": user_id,
        },
        payload={"opened_at": format_occurred_at(resolved_opened_at)},
    )

    return _transaction_to_record(row)


async def close_transaction(
    session: Any,
    transaction_id: str,
    status: TransactionStatus,
    *,
    final_outcome: str | None = None,
    actor: dict[str, str] | None = None,
    closed_at: datetime | None = None,
) -> TransactionRecord:
    """Transition an open transaction to a terminal status and emit `TRANSACTION_CLOSED`."""
    if status not in _CLOSED_TRANSACTION_STATUSES:
        raise ValueError(
            f"status must be one of {sorted(_CLOSED_TRANSACTION_STATUSES)}, got '{status}'"
        )

    res = await _maybe_await(
        session.execute(
            select(TransactionModel)
            .where(TransactionModel.transaction_id == transaction_id)
            .execution_options(populate_existing=True)
        )
    )
    row = res.scalar_one_or_none()
    if row is None:
        raise TransactionNotFoundError(transaction_id)

    if row.status != "OPEN":
        if row.status == status and row.final_outcome == final_outcome:
            return _transaction_to_record(row)
        raise TransactionConflictError(
            "TRANSACTION_ALREADY_CLOSED",
            f"Transaction '{transaction_id}' is already closed with status '{row.status}'",
        )

    resolved_closed_at = normalize_occurred_at(closed_at)
    row.status = status
    row.final_outcome = final_outcome
    row.closed_at = resolved_closed_at
    await _maybe_await(session.flush())

    await events.emit(
        session,
        transaction_id=row.transaction_id,
        event_type="TRANSACTION_CLOSED",
        producer="evidence",
        actor=dict(actor) if actor is not None else {"type": "SERVICE", "id": "evidence"},
        refs={"mandate_id": row.mandate_id},
        payload={"status": status, "final_outcome": final_outcome},
    )

    return _transaction_to_record(row)


async def chain(
    session: Any,
    transaction_id: str,
    *,
    event_type: str | None = None,
    seq_range: tuple[int, int] | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> list[LedgerEventEnvelope]:
    """Retrieve hydrated `LedgerEventEnvelope` records for a transaction ordered by `seq ASC`."""
    if offset < 0:
        raise ValueError("offset must be non-negative")
    if limit is not None and limit < 0:
        raise ValueError("limit must be non-negative")
    if seq_range is not None and seq_range[0] > seq_range[1]:
        raise ValueError("seq_range start must be <= end")

    stmt = (
        select(LedgerEventModel)
        .where(LedgerEventModel.transaction_id == transaction_id)
        .order_by(LedgerEventModel.seq.asc())
        .execution_options(populate_existing=True)
    )
    if event_type is not None:
        stmt = stmt.where(LedgerEventModel.event_type == event_type)
    if seq_range is not None:
        stmt = stmt.where(
            LedgerEventModel.seq >= seq_range[0],
            LedgerEventModel.seq <= seq_range[1],
        )
    if offset > 0:
        stmt = stmt.offset(offset)
    if limit is not None:
        stmt = stmt.limit(limit)

    res = await _maybe_await(session.execute(stmt))
    rows = list(res.scalars().all())
    if not rows:
        return []

    payload_hashes = {row.payload_hash for row in rows}
    payload_res = await _maybe_await(
        session.execute(
            select(LedgerPayloadModel)
            .where(LedgerPayloadModel.payload_hash.in_(payload_hashes))
            .execution_options(populate_existing=True)
        )
    )
    payload_by_hash = {p.payload_hash: p for p in payload_res.scalars().all()}

    envelopes: list[LedgerEventEnvelope] = []
    for row in rows:
        payload_row = payload_by_hash.get(row.payload_hash)
        if payload_row is None:
            raise LedgerIntegrityError(
                "LEDGER_PAYLOAD_MISMATCH",
                f"Referenced payload '{row.payload_hash}' missing for seq={row.seq}",
            )
        envelopes.append(
            LedgerEventEnvelope(
                event_id=row.event_id,
                seq=int(row.seq),
                transaction_id=row.transaction_id,
                event_type=row.event_type,
                schema_version=int(row.schema_version),
                producer=row.producer,
                actor=dict(row.actor),
                refs=dict(row.refs),
                payload=dict(payload_row.payload),
                payload_hash=row.payload_hash,
                prev_hash=row.prev_hash,
                event_hash=row.event_hash,
                signer_key_id=row.signer_key_id,
                signature=row.signature,
                occurred_at=ensure_tz(row.occurred_at) or row.occurred_at,
            )
        )
    return envelopes


async def snapshot(
    session: Any,
    *,
    transaction_id: str,
    kind: str,
    obj: dict[str, Any],
    snapshot_id: str | None = None,
    created_at: datetime | None = None,
) -> SnapshotRecord:
    """Persist an immutable frozen input snapshot with canonical JCS SHA-256 digest."""
    if not transaction_id or not transaction_id.strip():
        raise ValueError("transaction_id must be a non-empty string")
    if not kind or not kind.strip():
        raise ValueError("kind must be a non-empty string")
    if not isinstance(obj, dict):
        raise ValueError("obj must be a JSON-serializable dict")
    if snapshot_id is not None and not snapshot_id.strip():
        raise ValueError("snapshot_id must be a non-empty string when provided")

    content_digest = hashing.digest(obj)
    frozen_body = copy.deepcopy(obj)

    if snapshot_id is not None:
        existing_res = await _maybe_await(
            session.execute(
                select(SnapshotModel)
                .where(SnapshotModel.snapshot_id == snapshot_id)
                .execution_options(populate_existing=True)
            )
        )
        existing = existing_res.scalar_one_or_none()
        if existing is not None:
            if (
                existing.transaction_id == transaction_id
                and existing.kind == kind
                and existing.digest == content_digest
            ):
                actual = hashing.digest(existing.body)
                if actual != existing.digest:
                    raise SnapshotIntegrityError(
                        snapshot_id=existing.snapshot_id,
                        expected=existing.digest,
                        actual=actual,
                    )
                return _snapshot_to_record(existing)
            raise TransactionConflictError(
                "SNAPSHOT_CONFLICT",
                f"Snapshot '{snapshot_id}' already exists with different content or metadata",
            )

    dup_res = await _maybe_await(
        session.execute(
            select(SnapshotModel)
            .where(
                SnapshotModel.transaction_id == transaction_id,
                SnapshotModel.kind == kind,
                SnapshotModel.digest == content_digest,
            )
            .order_by(SnapshotModel.created_at.asc())
            .limit(1)
            .execution_options(populate_existing=True)
        )
    )
    existing_dup = dup_res.scalar_one_or_none()
    if existing_dup is not None:
        actual = hashing.digest(existing_dup.body)
        if actual != existing_dup.digest:
            raise SnapshotIntegrityError(
                snapshot_id=existing_dup.snapshot_id,
                expected=existing_dup.digest,
                actual=actual,
            )
        return _snapshot_to_record(existing_dup)

    resolved_snapshot_id = snapshot_id or f"snap_{ULID()}"
    resolved_created_at = normalize_occurred_at(created_at)

    row = SnapshotModel(
        snapshot_id=resolved_snapshot_id,
        transaction_id=transaction_id,
        kind=kind,
        digest=content_digest,
        body=frozen_body,
        created_at=resolved_created_at,
    )
    session.add(row)
    await _maybe_await(session.flush())

    return _snapshot_to_record(row)


async def load_snapshot(
    session: Any,
    snapshot_id: str,
) -> SnapshotRecord:
    """Load an immutable snapshot and fail closed if missing or digest verification fails."""
    if not snapshot_id or not snapshot_id.strip():
        raise ValueError("snapshot_id must be a non-empty string")

    res = await _maybe_await(
        session.execute(
            select(SnapshotModel)
            .where(SnapshotModel.snapshot_id == snapshot_id)
            .execution_options(populate_existing=True)
        )
    )
    row = res.scalar_one_or_none()
    if row is None:
        raise SnapshotNotFoundError(snapshot_id)

    actual_digest = hashing.digest(row.body)
    if actual_digest != row.digest:
        raise SnapshotIntegrityError(
            snapshot_id=row.snapshot_id,
            expected=row.digest,
            actual=actual_digest,
        )

    return _snapshot_to_record(row)
