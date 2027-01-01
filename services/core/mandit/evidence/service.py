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
import hashlib
import inspect
import os
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, cast

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from ulid import ULID

from mandit.common import events, hashing
from mandit.common.crypto import (
    Ed25519Signer,
    b64url_decode,
    b64url_encode,
)
from mandit.evidence.keys import (
    ALLOWED_BUNDLE_KEY_COMPONENTS,
    export_public_key_map_b64,
    load_component_public_keys_from_env,
    load_ledger_public_keys_from_env,
    load_ledger_signer_from_env,
)
from mandit.evidence.keys import (
    LEDGER_KEY_ID_ENV as LEDGER_KEY_ID_ENV,
)
from mandit.evidence.keys import (
    LEDGER_PUBLIC_KEY_ENV as LEDGER_PUBLIC_KEY_ENV,
)
from mandit.evidence.keys import (
    LEDGER_PUBLIC_KEYS_ENV as LEDGER_PUBLIC_KEYS_ENV,
)
from mandit.evidence.keys import (
    LEDGER_SIGNING_KEY_ENV as LEDGER_SIGNING_KEY_ENV,
)
from mandit.evidence.keys import (
    MANDIT_LEDGER_KEY_ID as MANDIT_LEDGER_KEY_ID,
)
from mandit.evidence.keys import (
    LedgerConfigurationError as LedgerConfigurationError,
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
LEDGER_ADVISORY_LOCK_ID = 505_001

KeyResolver = (
    Mapping[str, ed25519.Ed25519PublicKey] | Callable[[str], ed25519.Ed25519PublicKey | None]
)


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

    effective_payload = dict(payload)
    if (
        event_type == "TRANSACTION_CLOSED"
        and transaction_id is not None
        and "event_hashes" not in effective_payload
    ):
        prior_res = await _maybe_await(
            session.execute(
                select(LedgerEventModel.event_hash)
                .where(LedgerEventModel.transaction_id == transaction_id)
                .order_by(LedgerEventModel.seq.asc())
            )
        )
        effective_payload["event_hashes"] = [str(row[0]) for row in prior_res.all()]

    payload_hash = hashing.digest(effective_payload)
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

    await _insert_payload_idempotent(session, dialect, payload_hash, effective_payload)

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
        payload=effective_payload,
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


@dataclass(frozen=True)
class _VerifiedPrefixState:
    verified_seq: int
    verified_event_hash: str
    seq1_hash: str
    key_fingerprint: str


def _resolve_session_ledger_id(session: Any) -> str:
    """Identify the backing database engine/dialect so distinct stores never share cache."""
    if hasattr(session, "get_bind"):
        try:
            bind = session.get_bind()
            return f"sync:{id(getattr(bind, 'engine', bind))}"
        except Exception:
            pass
    if hasattr(session, "bind"):
        bind = session.bind
        if bind is not None:
            return f"async:{id(getattr(bind, 'engine', bind))}"
    return f"session:{id(session)}"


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

        self._verify_cache_lock = threading.Lock()
        self._verified_progress: dict[str, _VerifiedPrefixState] = {}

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

    def _trusted_keys_fingerprint(self) -> str | None:
        if not isinstance(self._trusted_keys, Mapping):
            return None
        exported = export_public_key_map_b64(self._trusted_keys)
        parts = [f"{kid}:{exported[kid]}" for kid in sorted(exported)]
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()

    def invalidate_verification_cache(self) -> None:
        """Clear all cached verified prefix checkpoints."""
        with self._verify_cache_lock:
            self._verified_progress.clear()

    def get_verified_progress(self, session: Any) -> int:
        """Return highest cached verified sequence number for `session`'s ledger, or 0."""
        ledger_id = _resolve_session_ledger_id(session)
        with self._verify_cache_lock:
            state = self._verified_progress.get(ledger_id)
            return state.verified_seq if state is not None else 0

    async def verify_prefix_cached(
        self,
        session: Any,
        *,
        target_seq: int,
    ) -> ChainVerification:
        """Verify ledger prefix `1..target_seq` incrementally using cached progress.

        - Verifies only newly appended events (`cached_seq..target_seq`) when the cached
          key fingerprint and anchor hashes (`seq=1`, `seq=cached_seq`, row count) hold.
        - Rebuilds from `seq=1` if anchors change, cache is invalidated, or key resolver is dynamic.
        - Never caches tampered results or reports unverified data as verified.
        """
        if target_seq < 1:
            return ChainVerification(
                transaction_id=None,
                status="VERIFIED",
                checked_events=0,
                first_seq=None,
                last_seq=None,
                failures=[],
            )

        ledger_id = _resolve_session_ledger_id(session)
        key_fp = self._trusted_keys_fingerprint()

        with self._verify_cache_lock:
            cached = self._verified_progress.get(ledger_id)

        if cached is not None and key_fp is not None and cached.key_fingerprint == key_fp:
            anchor_stmt = (
                select(LedgerEventModel.seq, LedgerEventModel.event_hash)
                .where(LedgerEventModel.seq.in_((1, cached.verified_seq)))
                .execution_options(populate_existing=True)
            )
            anchor_rows = (await _maybe_await(session.execute(anchor_stmt))).all()
            anchors = {int(r[0]): str(r[1]) for r in anchor_rows}

            cnt_stmt = (
                select(func.count())
                .select_from(LedgerEventModel)
                .where(LedgerEventModel.seq <= cached.verified_seq)
            )
            prefix_count = int((await _maybe_await(session.execute(cnt_stmt))).scalar_one())

            anchors_valid = (
                anchors.get(1) == cached.seq1_hash
                and anchors.get(cached.verified_seq) == cached.verified_event_hash
                and prefix_count == cached.verified_seq
            )
            if anchors_valid:
                if target_seq <= cached.verified_seq:
                    return ChainVerification(
                        transaction_id=None,
                        status="VERIFIED",
                        checked_events=0,
                        first_seq=1,
                        last_seq=target_seq,
                        failures=[],
                    )

                delta_ver = await self.verify(
                    session,
                    seq_range=(cached.verified_seq, target_seq),
                )
                if delta_ver.status != "VERIFIED":
                    return delta_ver

                new_tail_res = await _maybe_await(
                    session.execute(
                        select(LedgerEventModel.event_hash)
                        .where(LedgerEventModel.seq == target_seq)
                        .limit(1)
                        .execution_options(populate_existing=True)
                    )
                )
                new_tail_row = new_tail_res.first()
                if new_tail_row is not None and delta_ver.checked_events == (
                    target_seq - cached.verified_seq + 1
                ):
                    with self._verify_cache_lock:
                        cur = self._verified_progress.get(ledger_id)
                        if (
                            cur is not None
                            and cur.seq1_hash == cached.seq1_hash
                            and cur.key_fingerprint == key_fp
                            and target_seq > cur.verified_seq
                        ):
                            self._verified_progress[ledger_id] = _VerifiedPrefixState(
                                verified_seq=target_seq,
                                verified_event_hash=str(new_tail_row[0]),
                                seq1_hash=cached.seq1_hash,
                                key_fingerprint=key_fp,
                            )
                return delta_ver

            with self._verify_cache_lock:
                self._verified_progress.pop(ledger_id, None)

        full_ver = await self.verify(session, seq_range=(1, target_seq))
        if full_ver.status != "VERIFIED":
            with self._verify_cache_lock:
                self._verified_progress.pop(ledger_id, None)
            return full_ver

        if key_fp is not None and full_ver.checked_events == target_seq:
            bounds_stmt = (
                select(LedgerEventModel.seq, LedgerEventModel.event_hash)
                .where(LedgerEventModel.seq.in_((1, target_seq)))
                .execution_options(populate_existing=True)
            )
            bounds = {
                int(r[0]): str(r[1])
                for r in (await _maybe_await(session.execute(bounds_stmt))).all()
            }
            seq1_h = bounds.get(1)
            tail_h = bounds.get(target_seq)
            if seq1_h is not None and tail_h is not None:
                with self._verify_cache_lock:
                    cur = self._verified_progress.get(ledger_id)
                    if (
                        cur is None
                        or cur.seq1_hash != seq1_h
                        or cur.key_fingerprint != key_fp
                        or target_seq > cur.verified_seq
                    ):
                        self._verified_progress[ledger_id] = _VerifiedPrefixState(
                            verified_seq=target_seq,
                            verified_event_hash=tail_h,
                            seq1_hash=seq1_h,
                            key_fingerprint=key_fp,
                        )
        return full_ver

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
        return export_public_key_map_b64(self._trusted_keys)

    def export_bundle_public_keys_b64(self) -> dict[str, dict[str, str]]:
        """Export available public verification keys for ledger and auxiliary components."""
        bundle_keys: dict[str, dict[str, str]] = {"ledger": self.export_public_keys_b64()}
        for component in sorted(ALLOWED_BUNDLE_KEY_COMPONENTS):
            key_map = self._component_public_keys.get(component)
            if not key_map:
                continue
            bundle_keys[component] = export_public_key_map_b64(key_map)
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
