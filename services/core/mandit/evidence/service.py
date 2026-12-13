"""Core hash-chain append and verification service for the Evidence Ledger (Team 5).

Implements PR #1 (Gate G1):
- Canonical JCS + SHA-256 event hashing and Ed25519 signing/verification
- Append-only ledger writes serialized via PostgreSQL pg_advisory_xact_lock
- Global and transaction/range chain verification detecting all 5 tamper codes
"""

import inspect
import uuid
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from mandit.common import hashing
from mandit.common.crypto import Ed25519Signer, b64url_decode, b64url_encode
from mandit.evidence.models import LedgerEventModel, LedgerPayloadModel, ensure_tz
from mandit.evidence.schemas import (
    ChainFailure,
    ChainStatus,
    ChainVerification,
    LedgerEventEnvelope,
)

GENESIS = "sha256:" + "0" * 64
MANDIT_LEDGER_KEY_ID = "mandit-ledger-2026-11"
LEDGER_ADVISORY_LOCK_ID = 505_001

_DEFAULT_SIGNER = Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID)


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
    active_signer = signer or _DEFAULT_SIGNER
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


def _check_window_sequence_and_links(
    window_by_seq: dict[int, LedgerEventModel],
    first_seq: int,
    last_seq: int,
) -> list[ChainFailure]:
    """Verify continuity and boundary links for a filtered global chain slice."""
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


def _check_event_integrity(
    row: LedgerEventModel,
    payload_row: LedgerPayloadModel | None,
    signer: Ed25519Signer | ed25519.Ed25519PublicKey,
) -> list[ChainFailure]:
    """Verify payload digest, event_hash recomputation, and Ed25519 signature."""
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

    if not verify_event_signature(signer, row.event_hash, row.signature):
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
    signer: Ed25519Signer | ed25519.Ed25519PublicKey | None = None,
) -> ChainVerification:
    """Verify ledger chain continuity, hashes, payloads, and signatures."""
    active_signer: Ed25519Signer | ed25519.Ed25519PublicKey = signer or _DEFAULT_SIGNER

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
    is_global = transaction_id is None and seq_range is None

    if is_global:
        window_rows = target_rows
        failures = _check_global_sequence_and_links(window_rows)
        rows_to_check = window_rows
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
        failures = _check_window_sequence_and_links(window_by_seq, first_seq, last_seq)
        rows_to_check = [r for r in window_rows if first_seq <= r.seq <= last_seq]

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
            _check_event_integrity(row, payload_by_hash.get(row.payload_hash), active_signer)
        )

    status: ChainStatus = "VERIFIED" if not failures else "TAMPERED"
    return ChainVerification(
        transaction_id=transaction_id,
        status=status,
        checked_events=len(target_rows),
        first_seq=first_seq,
        last_seq=last_seq,
        failures=failures,
    )
