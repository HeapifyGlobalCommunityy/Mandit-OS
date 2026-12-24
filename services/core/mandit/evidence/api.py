"""FastAPI HTTP routes for Team 5 (Evidence Ledger & Experience).

Implements docs/modules/05-evidence-and-experience.md §6 and docs/REFERENCE.md §9.5:
- POST /v1/transactions (AGENT or SERVICE)
- GET  /v1/transactions (USER owner, auditor, or SERVICE)
- GET  /v1/transactions/{transaction_id} (USER owner, auditor, or SERVICE)
- POST /internal/v1/evidence/events (SERVICE only)
- GET  /v1/evidence/{transaction_id} (USER owner, auditor, or SERVICE)
- GET  /v1/evidence/{transaction_id}/verify (USER owner, auditor, or SERVICE)
- POST /v1/evidence/{transaction_id}/replay (USER owner, auditor, or SERVICE)
- GET  /v1/evidence/{transaction_id}/explanation (USER owner, auditor, or SERVICE)
- GET  /v1/evidence/{transaction_id}/bundle (USER owner, auditor, or SERVICE)
- GET  /v1/ledger/verify (USER auditor or SERVICE)
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, cast

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, exists, func, or_, select
from ulid import ULID

from mandit.common import events
from mandit.common.events import EventValidationError
from mandit.evidence.explain import explain
from mandit.evidence.keys import (
    export_public_key_map_b64,
    load_component_public_keys_from_env,
)
from mandit.evidence.models import (
    LedgerEventModel,
    LedgerPayloadModel,
    SnapshotModel,
    TransactionModel,
    ensure_tz,
)
from mandit.evidence.replay import DecisionNotFoundError, PolicyVersionUnavailableError, replay
from mandit.evidence.schemas import (
    ChainStatus,
    ChainVerification,
    Explanation,
    LedgerEventEnvelope,
    ReplayResult,
    TransactionRecord,
    TransactionStatus,
)
from mandit.evidence.service import (
    EvidenceError,
    LedgerConfigurationError,
    LedgerService,
    SnapshotIntegrityError,
    SnapshotNotFoundError,
    TransactionNotFoundError,
    _maybe_await,
    chain,
    load_snapshot,
    open_transaction,
)
from mandit.identity.schemas import AgentContext

logger = logging.getLogger(__name__)

router = APIRouter(tags=["evidence"])

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

_ERROR_STATUS: dict[str, int] = {
    "VALIDATION_ERROR": 400,
    "EVENT_TYPE_UNKNOWN": 400,
    "EVENT_PAYLOAD_INVALID": 400,
    "UNAUTHENTICATED": 401,
    "FORBIDDEN": 403,
    "TRANSACTION_NOT_FOUND": 404,
    "DECISION_NOT_FOUND": 404,
    "SNAPSHOT_NOT_FOUND": 404,
    "TRANSACTION_CONFLICT": 409,
    "TRANSACTION_ALREADY_CLOSED": 409,
    "SNAPSHOT_CONFLICT": 409,
    "SNAPSHOT_DIGEST_MISMATCH": 409,
    "LEDGER_PAYLOAD_MISMATCH": 409,
    "POLICY_VERSION_UNAVAILABLE": 422,
    "DEPENDENCY_UNAVAILABLE": 503,
}

_FORBIDDEN_RESPONSE_KEYS: frozenset[str] = frozenset(
    {
        "rationale_untrusted",
        "summary",
        "token_jws",
        "jws",
        "private_key",
        "signing_key",
        "secret",
        "password",
        "authorization",
        "raw_body",
        "visible_text",
    }
)

_SENSITIVE_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Bearer\s+[A-Za-z0-9._-]+", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


@dataclass(frozen=True)
class EvidenceCaller:
    """Authenticated caller principal supplied by app auth middleware/dependencies."""

    kind: Literal["USER", "AGENT", "SERVICE"]
    id: str
    is_auditor: bool = False
    scopes: frozenset[str] = frozenset()
    operator_id: str = "op_system"
    key_id: str = "akey_default"
    key_thumbprint: str = "sha256:" + "0" * 64
    credential_id: str = "kya_default"


class _EvidenceApiError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        status_code: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.status_code = status_code or _ERROR_STATUS.get(code, 400)
        self.details = details or {}
        super().__init__(message)


# --- Request / Response Pydantic v2 Models ---


class OpenTransactionRequest(BaseModel):
    """Request body for `POST /v1/transactions`."""

    model_config = ConfigDict(extra="forbid")

    mandate_id: str = Field(min_length=1, max_length=128)
    user_id: str = Field(min_length=1, max_length=128)
    agent_id: str | None = Field(default=None, min_length=1, max_length=128)
    transaction_id: str | None = Field(default=None, min_length=1, max_length=128)


class TransactionSummary(BaseModel):
    """Enriched transaction summary returned by `/v1/transactions*` and `/v1/evidence/{id}`."""

    model_config = ConfigDict(frozen=True)

    transaction_id: str
    mandate_id: str
    agent_id: str
    user_id: str
    merchant_id: str | None = None
    status: TransactionStatus
    final_outcome: str | None = None
    amount_minor: int | None = None
    currency: str | None = None
    opened_at: datetime
    closed_at: datetime | None = None
    event_count: int = 0
    chain_status: ChainStatus | None = None


class TransactionListResponse(BaseModel):
    """Paginated response for `GET /v1/transactions`."""

    model_config = ConfigDict(frozen=True)

    items: list[TransactionSummary]
    next_cursor: str | None = None


class InternalEventRequest(BaseModel):
    """Request body for `POST /internal/v1/evidence/events`."""

    model_config = ConfigDict(extra="forbid")

    transaction_id: str | None = Field(default=None, max_length=128)
    event_type: str = Field(min_length=1, max_length=128)
    schema_version: int = Field(default=1, ge=1)
    producer: str = Field(min_length=1, max_length=128)
    actor: dict[str, str]
    refs: dict[str, str] = Field(default_factory=dict)
    payload: dict[str, Any] = Field(default_factory=dict)
    event_id: str | None = Field(default=None, min_length=1, max_length=128)
    occurred_at: datetime | None = None


class InternalEventResponse(BaseModel):
    """Response for `POST /internal/v1/evidence/events`."""

    model_config = ConfigDict(frozen=True)

    event_id: str
    seq: int
    event_hash: str


class SnapshotMetadata(BaseModel):
    """Snapshot summary item returned by `GET /v1/evidence/{transaction_id}`."""

    model_config = ConfigDict(frozen=True)

    snapshot_id: str
    kind: str
    digest: str
    created_at: datetime


class TransactionEvidenceResponse(BaseModel):
    """Full transaction timeline response for `GET /v1/evidence/{transaction_id}`."""

    model_config = ConfigDict(frozen=True)

    transaction: TransactionSummary | None = None
    events: list[LedgerEventEnvelope]
    snapshots: list[SnapshotMetadata]


class ReplayRequest(BaseModel):
    """Optional request body for `POST /v1/evidence/{transaction_id}/replay`."""

    model_config = ConfigDict(extra="forbid")

    decision_id: str | None = Field(default=None, min_length=1, max_length=128)


class BundleSnapshot(BaseModel):
    """Verified full snapshot included in an exportable evidence bundle."""

    model_config = ConfigDict(frozen=True)

    snapshot_id: str
    transaction_id: str
    kind: str
    digest: str
    body: dict[str, Any]
    created_at: datetime


class EvidenceBundleResponse(BaseModel):
    """Exportable self-verifiable JSON bundle for `GET /v1/evidence/{transaction_id}/bundle`."""

    model_config = ConfigDict(frozen=True)

    bundle_version: str = "1.0"
    transaction: TransactionSummary | None = None
    events: list[LedgerEventEnvelope]
    snapshots: list[BundleSnapshot]
    explanation: Explanation
    verification: ChainVerification
    public_keys: dict[str, dict[str, str]]


# --- Dependency Providers (Overridden by App / Tests) ---


def get_caller() -> EvidenceCaller | None:
    """Return authenticated caller principal; default denies fail-closed (401)."""
    return None


def get_db_session() -> Any:
    """Return active SQLAlchemy session/AsyncSession; default fails closed (503)."""
    return None


def get_ledger_service() -> LedgerService | None:
    """Return configured LedgerService; default fails closed (503)."""
    return None


CallerDep = Annotated[EvidenceCaller | None, Depends(get_caller)]
SessionDep = Annotated[Any, Depends(get_db_session)]
LedgerDep = Annotated[LedgerService | None, Depends(get_ledger_service)]


# --- Helpers ---


def _request_id(request: Request) -> str:
    supplied = request.headers.get("x-request-id", "")
    if _REQUEST_ID_RE.fullmatch(supplied):
        return supplied
    return f"req_{ULID()}"


def _rfc3339(value: Any) -> Any:
    if isinstance(value, datetime):
        dt = value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
        # Preserve sub-millisecond precision so exported ledger events hash identically.
        spec = "microseconds" if dt.microsecond % 1000 != 0 else "milliseconds"
        return dt.isoformat(timespec=spec).replace("+00:00", "Z")
    return value


def _serialize_json(obj: Any) -> Any:
    if isinstance(obj, BaseModel):
        return _serialize_json(obj.model_dump())
    if isinstance(obj, datetime):
        return _rfc3339(obj)
    if isinstance(obj, dict):
        return {k: _serialize_json(v) for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [_serialize_json(v) for v in obj]
    return obj


def _error_response(
    request_id: str,
    status_code: int,
    code: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "request_id": request_id,
                "details": details or {},
            }
        },
        headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
    )


def _ok_response(request_id: str, payload: Any, *, status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=_serialize_json(payload),
        headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
    )


def _require_caller(caller: EvidenceCaller | None) -> EvidenceCaller:
    if caller is None or not caller.id or caller.kind not in {"USER", "AGENT", "SERVICE"}:
        raise _EvidenceApiError("UNAUTHENTICATED", "Authentication required")
    return caller


def _require_session(session: Any) -> Any:
    if session is None:
        raise _EvidenceApiError("DEPENDENCY_UNAVAILABLE", "Database session is unavailable")
    return session


def _require_ledger_service(service: LedgerService | None) -> LedgerService:
    if service is None:
        raise _EvidenceApiError("DEPENDENCY_UNAVAILABLE", "Evidence ledger service is unavailable")
    return service


def _is_privileged_reader(caller: EvidenceCaller) -> bool:
    return caller.kind == "SERVICE" or (caller.kind == "USER" and caller.is_auditor)


def _require_user_or_service_reader(caller: EvidenceCaller) -> None:
    if caller.kind not in {"USER", "SERVICE"}:
        raise _EvidenceApiError("FORBIDDEN", "Caller role is not permitted for this resource")


def _enforce_txn_read_access(
    caller: EvidenceCaller,
    *,
    txn_row: TransactionModel | None,
    chain_events: list[LedgerEventEnvelope],
) -> None:
    _require_user_or_service_reader(caller)
    if _is_privileged_reader(caller):
        return

    owner_id: str | None = txn_row.user_id if txn_row is not None else None
    if owner_id is None:
        for ev in chain_events:
            uid = ev.refs.get("user_id")
            if isinstance(uid, str) and uid:
                owner_id = uid
                break

    if owner_id is None or owner_id != caller.id:
        raise _EvidenceApiError("FORBIDDEN", "Caller is not authorized to access this transaction")


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, str):
        out = value
        for pat in _SENSITIVE_VALUE_PATTERNS:
            out = pat.sub("[REDACTED]", out)
        return out
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in _FORBIDDEN_RESPONSE_KEYS:
                continue
            sanitized[key_str] = _sanitize_value(v)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def _sanitize_envelope(ev: LedgerEventEnvelope) -> LedgerEventEnvelope:
    return LedgerEventEnvelope(
        event_id=ev.event_id,
        seq=ev.seq,
        transaction_id=ev.transaction_id,
        event_type=ev.event_type,
        schema_version=ev.schema_version,
        producer=ev.producer,
        actor=dict(ev.actor),
        refs=dict(ev.refs),
        payload=cast(dict[str, Any], _sanitize_value(ev.payload)),
        payload_hash=ev.payload_hash,
        prev_hash=ev.prev_hash,
        event_hash=ev.event_hash,
        signer_key_id=ev.signer_key_id,
        signature=ev.signature,
        occurred_at=ev.occurred_at,
    )


async def _load_transaction_row(session: Any, transaction_id: str) -> TransactionModel | None:
    res = await _maybe_await(
        session.execute(
            select(TransactionModel)
            .where(TransactionModel.transaction_id == transaction_id)
            .execution_options(populate_existing=True)
        )
    )
    return cast(TransactionModel | None, res.scalar_one_or_none())


async def _enrich_summaries(
    session: Any,
    rows: list[TransactionModel],
    *,
    ledger_service: LedgerService | None = None,
    precomputed_chain_status: Mapping[str, ChainStatus] | None = None,
) -> dict[str, TransactionSummary]:
    if not rows:
        return {}

    txn_ids = [r.transaction_id for r in rows]
    ev_res = await _maybe_await(
        session.execute(
            select(LedgerEventModel)
            .where(LedgerEventModel.transaction_id.in_(txn_ids))
            .order_by(LedgerEventModel.seq.asc())
            .execution_options(populate_existing=True)
        )
    )
    ev_rows = list(ev_res.scalars().all())
    payload_hashes = {
        e.payload_hash
        for e in ev_rows
        if e.event_type in {"CHECKOUT_SNAPSHOT", "PAYMENT_CREATED", "TOKEN_ISSUED"}
    }
    payload_by_hash: dict[str, dict[str, Any]] = {}
    if payload_hashes:
        p_res = await _maybe_await(
            session.execute(
                select(LedgerPayloadModel)
                .where(LedgerPayloadModel.payload_hash.in_(payload_hashes))
                .execution_options(populate_existing=True)
            )
        )
        payload_by_hash = {p.payload_hash: dict(p.payload) for p in p_res.scalars().all()}

    events_by_txn: dict[str, list[LedgerEventModel]] = {tid: [] for tid in txn_ids}
    for e in ev_rows:
        if e.transaction_id in events_by_txn:
            events_by_txn[e.transaction_id].append(e)

    prefix_failures: list[Any] | None = None
    if ledger_service is not None and precomputed_chain_status is None and ev_rows:
        max_seq = max(int(e.seq) for e in ev_rows)
        prefix_ver = await ledger_service.verify_prefix_cached(session, target_seq=max_seq)
        prefix_failures = prefix_ver.failures

    summaries: dict[str, TransactionSummary] = {}
    for row in rows:
        tid = row.transaction_id
        txn_events = events_by_txn.get(tid, [])
        merchant_id: str | None = None
        amount_minor: int | None = None
        currency: str | None = None

        for ev in txn_events:
            if merchant_id is None and isinstance(ev.refs.get("merchant_id"), str):
                merchant_id = ev.refs["merchant_id"]
            if ev.event_type in {"CHECKOUT_SNAPSHOT", "PAYMENT_CREATED", "TOKEN_ISSUED"}:
                pl = payload_by_hash.get(ev.payload_hash, {})
                if merchant_id is None and isinstance(pl.get("merchant_id"), str):
                    merchant_id = pl["merchant_id"]
                raw_amt = pl.get("total_minor") if "total_minor" in pl else pl.get("amount_minor")
                if (
                    amount_minor is None
                    and isinstance(raw_amt, int)
                    and not isinstance(raw_amt, bool)
                ):
                    amount_minor = raw_amt
                if currency is None and isinstance(pl.get("currency"), str):
                    currency = pl["currency"]

        computed_chain_status: ChainStatus | None = None
        if precomputed_chain_status is not None and tid in precomputed_chain_status:
            computed_chain_status = precomputed_chain_status[tid]
        elif ledger_service is not None:
            if not txn_events:
                computed_chain_status = "VERIFIED"
            else:
                txn_last_seq = max(int(e.seq) for e in txn_events)
                tampered = bool(
                    prefix_failures
                    and any(1 <= int(f.seq) <= txn_last_seq for f in prefix_failures)
                )
                computed_chain_status = "TAMPERED" if tampered else "VERIFIED"

        summaries[tid] = TransactionSummary(
            transaction_id=row.transaction_id,
            mandate_id=row.mandate_id,
            agent_id=row.agent_id,
            user_id=row.user_id,
            merchant_id=merchant_id,
            status=cast(TransactionStatus, row.status),
            final_outcome=row.final_outcome,
            amount_minor=amount_minor,
            currency=currency,
            opened_at=ensure_tz(row.opened_at) or row.opened_at,
            closed_at=ensure_tz(row.closed_at) if row.closed_at is not None else None,
            event_count=len(txn_events),
            chain_status=computed_chain_status,
        )
    return summaries


async def _safe_rollback(session: Any) -> None:
    """Roll back active transaction cleanly without masking the triggering error."""
    if session is not None and hasattr(session, "rollback"):
        try:
            await _maybe_await(session.rollback())
        except Exception:
            logger.debug("Ignoring rollback error during exception mapping", exc_info=True)


async def _emit_verification_event(
    session: Any,
    *,
    scope: Literal["transaction", "global"],
    transaction_id: str | None,
    caller: EvidenceCaller,
    verification: ChainVerification,
) -> None:
    actor = {"type": caller.kind, "id": caller.id}
    if verification.status == "VERIFIED":
        await events.emit(
            session,
            transaction_id=transaction_id,
            event_type="LEDGER_VERIFIED",
            producer="evidence",
            actor=actor,
            refs={},
            payload={
                "scope": scope,
                "first_seq": verification.first_seq,
                "last_seq": verification.last_seq,
                "checked_events": verification.checked_events,
            },
        )
    else:
        await events.emit(
            session,
            transaction_id=transaction_id,
            event_type="LEDGER_TAMPER_DETECTED",
            producer="evidence",
            actor=actor,
            refs={},
            payload={
                "scope": scope,
                "failures": [
                    {"seq": max(1, int(f.seq)), "code": f.code} for f in verification.failures
                ],
            },
        )


def _map_exception(request_id: str, exc: Exception) -> JSONResponse:
    if isinstance(exc, _EvidenceApiError):
        return _error_response(request_id, exc.status_code, exc.code, exc.message, exc.details)
    if isinstance(exc, EventValidationError):
        return _error_response(
            request_id,
            _ERROR_STATUS.get(exc.code, 400),
            exc.code,
            exc.message,
            {"errors": exc.details},
        )
    if isinstance(exc, PolicyVersionUnavailableError):
        return _error_response(
            request_id,
            422,
            exc.code,
            str(exc),
            {"policy_version": exc.policy_version},
        )
    if isinstance(
        exc,
        TransactionNotFoundError | DecisionNotFoundError | SnapshotNotFoundError,
    ):
        return _error_response(request_id, 404, exc.code, str(exc))
    if isinstance(exc, EvidenceError):
        return _error_response(
            request_id,
            _ERROR_STATUS.get(exc.code, 409),
            exc.code,
            str(exc),
        )
    if isinstance(exc, LedgerConfigurationError):
        return _error_response(request_id, 503, "DEPENDENCY_UNAVAILABLE", str(exc))
    if isinstance(exc, ValueError):
        return _error_response(request_id, 400, "VALIDATION_ERROR", str(exc))

    logger.exception("Unhandled error in evidence API (request_id=%s)", request_id, exc_info=exc)
    return _error_response(request_id, 500, "INTERNAL_ERROR", "Internal evidence service error")


# --- Endpoints ---


@router.post("/v1/transactions", status_code=201, response_model=TransactionRecord)
async def open_transaction_endpoint(
    req: OpenTransactionRequest,
    request: Request,
    caller: CallerDep,
    session: SessionDep,
) -> JSONResponse:
    """Open a new transaction correlation root under an active mandate."""
    request_id = _request_id(request)
    try:
        who = _require_caller(caller)
        sess = _require_session(session)
        if who.kind not in {"AGENT", "SERVICE"}:
            raise _EvidenceApiError(
                "FORBIDDEN", "Only AGENT or SERVICE callers may open transactions"
            )

        if who.kind == "AGENT":
            if req.agent_id is not None and req.agent_id != who.id:
                raise _EvidenceApiError("FORBIDDEN", "agent_id does not match authenticated agent")
            agent_id = who.id
        else:
            if not req.agent_id:
                raise _EvidenceApiError(
                    "VALIDATION_ERROR", "agent_id is required when called by a SERVICE principal"
                )
            agent_id = req.agent_id

        agent_ctx = AgentContext(
            agent_id=agent_id,
            operator_id=who.operator_id,
            key_id=who.key_id,
            key_thumbprint=who.key_thumbprint,
            scopes=who.scopes,
            credential_id=who.credential_id,
            verified_at=datetime.now(UTC),
        )
        record = await open_transaction(
            sess,
            req.mandate_id,
            agent_ctx,
            user_id=req.user_id,
            transaction_id=req.transaction_id,
        )
        await _maybe_await(sess.commit())
        return _ok_response(request_id, record, status_code=201)
    except Exception as exc:
        await _safe_rollback(session)
        return _map_exception(request_id, exc)


@router.get("/v1/transactions", response_model=TransactionListResponse)
async def list_transactions_endpoint(
    request: Request,
    caller: CallerDep,
    session: SessionDep,
    ledger_service: LedgerDep,
    status: TransactionStatus | None = None,
    outcome: str | None = None,
    merchant_id: str | None = None,
    from_ts: datetime | None = Query(default=None, alias="from"),
    to_ts: datetime | None = Query(default=None, alias="to"),
    cursor: str | None = None,
    limit: int = Query(default=50, ge=1, le=100),
) -> JSONResponse:
    """List transactions owned by the user (or all for auditor/SERVICE) with DB pagination."""
    request_id = _request_id(request)
    try:
        who = _require_caller(caller)
        sess = _require_session(session)
        _require_user_or_service_reader(who)

        if from_ts is not None and to_ts is not None and from_ts > to_ts:
            raise _EvidenceApiError(
                "VALIDATION_ERROR", "'from' timestamp must be <= 'to' timestamp"
            )

        stmt = (
            select(TransactionModel)
            .order_by(TransactionModel.opened_at.desc(), TransactionModel.transaction_id.desc())
            .execution_options(populate_existing=True)
        )
        if not _is_privileged_reader(who):
            stmt = stmt.where(TransactionModel.user_id == who.id)
        if status is not None:
            stmt = stmt.where(TransactionModel.status == status)
        if outcome is not None:
            stmt = stmt.where(TransactionModel.final_outcome == outcome)
        if from_ts is not None:
            stmt = stmt.where(TransactionModel.opened_at >= ensure_tz(from_ts))
        if to_ts is not None:
            stmt = stmt.where(TransactionModel.opened_at <= ensure_tz(to_ts))
        if merchant_id is not None:
            merchant_match = exists(
                select(LedgerEventModel.seq)
                .outerjoin(
                    LedgerPayloadModel,
                    LedgerPayloadModel.payload_hash == LedgerEventModel.payload_hash,
                )
                .where(
                    LedgerEventModel.transaction_id == TransactionModel.transaction_id,
                    or_(
                        LedgerEventModel.refs["merchant_id"].as_string() == merchant_id,
                        and_(
                            LedgerEventModel.event_type.in_(
                                ("CHECKOUT_SNAPSHOT", "PAYMENT_CREATED", "TOKEN_ISSUED")
                            ),
                            LedgerPayloadModel.payload["merchant_id"].as_string() == merchant_id,
                        ),
                    ),
                )
            )
            stmt = stmt.where(merchant_match)

        if cursor is not None:
            cursor_stmt = select(
                TransactionModel.transaction_id,
                TransactionModel.opened_at,
            ).where(TransactionModel.transaction_id == cursor)
            if not _is_privileged_reader(who):
                cursor_stmt = cursor_stmt.where(TransactionModel.user_id == who.id)
            cursor_row = (await _maybe_await(sess.execute(cursor_stmt))).first()
            if cursor_row is None:
                raise _EvidenceApiError("VALIDATION_ERROR", f"Unknown cursor '{cursor}'")
            cursor_opened = ensure_tz(cursor_row[1]) or cursor_row[1]
            cursor_id = str(cursor_row[0])
            stmt = stmt.where(
                or_(
                    TransactionModel.opened_at < cursor_opened,
                    and_(
                        TransactionModel.opened_at == cursor_opened,
                        TransactionModel.transaction_id < cursor_id,
                    ),
                )
            )

        rows = list((await _maybe_await(sess.execute(stmt.limit(limit + 1)))).scalars().all())
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        summaries_map = await _enrich_summaries(
            sess,
            page_rows,
            ledger_service=ledger_service,
        )
        page = [summaries_map[r.transaction_id] for r in page_rows]
        next_cursor = page_rows[-1].transaction_id if has_more and page_rows else None
        return _ok_response(
            request_id, TransactionListResponse(items=page, next_cursor=next_cursor)
        )
    except Exception as exc:
        return _map_exception(request_id, exc)


@router.get("/v1/transactions/{transaction_id}", response_model=TransactionSummary)
async def get_transaction_endpoint(
    transaction_id: str,
    request: Request,
    caller: CallerDep,
    session: SessionDep,
    ledger_service: LedgerDep,
) -> JSONResponse:
    """Return enriched summary for a single transaction."""
    request_id = _request_id(request)
    try:
        who = _require_caller(caller)
        sess = _require_session(session)
        row = await _load_transaction_row(sess, transaction_id)
        if row is None:
            raise TransactionNotFoundError(transaction_id)
        _enforce_txn_read_access(who, txn_row=row, chain_events=[])
        summary = (await _enrich_summaries(sess, [row], ledger_service=ledger_service))[
            row.transaction_id
        ]
        return _ok_response(request_id, summary)
    except Exception as exc:
        return _map_exception(request_id, exc)


@router.post(
    "/internal/v1/evidence/events",
    status_code=201,
    response_model=InternalEventResponse,
)
async def internal_append_event_endpoint(
    req: InternalEventRequest,
    request: Request,
    caller: CallerDep,
    session: SessionDep,
    ledger_service: LedgerDep,
) -> JSONResponse:
    """Append a schema-validated event directly to the ledger (SERVICE auth only)."""
    request_id = _request_id(request)
    try:
        who = _require_caller(caller)
        if who.kind != "SERVICE":
            raise _EvidenceApiError("FORBIDDEN", "Internal event endpoint requires SERVICE caller")
        sess = _require_session(session)
        svc = _require_ledger_service(ledger_service)

        events._validate_envelope_inputs(
            transaction_id=req.transaction_id,
            event_type=req.event_type,
            producer=req.producer,
            actor=req.actor,
            refs=req.refs,
            payload=req.payload,
            schema_version=req.schema_version,
        )

        env = await svc.append_event(
            sess,
            event_id=req.event_id,
            transaction_id=req.transaction_id,
            event_type=req.event_type,
            schema_version=req.schema_version,
            producer=req.producer,
            actor=req.actor,
            refs=req.refs,
            payload=req.payload,
            occurred_at=req.occurred_at,
        )
        await _maybe_await(sess.commit())
        return _ok_response(
            request_id,
            InternalEventResponse(event_id=env.event_id, seq=env.seq, event_hash=env.event_hash),
            status_code=201,
        )
    except Exception as exc:
        await _safe_rollback(session)
        return _map_exception(request_id, exc)


@router.get("/v1/ledger/verify", response_model=ChainVerification)
async def verify_global_ledger_endpoint(
    request: Request,
    caller: CallerDep,
    session: SessionDep,
    ledger_service: LedgerDep,
    from_seq: int | None = Query(default=None, ge=1),
    to_seq: int | None = Query(default=None, ge=1),
) -> JSONResponse:
    """Verify the entire global ledger chain or an explicit sequence range (auditor/SERVICE)."""
    request_id = _request_id(request)
    try:
        who = _require_caller(caller)
        if not _is_privileged_reader(who):
            raise _EvidenceApiError("FORBIDDEN", "Global verification requires auditor or SERVICE")
        sess = _require_session(session)
        svc = _require_ledger_service(ledger_service)

        seq_range: tuple[int, int] | None = None
        if (from_seq is None) != (to_seq is None):
            raise _EvidenceApiError(
                "VALIDATION_ERROR", "Both 'from_seq' and 'to_seq' must be provided together"
            )
        if from_seq is not None and to_seq is not None:
            if from_seq > to_seq:
                raise _EvidenceApiError("VALIDATION_ERROR", "'from_seq' must be <= 'to_seq'")
            seq_range = (from_seq, to_seq)

        result = await svc.verify(sess, seq_range=seq_range)
        await _emit_verification_event(
            sess,
            scope="global",
            transaction_id=None,
            caller=who,
            verification=result,
        )
        await _maybe_await(sess.commit())
        return _ok_response(request_id, result)
    except Exception as exc:
        await _safe_rollback(session)
        return _map_exception(request_id, exc)


@router.get("/v1/evidence/{transaction_id}", response_model=TransactionEvidenceResponse)
async def get_transaction_evidence_endpoint(
    transaction_id: str,
    request: Request,
    caller: CallerDep,
    session: SessionDep,
    ledger_service: LedgerDep,
    event_type: str | None = None,
    from_seq: int | None = Query(default=None, ge=1),
    to_seq: int | None = Query(default=None, ge=1),
    offset: int = Query(default=0, ge=0),
    limit: int | None = Query(default=None, ge=1, le=500),
) -> JSONResponse:
    """Return ordered event chain and snapshot metadata for a transaction."""
    request_id = _request_id(request)
    try:
        who = _require_caller(caller)
        sess = _require_session(session)
        if (from_seq is None) != (to_seq is None):
            raise _EvidenceApiError(
                "VALIDATION_ERROR", "Both 'from_seq' and 'to_seq' must be provided together"
            )
        seq_range = (from_seq, to_seq) if from_seq is not None and to_seq is not None else None
        if seq_range is not None and seq_range[0] > seq_range[1]:
            raise _EvidenceApiError("VALIDATION_ERROR", "'from_seq' must be <= 'to_seq'")

        txn_row = await _load_transaction_row(sess, transaction_id)
        all_events = await chain(sess, transaction_id)
        if txn_row is None and not all_events:
            raise TransactionNotFoundError(transaction_id)

        _enforce_txn_read_access(who, txn_row=txn_row, chain_events=all_events)

        filtered = (
            await chain(
                sess,
                transaction_id,
                event_type=event_type,
                seq_range=seq_range,
                offset=offset,
                limit=limit,
            )
            if (event_type is not None or seq_range is not None or offset > 0 or limit is not None)
            else all_events
        )
        sanitized_events = [_sanitize_envelope(ev) for ev in filtered]

        snap_res = await _maybe_await(
            sess.execute(
                select(SnapshotModel)
                .where(SnapshotModel.transaction_id == transaction_id)
                .order_by(SnapshotModel.created_at.asc(), SnapshotModel.snapshot_id.asc())
                .execution_options(populate_existing=True)
            )
        )
        snapshots = [
            SnapshotMetadata(
                snapshot_id=s.snapshot_id,
                kind=s.kind,
                digest=s.digest,
                created_at=ensure_tz(s.created_at) or s.created_at,
            )
            for s in snap_res.scalars().all()
        ]

        summary = (
            (await _enrich_summaries(sess, [txn_row], ledger_service=ledger_service))[
                txn_row.transaction_id
            ]
            if txn_row
            else None
        )
        return _ok_response(
            request_id,
            TransactionEvidenceResponse(
                transaction=summary,
                events=sanitized_events,
                snapshots=snapshots,
            ),
        )
    except Exception as exc:
        return _map_exception(request_id, exc)


@router.get("/v1/evidence/{transaction_id}/verify", response_model=ChainVerification)
async def verify_transaction_endpoint(
    transaction_id: str,
    request: Request,
    caller: CallerDep,
    session: SessionDep,
    ledger_service: LedgerDep,
) -> JSONResponse:
    """Verify global provenance and signatures for a transaction."""
    request_id = _request_id(request)
    try:
        who = _require_caller(caller)
        sess = _require_session(session)
        svc = _require_ledger_service(ledger_service)

        txn_row = await _load_transaction_row(sess, transaction_id)
        cnt = int(
            (
                await _maybe_await(
                    sess.execute(
                        select(func.count())
                        .select_from(LedgerEventModel)
                        .where(LedgerEventModel.transaction_id == transaction_id)
                    )
                )
            ).scalar_one()
        )
        if txn_row is None and cnt == 0:
            raise TransactionNotFoundError(transaction_id)

        chain_evs = [] if txn_row is not None else await chain(sess, transaction_id)
        _enforce_txn_read_access(who, txn_row=txn_row, chain_events=chain_evs)

        result = await svc.verify(sess, transaction_id=transaction_id)
        await _emit_verification_event(
            sess,
            scope="transaction",
            transaction_id=transaction_id,
            caller=who,
            verification=result,
        )
        await _maybe_await(sess.commit())
        return _ok_response(request_id, result)
    except Exception as exc:
        await _safe_rollback(session)
        return _map_exception(request_id, exc)


@router.post("/v1/evidence/{transaction_id}/replay", response_model=ReplayResult)
async def replay_transaction_endpoint(
    transaction_id: str,
    request: Request,
    caller: CallerDep,
    session: SessionDep,
    ledger_service: LedgerDep,
    req: ReplayRequest | None = None,
) -> JSONResponse:
    """Deterministically replay stored policy decision(s) for a transaction."""
    request_id = _request_id(request)
    try:
        who = _require_caller(caller)
        sess = _require_session(session)

        txn_row = await _load_transaction_row(sess, transaction_id)
        chain_evs = await chain(sess, transaction_id)
        if txn_row is None and not chain_evs:
            raise TransactionNotFoundError(transaction_id)

        _enforce_txn_read_access(who, txn_row=txn_row, chain_events=chain_evs)

        decision_id = req.decision_id if req is not None else None
        actor = {"type": who.kind, "id": who.id}
        if ledger_service is not None:
            result = await ledger_service.replay(
                sess, transaction_id, decision_id=decision_id, actor=actor
            )
        else:
            result = await replay(sess, transaction_id, decision_id=decision_id, actor=actor)
        await _maybe_await(sess.commit())
        return _ok_response(request_id, result)
    except Exception as exc:
        await _safe_rollback(session)
        return _map_exception(request_id, exc)


@router.get("/v1/evidence/{transaction_id}/explanation", response_model=Explanation)
async def explain_transaction_endpoint(
    transaction_id: str,
    request: Request,
    caller: CallerDep,
    session: SessionDep,
    ledger_service: LedgerDep,
) -> JSONResponse:
    """Generate a deterministic, template-driven, redacted explanation for a transaction."""
    request_id = _request_id(request)
    try:
        who = _require_caller(caller)
        sess = _require_session(session)

        txn_row = await _load_transaction_row(sess, transaction_id)
        chain_evs = await chain(sess, transaction_id)
        if txn_row is None and not chain_evs:
            raise TransactionNotFoundError(transaction_id)

        _enforce_txn_read_access(who, txn_row=txn_row, chain_events=chain_evs)

        actor = {"type": who.kind, "id": who.id}
        if ledger_service is not None:
            explanation = await ledger_service.explain(sess, transaction_id, actor=actor)
        else:
            explanation = await explain(sess, transaction_id, actor=actor)
        await _maybe_await(sess.commit())
        return _ok_response(request_id, explanation)
    except Exception as exc:
        await _safe_rollback(session)
        return _map_exception(request_id, exc)


@router.get("/v1/evidence/{transaction_id}/bundle", response_model=EvidenceBundleResponse)
async def export_bundle_endpoint(
    transaction_id: str,
    request: Request,
    caller: CallerDep,
    session: SessionDep,
    ledger_service: LedgerDep,
) -> JSONResponse:
    """Export an offline-verifiable JSON evidence bundle for a transaction."""
    request_id = _request_id(request)
    try:
        who = _require_caller(caller)
        sess = _require_session(session)
        svc = _require_ledger_service(ledger_service)

        txn_row = await _load_transaction_row(sess, transaction_id)
        chain_evs = await chain(sess, transaction_id)
        if txn_row is None and not chain_evs:
            raise TransactionNotFoundError(transaction_id)

        _enforce_txn_read_access(who, txn_row=txn_row, chain_events=chain_evs)

        snap_id_res = await _maybe_await(
            sess.execute(
                select(SnapshotModel.snapshot_id)
                .where(SnapshotModel.transaction_id == transaction_id)
                .order_by(SnapshotModel.created_at.asc(), SnapshotModel.snapshot_id.asc())
            )
        )
        verified_snapshots: list[BundleSnapshot] = []
        verified_by_id: dict[str, BundleSnapshot] = {}
        for (sid,) in snap_id_res.all():
            snap_rec = await load_snapshot(sess, str(sid))
            b_snap = BundleSnapshot(
                snapshot_id=snap_rec.snapshot_id,
                transaction_id=snap_rec.transaction_id,
                kind=snap_rec.kind,
                digest=snap_rec.digest,
                body=cast(dict[str, Any], _sanitize_value(snap_rec.body)),
                created_at=snap_rec.created_at,
            )
            verified_snapshots.append(b_snap)
            verified_by_id[b_snap.snapshot_id] = b_snap

        # Fail closed if any ledger event references a missing or inconsistent snapshot.
        for ev in chain_evs:
            if ev.event_type == "DECISION_MADE":
                ref_sid = ev.payload.get("inputs_snapshot_id")
                ref_hash = ev.payload.get("inputs_hash")
                if not isinstance(ref_sid, str) or ref_sid not in verified_by_id:
                    raise SnapshotNotFoundError(str(ref_sid or "missing_inputs_snapshot_id"))
                if (
                    isinstance(ref_hash, str)
                    and ref_hash
                    and verified_by_id[ref_sid].digest != ref_hash
                ):
                    raise SnapshotIntegrityError(
                        snapshot_id=ref_sid,
                        expected=ref_hash,
                        actual=verified_by_id[ref_sid].digest,
                    )
            elif ev.event_type in {"CHECKOUT_SNAPSHOT", "VERIFICATION_COMPLETED"}:
                ref_sid = ev.payload.get("snapshot_id")
                if isinstance(ref_sid, str) and ref_sid and ref_sid not in verified_by_id:
                    raise SnapshotNotFoundError(ref_sid)

        explanation = await explain(sess, transaction_id, emit_event=False)
        verification = await svc.verify(sess, transaction_id=transaction_id)
        summary = (
            (
                await _enrich_summaries(
                    sess,
                    [txn_row],
                    precomputed_chain_status={transaction_id: verification.status},
                )
            )[txn_row.transaction_id]
            if txn_row
            else None
        )

        bundle_public_keys = svc.export_bundle_public_keys_b64()
        env_component_keys = load_component_public_keys_from_env()
        for component, key_map in env_component_keys.items():
            if component not in bundle_public_keys and key_map:
                bundle_public_keys[component] = export_public_key_map_b64(key_map)

        bundle = EvidenceBundleResponse(
            bundle_version="1.0",
            transaction=summary,
            events=[_sanitize_envelope(ev) for ev in chain_evs],
            snapshots=verified_snapshots,
            explanation=explanation,
            verification=verification,
            public_keys=bundle_public_keys,
        )
        return _ok_response(request_id, bundle)
    except Exception as exc:
        await _safe_rollback(session)
        return _map_exception(request_id, exc)
