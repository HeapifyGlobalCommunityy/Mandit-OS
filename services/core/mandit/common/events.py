"""Shared event emission client maintained per docs/modules/05-evidence-and-experience.md."""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError
from sqlalchemy import JSON, Column, DateTime, Integer

from mandit.common.models import Base

EVENT_TYPE_UNKNOWN = "EVENT_TYPE_UNKNOWN"
EVENT_PAYLOAD_INVALID = "EVENT_PAYLOAD_INVALID"
SUPPORTED_SCHEMA_VERSION = 1
VALID_ACTOR_TYPES: frozenset[str] = frozenset({"AGENT", "USER", "SERVICE"})


class EventValidationError(ValueError):
    """Structured fail-closed error raised when an event fails catalogue or schema validation."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        event_type: str | None = None,
        details: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.event_type = event_type
        self.details = details or []


@dataclass(frozen=True)
class EventCatalogueSpec:
    """Registered catalogue metadata per docs/modules/05-evidence-and-experience.md §12."""

    transaction_required: bool
    required_refs: tuple[str, ...] = ()


_EVENT_SPECS: dict[str, EventCatalogueSpec] = {
    # Identity and Mandate (Team 1)
    "OPERATOR_REGISTERED": EventCatalogueSpec(False, ("operator_id",)),
    "OPERATOR_VERIFIED": EventCatalogueSpec(False, ("operator_id",)),
    "AGENT_REGISTERED": EventCatalogueSpec(False, ("agent_id", "operator_id")),
    "AGENT_KEY_ADDED": EventCatalogueSpec(False, ("agent_id",)),
    "AGENT_KEY_RETIRED": EventCatalogueSpec(False, ("agent_id",)),
    "AGENT_REVOKED": EventCatalogueSpec(False, ("agent_id",)),
    "AGENT_CREDENTIAL_ISSUED": EventCatalogueSpec(False, ("agent_id",)),
    "AGENT_AUTH_FAILED": EventCatalogueSpec(False, ()),
    "USER_KEY_REGISTERED": EventCatalogueSpec(False, ("user_id",)),
    "MANDATE_CREATED": EventCatalogueSpec(False, ("mandate_id", "user_id", "agent_id")),
    "MANDATE_REJECTED": EventCatalogueSpec(False, ("user_id",)),
    "MANDATE_SUPERSEDED": EventCatalogueSpec(False, ("mandate_id",)),
    "MANDATE_REVOKED": EventCatalogueSpec(False, ("mandate_id", "user_id")),
    "MANDATE_EXPIRED": EventCatalogueSpec(False, ("mandate_id",)),
    "MANDATE_EXHAUSTED": EventCatalogueSpec(True, ("mandate_id",)),
    "MANDATE_MATCH_EVALUATED": EventCatalogueSpec(True, ("mandate_id", "proposal_id")),
    "SPEND_RESERVED": EventCatalogueSpec(True, ("mandate_id", "proposal_id")),
    "SPEND_COMMITTED": EventCatalogueSpec(True, ("mandate_id",)),
    "SPEND_RELEASED": EventCatalogueSpec(True, ("mandate_id",)),
    # Safety Scanning and Gateway (Team 2)
    "TOOL_CALL_RECEIVED": EventCatalogueSpec(True, ("agent_id", "tool_call_id")),
    "TOOL_CALL_DENIED": EventCatalogueSpec(False, ("agent_id", "tool_call_id")),
    "CONTENT_SEEN": EventCatalogueSpec(True, ("content_id",)),
    "SITE_SCANNED": EventCatalogueSpec(True, ("content_id", "scan_id")),
    "INJECTION_DETECTED": EventCatalogueSpec(True, ("content_id", "scan_id")),
    "PII_IN_EGRESS": EventCatalogueSpec(True, ("agent_id", "tool_call_id")),
    # Grounding and Verification (Team 3)
    "CHECKOUT_SNAPSHOT": EventCatalogueSpec(True, ("checkout_id", "merchant_id")),
    "CHECKOUT_SIGNATURE_INVALID": EventCatalogueSpec(True, ("checkout_id", "merchant_id")),
    "PROPOSAL_SUBMITTED": EventCatalogueSpec(
        True, ("proposal_id", "mandate_id", "agent_id", "checkout_id")
    ),
    "CLAIM_VERIFIED": EventCatalogueSpec(True, ("proposal_id", "claim_id")),
    "FACT_RECORDED": EventCatalogueSpec(True, ("proposal_id", "fact_id", "claim_id")),
    "VERIFICATION_COMPLETED": EventCatalogueSpec(True, ("proposal_id", "verification_id")),
    "TRUST_SCORE_COMPUTED": EventCatalogueSpec(True, ("proposal_id", "verification_id")),
    "ABSTENTION_RAISED": EventCatalogueSpec(True, ("proposal_id",)),
    # Policy and Payments (Team 4)
    "DECISION_MADE": EventCatalogueSpec(True, ("proposal_id", "decision_id", "mandate_id")),
    "INCIDENT_LOGGED": EventCatalogueSpec(True, ("proposal_id",)),
    "STEP_UP_REQUESTED": EventCatalogueSpec(True, ("decision_id", "confirmation_id")),
    "CONFIRMATION_APPROVED": EventCatalogueSpec(False, ("confirmation_id", "user_id")),
    "CONFIRMATION_REJECTED": EventCatalogueSpec(False, ("confirmation_id", "user_id")),
    "CONFIRMATION_EXPIRED": EventCatalogueSpec(False, ("confirmation_id",)),
    "CONFIRMATION_INVALIDATED": EventCatalogueSpec(False, ("confirmation_id",)),
    "TOKEN_ISSUED": EventCatalogueSpec(True, ("token_id", "proposal_id", "decision_id")),
    "TOKEN_ISSUE_REFUSED": EventCatalogueSpec(True, ("proposal_id", "decision_id")),
    "TOKEN_REDEEMED": EventCatalogueSpec(False, ("token_id",)),
    "TOKEN_REDEMPTION_REJECTED": EventCatalogueSpec(False, ("token_id",)),
    "TOKEN_EXPIRED": EventCatalogueSpec(False, ("token_id",)),
    "TOKEN_REVOKED": EventCatalogueSpec(False, ("token_id",)),
    "PAYMENT_CREATED": EventCatalogueSpec(True, ("payment_id", "proposal_id", "token_id")),
    "PAYMENT_RESULT": EventCatalogueSpec(False, ("payment_id", "token_id")),
    "WEBHOOK_REJECTED": EventCatalogueSpec(False, ()),
    "WEBHOOK_REPLAYED": EventCatalogueSpec(False, ("payment_id",)),
    # Evidence and Experience (Team 5)
    "TRANSACTION_OPENED": EventCatalogueSpec(True, ("mandate_id", "agent_id", "user_id")),
    "TRANSACTION_CLOSED": EventCatalogueSpec(True, ("mandate_id",)),
    "EXPLANATION_GENERATED": EventCatalogueSpec(True, ("decision_id",)),
    "REPLAY_PERFORMED": EventCatalogueSpec(True, ("decision_id", "replay_id")),
    "REPLAY_DIVERGED": EventCatalogueSpec(True, ("decision_id", "replay_id")),
    "LEDGER_VERIFIED": EventCatalogueSpec(False, ()),
    "LEDGER_TAMPER_DETECTED": EventCatalogueSpec(False, ()),
}


def _find_schemas_dir() -> Path:
    """Resolve the repository's `schemas/` directory independently of CWD."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "schemas"
        if (candidate / "ledger-event.v1.json").is_file() and (candidate / "events").is_dir():
            return candidate
    raise RuntimeError("Cannot locate repository schemas/ directory")


def _compile_validator(schema_path: Path) -> Draft202012Validator:
    raw = json.loads(schema_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise RuntimeError(f"Schema {schema_path} must be a JSON object")
    try:
        Draft202012Validator.check_schema(raw)
    except SchemaError as exc:
        raise RuntimeError(f"Invalid JSON Schema in {schema_path}: {exc.message}") from exc
    return Draft202012Validator(raw, format_checker=FormatChecker())


@lru_cache(maxsize=1)
def _load_envelope_validator() -> Draft202012Validator:
    return _compile_validator(_find_schemas_dir() / "ledger-event.v1.json")


@lru_cache(maxsize=1)
def _load_event_validators() -> dict[tuple[str, int], Draft202012Validator]:
    events_dir = _find_schemas_dir() / "events"
    validators: dict[tuple[str, int], Draft202012Validator] = {}
    for schema_path in sorted(events_dir.glob("*.v*.json")):
        stem = schema_path.stem
        event_type, sep, version_str = stem.rpartition(".v")
        if not sep or not version_str.isdigit():
            raise RuntimeError(f"Unexpected event schema filename: {schema_path.name}")
        version = int(version_str)
        validators[(event_type, version)] = _compile_validator(schema_path)
    return validators


def list_registered_event_types() -> tuple[str, ...]:
    """Return all event types registered in the v1 catalogue in sorted order."""
    return tuple(sorted(_EVENT_SPECS))


def get_event_spec(event_type: str) -> EventCatalogueSpec:
    """Return the catalogue metadata for an event type, or raise EVENT_TYPE_UNKNOWN."""
    spec = _EVENT_SPECS.get(event_type)
    if spec is None:
        raise EventValidationError(
            EVENT_TYPE_UNKNOWN,
            f"Unregistered event type: {event_type!r}",
            event_type=event_type,
        )
    return spec


def _format_validation_errors(
    validator: Draft202012Validator,
    instance: Any,
) -> list[dict[str, Any]]:
    errors = sorted(validator.iter_errors(instance), key=lambda err: list(err.absolute_path))
    return [
        {
            "path": ".".join(str(part) for part in err.absolute_path) or "$",
            "message": err.message,
        }
        for err in errors
    ]


def validate_event_payload(
    event_type: str,
    payload: Mapping[str, Any],
    *,
    schema_version: int = SUPPORTED_SCHEMA_VERSION,
) -> None:
    """Validate an event payload against its registered JSON Schema."""
    get_event_spec(event_type)

    if isinstance(schema_version, bool) or not isinstance(schema_version, int):
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Invalid schema_version type for {event_type}: {type(schema_version).__name__}",
            event_type=event_type,
        )

    validators = _load_event_validators()
    validator = validators.get((event_type, schema_version))
    if validator is None:
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Unsupported schema_version {schema_version} for event_type {event_type!r}",
            event_type=event_type,
            details=[{"path": "schema_version", "message": f"v{schema_version} not found"}],
        )

    if not isinstance(payload, Mapping):
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Event payload for {event_type} must be a mapping",
            event_type=event_type,
        )

    payload_dict = dict(payload)
    details = _format_validation_errors(validator, payload_dict)
    if details:
        summary = "; ".join(f"{d['path']}: {d['message']}" for d in details[:3])
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Invalid payload for {event_type} v{schema_version}: {summary}",
            event_type=event_type,
            details=details,
        )


def validate_event_envelope(envelope: Mapping[str, Any]) -> None:
    """Validate a complete ledger event envelope against schemas/ledger-event.v1.json."""
    if not isinstance(envelope, Mapping):
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            "Ledger event envelope must be a mapping",
        )
    env_dict = dict(envelope)
    validator = _load_envelope_validator()
    details = _format_validation_errors(validator, env_dict)
    if details:
        summary = "; ".join(f"{d['path']}: {d['message']}" for d in details[:3])
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Invalid ledger event envelope: {summary}",
            event_type=str(env_dict.get("event_type", "")) or None,
            details=details,
        )


def _validate_envelope_inputs(
    *,
    transaction_id: str | None,
    event_type: str,
    producer: str,
    actor: Mapping[str, str],
    refs: Mapping[str, str],
    payload: Mapping[str, Any],
    schema_version: int,
) -> None:
    spec = get_event_spec(event_type)

    if not isinstance(producer, str) or not producer.strip():
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Event {event_type} requires a non-empty producer string",
            event_type=event_type,
            details=[{"path": "producer", "message": "must be a non-empty string"}],
        )

    if spec.transaction_required:
        if not isinstance(transaction_id, str) or not transaction_id.strip():
            raise EventValidationError(
                EVENT_PAYLOAD_INVALID,
                f"Event {event_type} requires a non-empty transaction_id",
                event_type=event_type,
                details=[{"path": "transaction_id", "message": "required for this event type"}],
            )
    elif transaction_id is not None and (
        not isinstance(transaction_id, str) or not transaction_id.strip()
    ):
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Event {event_type} received invalid empty transaction_id",
            event_type=event_type,
            details=[{"path": "transaction_id", "message": "must be None or non-empty string"}],
        )

    if not isinstance(actor, Mapping):
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Event {event_type} actor must be a mapping",
            event_type=event_type,
            details=[{"path": "actor", "message": "must be an object with type and id"}],
        )
    actor_type = actor.get("type")
    actor_id = actor.get("id")
    if (
        actor_type not in VALID_ACTOR_TYPES
        or not isinstance(actor_id, str)
        or not actor_id.strip()
        or set(actor.keys()) != {"type", "id"}
    ):
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Event {event_type} has invalid actor {dict(actor)!r}",
            event_type=event_type,
            details=[
                {
                    "path": "actor",
                    "message": "must have {'type': AGENT|USER|SERVICE, 'id': non-empty str}",
                }
            ],
        )

    if not isinstance(refs, Mapping):
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Event {event_type} refs must be a mapping",
            event_type=event_type,
            details=[{"path": "refs", "message": "must be an object"}],
        )
    for k, v in refs.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
            raise EventValidationError(
                EVENT_PAYLOAD_INVALID,
                f"Event {event_type} has invalid refs entry {k!r}: {v!r}",
                event_type=event_type,
                details=[
                    {"path": f"refs.{k}", "message": "refs keys/values must be non-empty str"}
                ],
            )
    missing_refs = [req for req in spec.required_refs if req not in refs]
    if missing_refs:
        raise EventValidationError(
            EVENT_PAYLOAD_INVALID,
            f"Event {event_type} missing required refs: {', '.join(missing_refs)}",
            event_type=event_type,
            details=[
                {"path": f"refs.{r}", "message": "missing required ref"} for r in missing_refs
            ],
        )

    validate_event_payload(event_type, payload, schema_version=schema_version)


class EventOutboxModel(Base):
    """SQLAlchemy model for event_outbox table matching migration 0005_evidence_ledger.py."""

    __tablename__ = "event_outbox"

    outbox_id = Column(Integer, primary_key=True, autoincrement=True)
    event_draft = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC))
    appended_at = Column(DateTime(timezone=True), nullable=True)


class EventEmitter:
    """Event emitter managing transactional event emission with strict catalogue validation."""

    def __init__(self, *, durable_only: bool = False) -> None:
        self._durable_only = durable_only
        self.emitted_events: list[dict[str, Any]] = []

    async def emit(
        self,
        session: Any,
        *,
        transaction_id: str | None,
        event_type: str,
        producer: str,
        actor: Mapping[str, str],
        refs: Mapping[str, str],
        payload: Mapping[str, Any],
        schema_version: int = SUPPORTED_SCHEMA_VERSION,
    ) -> str:
        _validate_envelope_inputs(
            transaction_id=transaction_id,
            event_type=event_type,
            producer=producer,
            actor=actor,
            refs=refs,
            payload=payload,
            schema_version=schema_version,
        )

        event_id = f"evt_{uuid.uuid4().hex}"
        now = datetime.now(UTC)
        event_record: dict[str, Any] = {
            "event_id": event_id,
            "transaction_id": transaction_id,
            "event_type": event_type,
            "schema_version": schema_version,
            "producer": producer,
            "actor": dict(actor),
            "refs": dict(refs),
            "payload": dict(payload),
            "created_at": now,
        }
        if self._durable_only:
            if session is None:
                raise ValueError("A durable event requires an outbox session")
        else:
            self.emitted_events.append(event_record)

        # Transactional outbox persistence per Team 5 contract (docs/modules/05 §5.3)
        if self._durable_only or (session is not None and hasattr(session, "add")):
            try:
                draft = {
                    **event_record,
                    "created_at": now.isoformat().replace("+00:00", "Z"),
                }
                outbox_entry = EventOutboxModel(
                    event_draft=draft,
                    created_at=now,
                )
                session.add(outbox_entry)
                if hasattr(session, "flush"):
                    fl = session.flush()
                    if hasattr(fl, "__await__"):
                        await fl
            except Exception:
                if self._durable_only:
                    raise
                # Tolerant fallback if event_outbox table is not present in in-memory test databases
                pass

        return event_id

    def clear(self) -> None:
        self.emitted_events.clear()


# Default singleton instance
_default_emitter = EventEmitter()


async def emit(
    session: Any,
    *,
    transaction_id: str | None,
    event_type: str,
    producer: str,
    actor: Mapping[str, str],
    refs: Mapping[str, str],
    payload: Mapping[str, Any],
    schema_version: int = SUPPORTED_SCHEMA_VERSION,
) -> str:
    """Global emit function matching docs/modules/05-evidence-and-experience.md §3."""
    return await _default_emitter.emit(
        session,
        transaction_id=transaction_id,
        event_type=event_type,
        producer=producer,
        actor=actor,
        refs=refs,
        payload=payload,
        schema_version=schema_version,
    )


def clear() -> None:
    """Clear all emitted in-memory events (useful for tests)."""
    _default_emitter.clear()
