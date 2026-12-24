"""Standalone offline verifier for Mandit OS exported evidence bundles.

Implements docs/modules/05-evidence-and-experience.md §6.7 without requiring access to the
Mandit OS backend, database, or network.

Security model:
- External trust anchor (`--trusted-keys`): Verifies Ed25519 event signatures strictly using
  externally supplied trusted public keys and authenticates embedded `bundle.public_keys`
  against `--trusted-keys`. Never trusts a public key merely because it appears in the bundle.
- Signed vs. unsigned separation:
  - Cryptographically authenticated evidence: `events` (JCS SHA-256 `payload_hash` and
    `event_hash`, Ed25519 signatures, `prev_hash` linkage, and `TRANSACTION_CLOSED`
    ordered `event_hashes` commitment) plus referenced `snapshots` (`digest == sha256(JCS(body))`).
  - Unsigned derived metadata: `transaction` summary, `explanation`, and server `verification`
    blocks are never signed and cannot elevate or fail cryptographic verification; discrepancies
    are surfaced strictly as `metadata_warnings`.

Usage:
    python tools/verify_bundle.py --trusted-keys trusted_keys.json path/to/bundle.json
    python tools/verify_bundle.py --trusted-keys trusted_keys.json --json path/to/bundle.json
    python tools/verify_bundle.py --trusted-keys trusted_keys.json --allow-legacy-uncommitted b.json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

GENESIS = "sha256:" + "0" * 64
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_REQUIRED_TOP_LEVEL_KEYS: tuple[str, ...] = (
    "bundle_version",
    "events",
    "snapshots",
    "public_keys",
)
_REQUIRED_EVENT_KEYS: tuple[str, ...] = (
    "event_id",
    "seq",
    "event_type",
    "schema_version",
    "producer",
    "actor",
    "refs",
    "payload",
    "payload_hash",
    "prev_hash",
    "event_hash",
    "signer_key_id",
    "signature",
    "occurred_at",
)
_REQUIRED_SNAPSHOT_KEYS: tuple[str, ...] = (
    "snapshot_id",
    "transaction_id",
    "kind",
    "digest",
    "body",
    "created_at",
)
_POST_CLOSURE_AUDIT_TYPES: frozenset[str] = frozenset(
    {
        "EXPLANATION_GENERATED",
        "REPLAY_PERFORMED",
        "REPLAY_DIVERGED",
        "LEDGER_VERIFIED",
        "LEDGER_TAMPER_DETECTED",
    }
)
_ALLOWED_KEY_COMPONENTS: frozenset[str] = frozenset({"ledger", "policy", "token", "kya"})


@dataclass(frozen=True)
class BundleVerificationErrorItem:
    """Single structural or cryptographic failure detected in an evidence bundle."""

    code: str
    message: str
    seq: int | None = None
    event_id: str | None = None
    snapshot_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.seq is not None:
            out["seq"] = self.seq
        if self.event_id is not None:
            out["event_id"] = self.event_id
        if self.snapshot_id is not None:
            out["snapshot_id"] = self.snapshot_id
        return out


@dataclass(frozen=True)
class BundleVerificationReport:
    """Structured result returned by `verify_bundle()`.

    `verified`, `status`, and `errors` cover strictly the cryptographically authenticated
    evidence (`events`, `snapshots`, `public_keys` vs `--trusted-keys`). Unsigned server-derived
    blocks (`transaction`, `explanation`, `verification`) populate only `metadata_warnings`.
    """

    verified: bool
    status: str
    bundle_version: str | None
    transaction_id: str | None
    checked_events: int
    checked_snapshots: int
    first_seq: int | None
    last_seq: int | None
    errors: list[BundleVerificationErrorItem] = field(default_factory=list)
    metadata_warnings: list[str] = field(default_factory=list)
    exit_code: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "status": self.status,
            "bundle_version": self.bundle_version,
            "transaction_id": self.transaction_id,
            "checked_events": self.checked_events,
            "checked_snapshots": self.checked_snapshots,
            "first_seq": self.first_seq,
            "last_seq": self.last_seq,
            "errors": [err.to_dict() for err in self.errors],
            "metadata_warnings": list(self.metadata_warnings),
        }


def jcs_canonicalize(obj: Any) -> bytes:
    """Canonicalize a JSON-serializable object per RFC 8785 (matching Mandit Core JCS)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_digest(obj: Any) -> str:
    """Compute canonical SHA-256 `sha256:<hex>` digest over JCS bytes."""
    return "sha256:" + hashlib.sha256(jcs_canonicalize(obj)).hexdigest()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    if not isinstance(data, str) or not data or not _B64URL_RE.fullmatch(data):
        raise ValueError("Invalid unpadded base64url value")
    pad = len(data) % 4
    if pad:
        data += "=" * (4 - pad)
    return base64.urlsafe_b64decode(data.encode("ascii"))


def _decode_fixed_b64url(value: Any, expected_size: int) -> bytes:
    expected_len = (expected_size * 8 + 5) // 6
    if not isinstance(value, str) or len(value) != expected_len or not _B64URL_RE.fullmatch(value):
        raise ValueError(f"Expected canonical {expected_len}-char base64url value")
    raw = _b64url_decode(value)
    if len(raw) != expected_size or _b64url_encode(raw) != value:
        raise ValueError("Non-canonical base64url encoding")
    return raw


def _format_occurred_at(raw_ts: str) -> str:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        raise ValueError("occurred_at must be a non-empty ISO-8601 string")
    parsed = datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    else:
        parsed = parsed.astimezone(UTC)
    return parsed.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _is_non_empty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _is_pos_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 1


def _pub_bytes(key: ed25519.Ed25519PublicKey) -> bytes:
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def parse_trusted_keys(raw: Any) -> dict[str, dict[str, ed25519.Ed25519PublicKey]]:
    """Parse external trusted verification keys configuration strictly.

    Accepts either:
    - Component-grouped mapping: `{"ledger": {"kid": "<b64url>"}, "policy": {...}, ...}`
    - Flat ledger key mapping: `{"kid": "<b64url>", ...}`
    """
    if not isinstance(raw, Mapping) or not raw:
        raise ValueError("Trusted keys configuration must be a non-empty JSON object")

    grouped: dict[str, dict[str, ed25519.Ed25519PublicKey]] = {}
    if all(isinstance(v, str) for v in raw.values()):
        grouped["ledger"] = {}
        for kid, encoded in raw.items():
            if not _is_non_empty_str(kid):
                raise ValueError("Trusted key_id must be a non-empty string")
            raw_pub = _decode_fixed_b64url(encoded, 32)
            grouped["ledger"][str(kid)] = ed25519.Ed25519PublicKey.from_public_bytes(raw_pub)
        return grouped

    for component, key_map in raw.items():
        if not isinstance(component, str) or component not in _ALLOWED_KEY_COMPONENTS:
            raise ValueError(f"Unsupported trusted key component: {component!r}")
        if not isinstance(key_map, Mapping):
            raise ValueError(f"Trusted keys for '{component}' must be a JSON object")
        parsed_map: dict[str, ed25519.Ed25519PublicKey] = {}
        for kid, encoded in key_map.items():
            if not _is_non_empty_str(kid) or not isinstance(encoded, str):
                raise ValueError(f"Invalid entry in trusted keys for '{component}'")
            raw_pub = _decode_fixed_b64url(encoded, 32)
            parsed_map[str(kid)] = ed25519.Ed25519PublicKey.from_public_bytes(raw_pub)
        if parsed_map:
            grouped[component] = parsed_map

    if not grouped.get("ledger"):
        raise ValueError("Trusted keys configuration must include at least one 'ledger' public key")
    return grouped


def load_trusted_keys_file(path_str: str) -> dict[str, dict[str, ed25519.Ed25519PublicKey]]:
    """Read and validate external trusted public keys JSON from `path_str`."""
    raw = json.loads(Path(path_str).read_text(encoding="utf-8"))
    return parse_trusted_keys(raw)


def _validate_and_authenticate_embedded_keys(
    embedded_raw: Any,
    trusted_keys: Mapping[str, Mapping[str, ed25519.Ed25519PublicKey]],
    errors: list[BundleVerificationErrorItem],
) -> None:
    """Verify embedded `bundle.public_keys` strictly against external `trusted_keys`.

    Rejects unknown key IDs, substituted keys, malformed keys, or empty `ledger` maps.
    """
    if not isinstance(embedded_raw, Mapping):
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_MALFORMED",
                message="'public_keys' must be a JSON object",
            )
        )
        return

    embedded_ledger = embedded_raw.get("ledger")
    if not isinstance(embedded_ledger, Mapping) or not embedded_ledger:
        errors.append(
            BundleVerificationErrorItem(
                code="UNTRUSTED_PUBLIC_KEY",
                message="Bundle missing embedded 'public_keys.ledger' entries",
            )
        )
        return

    for component, key_map in embedded_raw.items():
        if not isinstance(component, str) or not isinstance(key_map, Mapping):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"'public_keys.{component}' must map key_id strings to base64url keys",
                )
            )
            continue

        trusted_comp = trusted_keys.get(component)
        if trusted_comp is None:
            if key_map:
                errors.append(
                    BundleVerificationErrorItem(
                        code="UNTRUSTED_PUBLIC_KEY",
                        message=(f"Bundle contains '{component}' public keys not in trusted_keys"),
                    )
                )
            continue

        for kid, encoded in key_map.items():
            if not _is_non_empty_str(kid):
                errors.append(
                    BundleVerificationErrorItem(
                        code="BUNDLE_MALFORMED",
                        message=f"Invalid key_id in bundle public_keys.{component}",
                    )
                )
                continue
            try:
                raw_pub = _decode_fixed_b64url(encoded, 32)
                ed25519.Ed25519PublicKey.from_public_bytes(raw_pub)
            except Exception as exc:
                errors.append(
                    BundleVerificationErrorItem(
                        code="INVALID_PUBLIC_KEY",
                        message=f"Malformed embedded public key '{component}.{kid}': {exc}",
                    )
                )
                continue

            trusted_pub = trusted_comp.get(kid)
            if trusted_pub is None:
                errors.append(
                    BundleVerificationErrorItem(
                        code="UNTRUSTED_PUBLIC_KEY",
                        message=f"Embedded key '{component}.{kid}' is not in trusted_keys",
                    )
                )
            elif _pub_bytes(trusted_pub) != raw_pub:
                errors.append(
                    BundleVerificationErrorItem(
                        code="KEY_SUBSTITUTION",
                        message=(
                            f"Embedded key '{component}.{kid}' does not match "
                            "externally trusted public key"
                        ),
                    )
                )


def _resolve_signed_txn_id(events: Sequence[Any]) -> str | None:
    """Resolve transaction_id from signed event records (never from unsigned metadata)."""
    for ev in events:
        if isinstance(ev, Mapping) and _is_non_empty_str(ev.get("transaction_id")):
            return str(ev["transaction_id"])
    return None


def _collect_metadata_warnings(
    bundle: Mapping[str, Any],
    *,
    signed_txn_id: str | None,
    seen_event_ids: set[str],
    checked_events: int,
    first_seq: int | None,
    last_seq: int | None,
) -> list[str]:
    """Inspect unsigned derived blocks (`transaction`, `explanation`, `verification`).

    Produces informational `metadata_warnings` without altering cryptographic truth.
    """
    warnings: list[str] = []

    transaction = bundle.get("transaction")
    if isinstance(transaction, Mapping):
        if signed_txn_id is not None and transaction.get("transaction_id") != signed_txn_id:
            warnings.append(
                f"Unsigned transaction metadata id {transaction.get('transaction_id')!r} "
                f"disagrees with signed events {signed_txn_id!r}"
            )
        raw_ec = transaction.get("event_count")
        if isinstance(raw_ec, int) and not isinstance(raw_ec, bool) and raw_ec != checked_events:
            warnings.append(
                f"Unsigned transaction.event_count ({raw_ec}) != verified events ({checked_events})"
            )

    explanation = bundle.get("explanation")
    if isinstance(explanation, Mapping):
        if signed_txn_id is not None and explanation.get("transaction_id") != signed_txn_id:
            warnings.append(
                f"Unsigned explanation.transaction_id {explanation.get('transaction_id')!r} "
                f"disagrees with signed events {signed_txn_id!r}"
            )
        sources = explanation.get("sources")
        if isinstance(sources, list):
            for src in sources:
                if isinstance(src, Mapping) and _is_non_empty_str(src.get("event_id")):
                    ref_id = str(src["event_id"])
                    if ref_id not in seen_event_ids:
                        warnings.append(
                            f"Unsigned explanation source cites absent event_id '{ref_id}'"
                        )

    verification = bundle.get("verification")
    if isinstance(verification, Mapping):
        if verification.get("status") != "VERIFIED":
            warnings.append(
                f"Unsigned server verification.status reported {verification.get('status')!r}"
            )
        if first_seq is not None and last_seq is not None:
            v_first = verification.get("first_seq")
            v_last = verification.get("last_seq")
            if v_first != first_seq or v_last != last_seq:
                warnings.append(
                    f"Unsigned verification seq bounds ({v_first}, {v_last}) differ "
                    f"from verified events ({first_seq}, {last_seq})"
                )

    return warnings


def verify_bundle(
    bundle: Any,
    *,
    trusted_keys: Mapping[str, Mapping[str, ed25519.Ed25519PublicKey]],
    allow_legacy_uncommitted: bool = False,
) -> BundleVerificationReport:
    """Cryptographically verify an exported JSON evidence bundle using external `trusted_keys`.

    `trusted_keys` is mandatory: public keys embedded inside the bundle are authenticated
    against `trusted_keys`, and all event signatures are checked strictly against
    `trusted_keys["ledger"]`.
    """
    errors: list[BundleVerificationErrorItem] = []

    trusted_ledger = trusted_keys.get("ledger") if isinstance(trusted_keys, Mapping) else None
    if not trusted_ledger:
        errors.append(
            BundleVerificationErrorItem(
                code="MISSING_TRUSTED_KEYS",
                message="External 'trusted_keys.ledger' is required for offline verification",
            )
        )
        return BundleVerificationReport(
            verified=False,
            status="FAILED",
            bundle_version=None,
            transaction_id=None,
            checked_events=0,
            checked_snapshots=0,
            first_seq=None,
            last_seq=None,
            errors=errors,
            exit_code=2,
        )

    if not isinstance(bundle, Mapping):
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_MALFORMED",
                message="Evidence bundle root must be a JSON object",
            )
        )
        return BundleVerificationReport(
            verified=False,
            status="MALFORMED",
            bundle_version=None,
            transaction_id=None,
            checked_events=0,
            checked_snapshots=0,
            first_seq=None,
            last_seq=None,
            errors=errors,
            exit_code=2,
        )

    missing_top = [k for k in _REQUIRED_TOP_LEVEL_KEYS if k not in bundle]
    if missing_top:
        errors.append(
            BundleVerificationErrorItem(
                code="MISSING_REQUIRED_FIELD",
                message=f"Bundle missing required top-level field(s): {', '.join(missing_top)}",
            )
        )
        return BundleVerificationReport(
            verified=False,
            status="MALFORMED",
            bundle_version=(
                str(bundle.get("bundle_version")) if "bundle_version" in bundle else None
            ),
            transaction_id=None,
            checked_events=0,
            checked_snapshots=0,
            first_seq=None,
            last_seq=None,
            errors=errors,
            exit_code=2,
        )

    bundle_version = bundle.get("bundle_version")
    if bundle_version != "1.0":
        errors.append(
            BundleVerificationErrorItem(
                code="UNSUPPORTED_BUNDLE_VERSION",
                message=f"Unsupported bundle_version {bundle_version!r}; expected '1.0'",
            )
        )

    raw_events = bundle.get("events")
    raw_snapshots = bundle.get("snapshots")

    structural_error = False
    if not isinstance(raw_events, list):
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_MALFORMED", message="'events' must be a JSON array"
            )
        )
        structural_error = True
    if not isinstance(raw_snapshots, list):
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_MALFORMED", message="'snapshots' must be a JSON array"
            )
        )
        structural_error = True

    if structural_error:
        return BundleVerificationReport(
            verified=False,
            status="MALFORMED",
            bundle_version=str(bundle_version) if bundle_version is not None else None,
            transaction_id=None,
            checked_events=0,
            checked_snapshots=0,
            first_seq=None,
            last_seq=None,
            errors=errors,
            exit_code=2,
        )

    assert isinstance(raw_events, list)
    assert isinstance(raw_snapshots, list)

    signed_txn_id = _resolve_signed_txn_id(raw_events)
    _validate_and_authenticate_embedded_keys(bundle.get("public_keys"), trusted_keys, errors)

    # Validate and cryptographically verify snapshots first so event references can enforce them.
    verified_snapshots: dict[str, str] = {}
    checked_snapshots = 0
    for idx, snap in enumerate(raw_snapshots):
        if not isinstance(snap, Mapping):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"snapshots[{idx}] must be a JSON object",
                )
            )
            continue
        missing_snap = [k for k in _REQUIRED_SNAPSHOT_KEYS if k not in snap]
        if missing_snap:
            errors.append(
                BundleVerificationErrorItem(
                    code="MISSING_REQUIRED_FIELD",
                    message=(
                        f"snapshots[{idx}] missing required field(s): {', '.join(missing_snap)}"
                    ),
                    snapshot_id=str(snap.get("snapshot_id")) if "snapshot_id" in snap else None,
                )
            )
            continue

        sid = str(snap["snapshot_id"])
        snap_txn_id = snap.get("transaction_id")
        if signed_txn_id is not None and snap_txn_id != signed_txn_id:
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_INCONSISTENT",
                    message=(
                        f"Snapshot '{sid}' transaction_id {snap_txn_id!r} != {signed_txn_id!r}"
                    ),
                    snapshot_id=sid,
                )
            )
        body = snap.get("body")
        digest = snap.get("digest")
        if not isinstance(body, Mapping) or not isinstance(digest, str):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"Snapshot '{sid}' body must be object and digest must be string",
                    snapshot_id=sid,
                )
            )
            continue

        actual_digest = sha256_digest(body)
        checked_snapshots += 1
        if actual_digest != digest:
            errors.append(
                BundleVerificationErrorItem(
                    code="SNAPSHOT_DIGEST_MISMATCH",
                    message=(
                        f"Snapshot '{sid}' digest mismatch: expected {digest}, got {actual_digest}"
                    ),
                    snapshot_id=sid,
                )
            )
        else:
            verified_snapshots[sid] = digest

    # Verify events: structure, ordering, linkage, payload/event hashes, external-key signatures,
    # closure event_hashes commitment, and referenced snapshots.
    seen_event_ids: set[str] = set()
    valid_events: list[Mapping[str, Any]] = []
    prev_ev: Mapping[str, Any] | None = None
    first_seq: int | None = None
    last_seq: int | None = None
    checked_events = 0

    for idx, ev in enumerate(raw_events):
        if not isinstance(ev, Mapping):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"events[{idx}] must be a JSON object",
                )
            )
            continue

        missing_ev = [k for k in _REQUIRED_EVENT_KEYS if k not in ev]
        if missing_ev:
            errors.append(
                BundleVerificationErrorItem(
                    code="MISSING_REQUIRED_FIELD",
                    message=f"events[{idx}] missing required field(s): {', '.join(missing_ev)}",
                    seq=ev.get("seq") if _is_pos_int(ev.get("seq")) else None,
                    event_id=str(ev["event_id"]) if _is_non_empty_str(ev.get("event_id")) else None,
                )
            )
            continue

        ev_id = ev["event_id"]
        seq = ev["seq"]
        if not _is_non_empty_str(ev_id) or not _is_pos_int(seq):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"events[{idx}] has invalid event_id or seq",
                )
            )
            continue

        if first_seq is None:
            first_seq = seq
        last_seq = seq
        checked_events += 1
        valid_events.append(ev)

        if ev_id in seen_event_ids:
            errors.append(
                BundleVerificationErrorItem(
                    code="DUPLICATE_EVENT_ID",
                    message=f"Duplicate event_id '{ev_id}' at seq={seq}",
                    seq=seq,
                    event_id=ev_id,
                )
            )
        seen_event_ids.add(ev_id)

        ev_txn = ev.get("transaction_id")
        if signed_txn_id is not None and ev_txn != signed_txn_id:
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_INCONSISTENT",
                    message=f"Event '{ev_id}' transaction_id {ev_txn!r} != {signed_txn_id!r}",
                    seq=seq,
                    event_id=ev_id,
                )
            )

        if not _is_pos_int(ev["schema_version"]) or not _is_non_empty_str(ev["event_type"]):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"Event '{ev_id}' has invalid schema_version or event_type",
                    seq=seq,
                    event_id=ev_id,
                )
            )
            continue

        if (
            not isinstance(ev["actor"], Mapping)
            or not isinstance(ev["refs"], Mapping)
            or not isinstance(ev["payload"], Mapping)
        ):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"Event '{ev_id}' actor, refs, and payload must be JSON objects",
                    seq=seq,
                    event_id=ev_id,
                )
            )
            continue

        if not isinstance(ev["prev_hash"], str) or not _SHA256_RE.fullmatch(ev["prev_hash"]):
            errors.append(
                BundleVerificationErrorItem(
                    code="LEDGER_CHAIN_BROKEN",
                    message=f"Event seq={seq} has invalid prev_hash format",
                    seq=seq,
                    event_id=ev_id,
                )
            )

        if prev_ev is not None:
            prev_seq = int(prev_ev["seq"])
            if seq <= prev_seq:
                errors.append(
                    BundleVerificationErrorItem(
                        code="LEDGER_SEQ_GAP",
                        message=(
                            f"Events out of strictly increasing seq order ({prev_seq} -> {seq})"
                        ),
                        seq=seq,
                        event_id=ev_id,
                    )
                )
            elif seq == prev_seq + 1 and ev["prev_hash"] != prev_ev["event_hash"]:
                errors.append(
                    BundleVerificationErrorItem(
                        code="LEDGER_CHAIN_BROKEN",
                        message=(
                            f"Event seq={seq} prev_hash {ev['prev_hash']} does not match "
                            f"seq={prev_seq} event_hash {prev_ev['event_hash']}"
                        ),
                        seq=seq,
                        event_id=ev_id,
                    )
                )
        elif seq == 1 and ev["prev_hash"] != GENESIS:
            errors.append(
                BundleVerificationErrorItem(
                    code="LEDGER_CHAIN_BROKEN",
                    message=f"Genesis event seq=1 prev_hash {ev['prev_hash']} != GENESIS",
                    seq=seq,
                    event_id=ev_id,
                )
            )

        actual_payload_hash = sha256_digest(ev["payload"])
        if actual_payload_hash != ev["payload_hash"]:
            errors.append(
                BundleVerificationErrorItem(
                    code="LEDGER_PAYLOAD_MISMATCH",
                    message=(
                        f"Payload hash mismatch at seq={seq}: expected {ev['payload_hash']}, "
                        f"got {actual_payload_hash}"
                    ),
                    seq=seq,
                    event_id=ev_id,
                )
            )

        try:
            canonical_occurred_at = _format_occurred_at(ev["occurred_at"])
        except Exception as exc:
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"Invalid occurred_at at seq={seq}: {exc}",
                    seq=seq,
                    event_id=ev_id,
                )
            )
            prev_ev = ev
            continue

        expected_event_hash = sha256_digest(
            {
                "seq": seq,
                "prev_hash": ev["prev_hash"],
                "event_id": ev_id,
                "transaction_id": ev_txn,
                "event_type": ev["event_type"],
                "schema_version": ev["schema_version"],
                "producer": ev["producer"],
                "actor": ev["actor"],
                "refs": ev["refs"],
                "payload_hash": ev["payload_hash"],
                "occurred_at": canonical_occurred_at,
            }
        )
        if expected_event_hash != ev["event_hash"]:
            errors.append(
                BundleVerificationErrorItem(
                    code="LEDGER_HASH_MISMATCH",
                    message=(
                        f"Event hash mismatch at seq={seq}: expected {ev['event_hash']}, "
                        f"got {expected_event_hash}"
                    ),
                    seq=seq,
                    event_id=ev_id,
                )
            )

        # Signature verification ALWAYS uses externally supplied trusted_ledger keys.
        kid = ev.get("signer_key_id")
        sig_b64 = ev.get("signature")
        if not isinstance(kid, str) or not kid.strip():
            errors.append(
                BundleVerificationErrorItem(
                    code="LEDGER_SIGNATURE_INVALID",
                    message=f"Missing signer_key_id at seq={seq}",
                    seq=seq,
                    event_id=ev_id,
                )
            )
        elif kid not in trusted_ledger:
            errors.append(
                BundleVerificationErrorItem(
                    code="UNTRUSTED_PUBLIC_KEY",
                    message=f"Event seq={seq} signed by untrusted/unknown key_id '{kid}'",
                    seq=seq,
                    event_id=ev_id,
                )
            )
        elif not isinstance(sig_b64, str) or not sig_b64.strip():
            errors.append(
                BundleVerificationErrorItem(
                    code="LEDGER_SIGNATURE_INVALID",
                    message=f"Missing signature at seq={seq}",
                    seq=seq,
                    event_id=ev_id,
                )
            )
        else:
            try:
                sig_bytes = _b64url_decode(sig_b64)
                trusted_ledger[kid].verify(sig_bytes, str(ev["event_hash"]).encode("utf-8"))
            except Exception:
                errors.append(
                    BundleVerificationErrorItem(
                        code="LEDGER_SIGNATURE_INVALID",
                        message=f"Ed25519 signature verification failed at seq={seq}",
                        seq=seq,
                        event_id=ev_id,
                    )
                )

        # Enforce snapshot existence & digest consistency for every snapshot-referencing event.
        if ev["event_type"] == "DECISION_MADE":
            snap_ref = ev["payload"].get("inputs_snapshot_id")
            hash_ref = ev["payload"].get("inputs_hash")
            if not _is_non_empty_str(snap_ref) or snap_ref not in verified_snapshots:
                errors.append(
                    BundleVerificationErrorItem(
                        code="MISSING_SNAPSHOT",
                        message=(
                            f"DECISION_MADE at seq={seq} references missing or invalid "
                            f"snapshot '{snap_ref}'"
                        ),
                        seq=seq,
                        event_id=ev_id,
                        snapshot_id=str(snap_ref) if isinstance(snap_ref, str) else None,
                    )
                )
            elif isinstance(hash_ref, str) and verified_snapshots[snap_ref] != hash_ref:
                errors.append(
                    BundleVerificationErrorItem(
                        code="SNAPSHOT_DIGEST_MISMATCH",
                        message=(
                            f"DECISION_MADE inputs_hash {hash_ref} disagrees with snapshot "
                            f"'{snap_ref}' digest {verified_snapshots[snap_ref]}"
                        ),
                        seq=seq,
                        event_id=ev_id,
                        snapshot_id=snap_ref,
                    )
                )
        elif ev["event_type"] in {"CHECKOUT_SNAPSHOT", "VERIFICATION_COMPLETED"}:
            snap_ref = ev["payload"].get("snapshot_id")
            if _is_non_empty_str(snap_ref) and snap_ref not in verified_snapshots:
                errors.append(
                    BundleVerificationErrorItem(
                        code="MISSING_SNAPSHOT",
                        message=(
                            f"{ev['event_type']} at seq={seq} references missing or invalid "
                            f"snapshot '{snap_ref}'"
                        ),
                        seq=seq,
                        event_id=ev_id,
                        snapshot_id=str(snap_ref),
                    )
                )

        prev_ev = ev

    metadata_warnings = _collect_metadata_warnings(
        bundle,
        signed_txn_id=signed_txn_id,
        seen_event_ids=seen_event_ids,
        checked_events=checked_events,
        first_seq=first_seq,
        last_seq=last_seq,
    )

    # Verify transaction-level ordered membership commitment in TRANSACTION_CLOSED.
    closure_indices = [
        i for i, ev in enumerate(valid_events) if ev["event_type"] == "TRANSACTION_CLOSED"
    ]
    if len(closure_indices) > 1:
        errors.append(
            BundleVerificationErrorItem(
                code="TXN_COMMITMENT_MISMATCH",
                message="Bundle contains duplicate TRANSACTION_CLOSED events",
            )
        )
    elif len(closure_indices) == 1:
        close_idx = closure_indices[0]
        close_ev = valid_events[close_idx]
        pre_closure_hashes = [str(ev["event_hash"]) for ev in valid_events[:close_idx]]

        for post_ev in valid_events[close_idx + 1 :]:
            if post_ev["event_type"] not in _POST_CLOSURE_AUDIT_TYPES:
                errors.append(
                    BundleVerificationErrorItem(
                        code="TXN_COMMITMENT_MISMATCH",
                        message=(
                            f"Unexpected non-audit event '{post_ev['event_type']}' "
                            f"at seq={post_ev['seq']} after TRANSACTION_CLOSED"
                        ),
                        seq=int(post_ev["seq"]),
                        event_id=str(post_ev["event_id"]),
                    )
                )

        committed = close_ev["payload"].get("event_hashes")
        if committed is None:
            if not allow_legacy_uncommitted:
                errors.append(
                    BundleVerificationErrorItem(
                        code="MISSING_CLOSURE_COMMITMENT",
                        message=(
                            "TRANSACTION_CLOSED is missing ordered 'event_hashes' commitment; "
                            "pass --allow-legacy-uncommitted for historical bundles"
                        ),
                        seq=int(close_ev["seq"]),
                        event_id=str(close_ev["event_id"]),
                    )
                )
            else:
                metadata_warnings.append(
                    "Legacy compatibility mode: TRANSACTION_CLOSED lacks 'event_hashes' commitment"
                )
        elif not isinstance(committed, list) or not all(
            isinstance(h, str) and _SHA256_RE.fullmatch(h) for h in committed
        ):
            errors.append(
                BundleVerificationErrorItem(
                    code="TXN_COMMITMENT_MISMATCH",
                    message="TRANSACTION_CLOSED 'event_hashes' must be a list of SHA-256 digests",
                    seq=int(close_ev["seq"]),
                    event_id=str(close_ev["event_id"]),
                )
            )
        elif committed != pre_closure_hashes:
            errors.append(
                BundleVerificationErrorItem(
                    code="TXN_COMMITMENT_MISMATCH",
                    message=(
                        f"Transaction event membership mismatch: closure commits to "
                        f"{len(committed)} event(s), bundle holds {len(pre_closure_hashes)} "
                        "pre-closure event(s) in different order/set"
                    ),
                    seq=int(close_ev["seq"]),
                    event_id=str(close_ev["event_id"]),
                )
            )
    else:
        if not allow_legacy_uncommitted:
            errors.append(
                BundleVerificationErrorItem(
                    code="MISSING_CLOSURE_COMMITMENT",
                    message=(
                        "Bundle lacks TRANSACTION_CLOSED event-hash commitment; "
                        "pass --allow-legacy-uncommitted for unclosed/historical bundles"
                    ),
                )
            )
        else:
            metadata_warnings.append(
                "Legacy compatibility mode: bundle verified without TRANSACTION_CLOSED commitment"
            )

    verified = len(errors) == 0
    return BundleVerificationReport(
        verified=verified,
        status="VERIFIED" if verified else "FAILED",
        bundle_version=str(bundle_version),
        transaction_id=signed_txn_id,
        checked_events=checked_events,
        checked_snapshots=checked_snapshots,
        first_seq=first_seq,
        last_seq=last_seq,
        errors=errors,
        metadata_warnings=metadata_warnings,
        exit_code=0 if verified else 1,
    )


def verify_bundle_file(
    path_str: str,
    *,
    trusted_keys_path: str,
    allow_legacy_uncommitted: bool = False,
) -> BundleVerificationReport:
    """Read a JSON bundle and external trusted keys from disk and verify offline."""
    trusted_keys = load_trusted_keys_file(trusted_keys_path)
    if path_str == "-":
        raw_text = sys.stdin.read()
    else:
        raw_text = Path(path_str).read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    return verify_bundle(
        parsed,
        trusted_keys=trusted_keys,
        allow_legacy_uncommitted=allow_legacy_uncommitted,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify an exported Mandit OS JSON evidence bundle offline.",
    )
    parser.add_argument(
        "bundle_path",
        help="Path to exported bundle JSON file, or '-' to read from stdin.",
    )
    parser.add_argument(
        "--trusted-keys",
        required=True,
        dest="trusted_keys_path",
        help="Path to external trusted Ed25519 public keys JSON configuration.",
    )
    parser.add_argument(
        "--allow-legacy-uncommitted",
        action="store_true",
        help="Allow historical bundles missing TRANSACTION_CLOSED.event_hashes commitment.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable JSON verification output.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint; exits 0 when verified, 1 on verification failure, 2 on malformed input."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        report = verify_bundle_file(
            args.bundle_path,
            trusted_keys_path=args.trusted_keys_path,
            allow_legacy_uncommitted=bool(args.allow_legacy_uncommitted),
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        err_report = BundleVerificationReport(
            verified=False,
            status="ERROR",
            bundle_version=None,
            transaction_id=None,
            checked_events=0,
            checked_snapshots=0,
            first_seq=None,
            last_seq=None,
            errors=[BundleVerificationErrorItem(code="INPUT_ERROR", message=str(exc))],
            exit_code=2,
        )
        if args.json_output:
            print(json.dumps(err_report.to_dict(), indent=2))
        else:
            print(f"ERROR: Cannot verify bundle: {exc}", file=sys.stderr)
        return 2

    if args.json_output:
        print(json.dumps(report.to_dict(), indent=2))
    elif report.verified:
        print(
            f"VERIFIED transaction={report.transaction_id or '-'} "
            f"events={report.checked_events} snapshots={report.checked_snapshots} "
            f"seq={report.first_seq}..{report.last_seq}"
        )
        for warn in report.metadata_warnings:
            print(f"  NOTE (unsigned metadata): {warn}")
    else:
        print(f"FAILED transaction={report.transaction_id or '-'} errors={len(report.errors)}")
        for item in report.errors:
            loc = f" seq={item.seq}" if item.seq is not None else ""
            print(f"  - [{item.code}]{loc}: {item.message}")

    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
