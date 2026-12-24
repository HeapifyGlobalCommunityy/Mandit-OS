"""Standalone offline verifier for Mandit OS exported evidence bundles.

Implements docs/modules/05-evidence-and-experience.md §6.7 without requiring access to the
Mandit OS backend, database, or network. Verifies bundle structure, JCS SHA-256 payload and
event hashes, chain linkage, Ed25519 signatures via included public keys, snapshot digests,
cross-artifact consistency, and citation validity.

Usage:
    python tools/verify_bundle.py path/to/bundle.json
    python tools/verify_bundle.py --json path/to/bundle.json
    cat bundle.json | python tools/verify_bundle.py -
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

GENESIS = "sha256:" + "0" * 64
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_REQUIRED_TOP_LEVEL_KEYS: tuple[str, ...] = (
    "bundle_version",
    "events",
    "snapshots",
    "explanation",
    "verification",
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
_REQUIRED_EXPLANATION_KEYS: tuple[str, ...] = (
    "transaction_id",
    "outcome",
    "headline",
    "body",
    "template_version",
    "sources",
)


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
    """Structured result returned by `verify_bundle()`."""

    verified: bool
    status: str
    bundle_version: str | None
    transaction_id: str | None
    checked_events: int
    checked_snapshots: int
    first_seq: int | None
    last_seq: int | None
    errors: list[BundleVerificationErrorItem] = field(default_factory=list)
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


def _parse_public_keys(
    public_keys_raw: Any,
    errors: list[BundleVerificationErrorItem],
) -> dict[str, dict[str, ed25519.Ed25519PublicKey]]:
    if not isinstance(public_keys_raw, Mapping):
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_MALFORMED",
                message="'public_keys' must be a JSON object",
            )
        )
        return {}

    parsed: dict[str, dict[str, ed25519.Ed25519PublicKey]] = {}
    for component, key_map in public_keys_raw.items():
        if not isinstance(component, str) or not isinstance(key_map, Mapping):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"'public_keys.{component}' must map key_id strings to base64url keys",
                )
            )
            continue
        parsed_map: dict[str, ed25519.Ed25519PublicKey] = {}
        for kid, encoded in key_map.items():
            if not _is_non_empty_str(kid):
                errors.append(
                    BundleVerificationErrorItem(
                        code="BUNDLE_MALFORMED",
                        message=f"Invalid key_id in public_keys.{component}",
                    )
                )
                continue
            try:
                raw_pub = _decode_fixed_b64url(encoded, 32)
                parsed_map[kid] = ed25519.Ed25519PublicKey.from_public_bytes(raw_pub)
            except Exception as exc:
                errors.append(
                    BundleVerificationErrorItem(
                        code="INVALID_PUBLIC_KEY",
                        message=f"Invalid Ed25519 public key '{component}.{kid}': {exc}",
                    )
                )
        parsed[component] = parsed_map

    if not parsed.get("ledger"):
        errors.append(
            BundleVerificationErrorItem(
                code="MISSING_PUBLIC_KEY",
                message="'public_keys.ledger' must contain at least one Ed25519 public key",
            )
        )

    return parsed


def _resolve_bundle_txn_id(bundle: Mapping[str, Any]) -> str | None:
    ver = bundle.get("verification")
    if isinstance(ver, Mapping) and _is_non_empty_str(ver.get("transaction_id")):
        return str(ver["transaction_id"])
    txn = bundle.get("transaction")
    if isinstance(txn, Mapping) and _is_non_empty_str(txn.get("transaction_id")):
        return str(txn["transaction_id"])
    exp = bundle.get("explanation")
    if isinstance(exp, Mapping) and _is_non_empty_str(exp.get("transaction_id")):
        return str(exp["transaction_id"])
    return None


def verify_bundle(bundle: Any) -> BundleVerificationReport:
    """Cryptographically and structurally verify a Mandit OS JSON evidence bundle offline."""
    errors: list[BundleVerificationErrorItem] = []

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
            transaction_id=_resolve_bundle_txn_id(bundle),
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
    explanation = bundle.get("explanation")
    verification = bundle.get("verification")
    transaction = bundle.get("transaction")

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
    if not isinstance(explanation, Mapping):
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_MALFORMED", message="'explanation' must be a JSON object"
            )
        )
        structural_error = True
    if not isinstance(verification, Mapping):
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_MALFORMED", message="'verification' must be a JSON object"
            )
        )
        structural_error = True
    if transaction is not None and not isinstance(transaction, Mapping):
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_MALFORMED", message="'transaction' must be null or a JSON object"
            )
        )
        structural_error = True

    if structural_error:
        return BundleVerificationReport(
            verified=False,
            status="MALFORMED",
            bundle_version=str(bundle_version) if bundle_version is not None else None,
            transaction_id=_resolve_bundle_txn_id(bundle),
            checked_events=0,
            checked_snapshots=0,
            first_seq=None,
            last_seq=None,
            errors=errors,
            exit_code=2,
        )

    assert isinstance(raw_events, list)
    assert isinstance(raw_snapshots, list)
    assert isinstance(explanation, Mapping)
    assert isinstance(verification, Mapping)

    txn_id = _resolve_bundle_txn_id(bundle)
    parsed_keys = _parse_public_keys(bundle.get("public_keys"), errors)
    ledger_keys = parsed_keys.get("ledger", {})

    # Validate verification summary consistency
    ver_status = verification.get("status")
    if ver_status != "VERIFIED":
        errors.append(
            BundleVerificationErrorItem(
                code="VERIFICATION_NOT_VERIFIED",
                message=f"Embedded verification.status is {ver_status!r}, expected 'VERIFIED'",
            )
        )
    ver_failures = verification.get("failures")
    if not isinstance(ver_failures, list) or ver_failures:
        errors.append(
            BundleVerificationErrorItem(
                code="VERIFICATION_FAILURES_PRESENT",
                message="Embedded verification.failures is non-empty or malformed",
            )
        )

    # Validate explanation structure
    missing_exp = [k for k in _REQUIRED_EXPLANATION_KEYS if k not in explanation]
    if missing_exp:
        errors.append(
            BundleVerificationErrorItem(
                code="MISSING_REQUIRED_FIELD",
                message=f"explanation missing required field(s): {', '.join(missing_exp)}",
            )
        )
    elif txn_id is not None and explanation.get("transaction_id") != txn_id:
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_INCONSISTENT",
                message=(
                    f"explanation.transaction_id {explanation.get('transaction_id')!r} "
                    f"does not match bundle transaction_id {txn_id!r}"
                ),
            )
        )

    if isinstance(transaction, Mapping):
        if txn_id is not None and transaction.get("transaction_id") != txn_id:
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_INCONSISTENT",
                    message=(
                        f"transaction.transaction_id {transaction.get('transaction_id')!r} "
                        f"does not match bundle transaction_id {txn_id!r}"
                    ),
                )
            )
        chain_status = transaction.get("chain_status")
        if chain_status is not None and chain_status != "VERIFIED":
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_INCONSISTENT",
                    message=f"transaction.chain_status is {chain_status!r}, expected 'VERIFIED'",
                )
            )
        raw_ec = transaction.get("event_count")
        if isinstance(raw_ec, int) and not isinstance(raw_ec, bool) and raw_ec != len(raw_events):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_INCONSISTENT",
                    message=(
                        f"transaction.event_count ({raw_ec}) != len(events) ({len(raw_events)})"
                    ),
                )
            )

    # Validate and verify snapshots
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
        if txn_id is not None and snap_txn_id != txn_id:
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_INCONSISTENT",
                    message=(f"Snapshot '{sid}' transaction_id {snap_txn_id!r} != {txn_id!r}"),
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

    # Validate and verify events (structure, seq ordering, links, hashes, signatures)
    seen_event_ids: set[str] = set()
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
        if txn_id is not None and ev_txn != txn_id:
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_INCONSISTENT",
                    message=f"Event '{ev_id}' transaction_id {ev_txn!r} != {txn_id!r}",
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

        if not isinstance(ev["actor"], Mapping) or not isinstance(ev["refs"], Mapping):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"Event '{ev_id}' actor and refs must be JSON objects",
                    seq=seq,
                    event_id=ev_id,
                )
            )
            continue

        if not isinstance(ev["payload"], Mapping):
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_MALFORMED",
                    message=f"Event '{ev_id}' payload must be a JSON object",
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

        # Ordering and chain linkage checks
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

        # Payload hash check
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

        # Canonical event hash check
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

        # Signature verification against public_keys.ledger[signer_key_id]
        kid = ev.get("signer_key_id")
        sig_b64 = ev.get("signature")
        if not _is_non_empty_str(kid):
            errors.append(
                BundleVerificationErrorItem(
                    code="LEDGER_SIGNATURE_INVALID",
                    message=f"Missing signer_key_id at seq={seq}",
                    seq=seq,
                    event_id=ev_id,
                )
            )
        elif kid not in ledger_keys:
            errors.append(
                BundleVerificationErrorItem(
                    code="MISSING_PUBLIC_KEY",
                    message=f"Public key for signer_key_id '{kid}' not present in bundle",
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
                ledger_keys[kid].verify(sig_bytes, str(ev["event_hash"]).encode("utf-8"))
            except Exception:
                errors.append(
                    BundleVerificationErrorItem(
                        code="LEDGER_SIGNATURE_INVALID",
                        message=f"Ed25519 signature verification failed at seq={seq}",
                        seq=seq,
                        event_id=ev_id,
                    )
                )

        # Cross-check referenced decision_inputs snapshot digest if snapshot present in bundle
        if ev["event_type"] == "DECISION_MADE":
            snap_ref = ev["payload"].get("inputs_snapshot_id")
            hash_ref = ev["payload"].get("inputs_hash")
            if isinstance(snap_ref, str) and snap_ref in verified_snapshots:
                if isinstance(hash_ref, str) and verified_snapshots[snap_ref] != hash_ref:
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

        prev_ev = ev

    # Cross-check explanation sources cite events present in bundle
    sources = explanation.get("sources")
    if isinstance(sources, list):
        for s_idx, src in enumerate(sources):
            if not isinstance(src, Mapping) or not _is_non_empty_str(src.get("event_id")):
                errors.append(
                    BundleVerificationErrorItem(
                        code="BUNDLE_MALFORMED",
                        message=f"explanation.sources[{s_idx}] must include non-empty event_id",
                    )
                )
                continue
            ref_id = str(src["event_id"])
            if ref_id not in seen_event_ids:
                errors.append(
                    BundleVerificationErrorItem(
                        code="BUNDLE_INCONSISTENT",
                        message=f"explanation source references missing event_id '{ref_id}'",
                        event_id=ref_id,
                    )
                )

    # Cross-check verification sequence boundaries against exported events
    ver_checked = verification.get("checked_events")
    if not isinstance(ver_checked, int) or isinstance(ver_checked, bool) or ver_checked < 0:
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_MALFORMED",
                message="verification.checked_events must be a non-negative integer",
            )
        )
    elif ver_checked < checked_events:
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_INCONSISTENT",
                message=(
                    f"verification.checked_events ({ver_checked}) "
                    f"< exported events ({checked_events})"
                ),
            )
        )

    if raw_events and first_seq is not None and last_seq is not None:
        v_first = verification.get("first_seq")
        v_last = verification.get("last_seq")
        if v_first != first_seq or v_last != last_seq:
            errors.append(
                BundleVerificationErrorItem(
                    code="BUNDLE_INCONSISTENT",
                    message=(
                        f"verification seq bounds ({v_first}, {v_last}) do not match "
                        f"exported events ({first_seq}, {last_seq})"
                    ),
                )
            )
    elif not raw_events and verification.get("checked_events", 0) != 0:
        errors.append(
            BundleVerificationErrorItem(
                code="BUNDLE_INCONSISTENT",
                message="Bundle contains zero events while verification.checked_events > 0",
            )
        )

    verified = len(errors) == 0
    return BundleVerificationReport(
        verified=verified,
        status="VERIFIED" if verified else "FAILED",
        bundle_version=str(bundle_version),
        transaction_id=txn_id,
        checked_events=checked_events,
        checked_snapshots=checked_snapshots,
        first_seq=first_seq,
        last_seq=last_seq,
        errors=errors,
        exit_code=0 if verified else 1,
    )


def verify_bundle_file(path_str: str) -> BundleVerificationReport:
    """Read a JSON bundle from a file path (or '-' for stdin) and verify it offline."""
    if path_str == "-":
        raw_text = sys.stdin.read()
    else:
        bundle_path = Path(path_str)
        raw_text = bundle_path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    return verify_bundle(parsed)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify an exported Mandit OS JSON evidence bundle offline.",
    )
    parser.add_argument(
        "bundle_path",
        help="Path to exported bundle JSON file, or '-' to read from stdin.",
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
        report = verify_bundle_file(args.bundle_path)
    except OSError as exc:
        err_report = BundleVerificationReport(
            verified=False,
            status="ERROR",
            bundle_version=None,
            transaction_id=None,
            checked_events=0,
            checked_snapshots=0,
            first_seq=None,
            last_seq=None,
            errors=[BundleVerificationErrorItem(code="FILE_ERROR", message=str(exc))],
            exit_code=2,
        )
        if args.json_output:
            print(json.dumps(err_report.to_dict(), indent=2))
        else:
            print(f"ERROR: Cannot read bundle: {exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        err_report = BundleVerificationReport(
            verified=False,
            status="MALFORMED",
            bundle_version=None,
            transaction_id=None,
            checked_events=0,
            checked_snapshots=0,
            first_seq=None,
            last_seq=None,
            errors=[BundleVerificationErrorItem(code="INVALID_JSON", message=str(exc))],
            exit_code=2,
        )
        if args.json_output:
            print(json.dumps(err_report.to_dict(), indent=2))
        else:
            print(f"ERROR: Malformed JSON bundle: {exc}", file=sys.stderr)
        return 2

    if args.json_output:
        print(json.dumps(report.to_dict(), indent=2))
    elif report.verified:
        print(
            f"VERIFIED transaction={report.transaction_id or '-'} "
            f"events={report.checked_events} snapshots={report.checked_snapshots} "
            f"seq={report.first_seq}..{report.last_seq}"
        )
    else:
        print(f"FAILED transaction={report.transaction_id or '-'} errors={len(report.errors)}")
        for item in report.errors:
            loc = f" seq={item.seq}" if item.seq is not None else ""
            print(f"  - [{item.code}]{loc}: {item.message}")

    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
