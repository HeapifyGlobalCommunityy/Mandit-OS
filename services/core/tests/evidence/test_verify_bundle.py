"""Unit and CLI tests for the offline evidence bundle verifier (`tools/verify_bundle.py`)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from tests.evidence.test_api_and_e2e import _make_inputs, _run

from mandit.common.crypto import Ed25519Signer, b64url_encode
from mandit.common.models import Base
from mandit.evidence import api as evidence_api
from mandit.evidence.api import EvidenceCaller
from mandit.evidence.models import (
    EventOutboxModel,
    LedgerEventModel,
    LedgerPayloadModel,
    ReplayModel,
    SnapshotModel,
    TransactionModel,
)
from mandit.evidence.service import MANDIT_LEDGER_KEY_ID, LedgerService, close_transaction, snapshot
from mandit.policy import DEFAULT_POLICY_VERSION, DefaultPolicyEngine
from mandit.policy.schemas import to_snapshot_dict

REPO_ROOT = Path(__file__).resolve().parents[4]
VERIFY_BUNDLE_SCRIPT = REPO_ROOT / "tools" / "verify_bundle.py"

sys.path.insert(0, str(REPO_ROOT))
from tools.verify_bundle import main as cli_main  # noqa: E402
from tools.verify_bundle import verify_bundle  # noqa: E402


def _export_real_bundle() -> dict[str, Any]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(
        engine,
        tables=[
            TransactionModel.__table__,
            LedgerEventModel.__table__,
            LedgerPayloadModel.__table__,
            SnapshotModel.__table__,
            ReplayModel.__table__,
            EventOutboxModel.__table__,
        ],
    )
    sessions = sessionmaker(bind=engine, expire_on_commit=False)
    signer = Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID)
    svc = LedgerService(
        signer=signer,
        component_public_keys={
            "policy": {"pol-k1": ed25519.Ed25519PrivateKey.generate().public_key()},
            "token": {"tok-k1": ed25519.Ed25519PrivateKey.generate().public_key()},
            "kya": {"kya-k1": ed25519.Ed25519PrivateKey.generate().public_key()},
        },
    )

    try:
        with sessions() as sess:
            txn_id = "txn_01BUNDLETEST000000000001"
            inputs = _make_inputs(transaction_id=txn_id)
            dec_res = DefaultPolicyEngine().decide(inputs)
            # Non-zero sub-millisecond microseconds test lossless RFC 3339 serialization
            ts_1 = datetime(2026, 11, 24, 9, 30, 15, 123456, tzinfo=UTC)
            ts_2 = datetime(2026, 11, 24, 9, 30, 16, 654321, tzinfo=UTC)

            row = TransactionModel(
                transaction_id=txn_id,
                mandate_id=inputs.mandate.mandate_id,
                agent_id=inputs.identity.agent.agent_id,
                user_id="usr_alice",
                status="OPEN",
                final_outcome=None,
                opened_at=ts_1,
                closed_at=None,
            )
            sess.add(row)
            sess.flush()

            snap = _run(
                snapshot(
                    sess,
                    transaction_id=txn_id,
                    kind="decision_inputs",
                    obj=to_snapshot_dict(inputs),
                    created_at=ts_1,
                )
            )
            _run(
                svc.append_event(
                    sess,
                    event_id="evt_b_open",
                    transaction_id=txn_id,
                    event_type="TRANSACTION_OPENED",
                    producer="evidence",
                    actor={"type": "AGENT", "id": inputs.identity.agent.agent_id},
                    refs={
                        "mandate_id": inputs.mandate.mandate_id,
                        "agent_id": inputs.identity.agent.agent_id,
                        "user_id": "usr_alice",
                    },
                    payload={"opened_at": "2026-11-24T09:30:15.123456Z"},
                    occurred_at=ts_1,
                )
            )
            _run(
                svc.append_event(
                    sess,
                    event_id="evt_b_dec",
                    transaction_id=txn_id,
                    event_type="DECISION_MADE",
                    producer="policy",
                    actor={"type": "SERVICE", "id": "mandit-policy"},
                    refs={
                        "proposal_id": inputs.proposal_id,
                        "decision_id": "dec_b_1",
                        "mandate_id": inputs.mandate.mandate_id,
                    },
                    payload={
                        "attempt": 1,
                        "outcome": dec_res.outcome.value,
                        "stage": dec_res.stage.value,
                        "rules_fired": [r.to_dict() for r in dec_res.rules_fired],
                        "trust_score": dec_res.trust_score,
                        "policy_version": DEFAULT_POLICY_VERSION,
                        "trust_model_version": inputs.verification.trust.trust_model_version,
                        "inputs_hash": snap.digest,
                        "inputs_snapshot_id": snap.snapshot_id,
                    },
                    occurred_at=ts_2,
                )
            )
            _run(close_transaction(sess, txn_id, "BLOCKED", final_outcome="BLOCK", closed_at=ts_2))
            sess.commit()

            app = FastAPI()
            app.include_router(evidence_api.router)
            app.dependency_overrides[evidence_api.get_caller] = lambda: EvidenceCaller(
                kind="USER", id="usr_alice"
            )
            app.dependency_overrides[evidence_api.get_db_session] = lambda: sess
            app.dependency_overrides[evidence_api.get_ledger_service] = lambda: svc
            client = TestClient(app)

            resp = client.get(f"/v1/evidence/{txn_id}/bundle")
            assert resp.status_code == 200, resp.text
            return resp.json()
    finally:
        engine.dispose()


def test_verify_bundle_valid_real_export_and_cli(tmp_path: Path) -> None:
    bundle = _export_real_bundle()
    report = verify_bundle(bundle)
    assert report.verified is True
    assert report.status == "VERIFIED"
    assert report.exit_code == 0
    assert report.checked_events == 2
    assert report.checked_snapshots == 1
    assert report.errors == []

    bundle_file = tmp_path / "valid_bundle.json"
    bundle_file.write_text(json.dumps(bundle), encoding="utf-8")

    # Run as standalone script without PYTHONPATH dependency from repo root
    proc = subprocess.run(
        [sys.executable, str(VERIFY_BUNDLE_SCRIPT), "--json", str(bundle_file)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    out = json.loads(proc.stdout)
    assert out["verified"] is True
    assert out["status"] == "VERIFIED"


def test_verify_bundle_detects_modified_evidence() -> None:
    base = _export_real_bundle()

    # 1. Modified event payload -> LEDGER_PAYLOAD_MISMATCH
    bad_payload = copy.deepcopy(base)
    bad_payload["events"][1]["payload"]["outcome"] = "ALLOW"
    rep_payload = verify_bundle(bad_payload)
    assert rep_payload.verified is False
    assert rep_payload.exit_code == 1
    assert any(e.code == "LEDGER_PAYLOAD_MISMATCH" for e in rep_payload.errors)

    # 2. Modified snapshot body -> SNAPSHOT_DIGEST_MISMATCH
    bad_snap = copy.deepcopy(base)
    bad_snap["snapshots"][0]["body"]["attempt"] = 99
    rep_snap = verify_bundle(bad_snap)
    assert rep_snap.verified is False
    assert rep_snap.exit_code == 1
    assert any(e.code == "SNAPSHOT_DIGEST_MISMATCH" for e in rep_snap.errors)

    # 3. Modified explanation citation -> BUNDLE_INCONSISTENT
    bad_exp = copy.deepcopy(base)
    bad_exp["explanation"]["sources"].append({"event_id": "evt_nonexistent", "event_type": "X"})
    rep_exp = verify_bundle(bad_exp)
    assert rep_exp.verified is False
    assert rep_exp.exit_code == 1
    assert any(e.code == "BUNDLE_INCONSISTENT" for e in rep_exp.errors)


def test_verify_bundle_detects_invalid_hash_chain() -> None:
    base = _export_real_bundle()

    # Broken prev_hash linkage + hash mismatch
    broken_link = copy.deepcopy(base)
    broken_link["events"][1]["prev_hash"] = "sha256:" + "f" * 64
    rep_link = verify_bundle(broken_link)
    assert rep_link.verified is False
    assert any(e.code == "LEDGER_CHAIN_BROKEN" for e in rep_link.errors)

    # Non-increasing seq ordering -> LEDGER_SEQ_GAP
    bad_seq = copy.deepcopy(base)
    bad_seq["events"][1]["seq"] = 1
    rep_seq = verify_bundle(bad_seq)
    assert rep_seq.verified is False
    assert any(e.code == "LEDGER_SEQ_GAP" for e in rep_seq.errors)

    # Tampered event_hash directly
    bad_hash = copy.deepcopy(base)
    bad_hash["events"][0]["event_hash"] = "sha256:" + "a" * 64
    rep_hash = verify_bundle(bad_hash)
    assert rep_hash.verified is False
    assert any(e.code == "LEDGER_HASH_MISMATCH" for e in rep_hash.errors)


def test_verify_bundle_detects_invalid_signature_and_missing_public_key() -> None:
    base = _export_real_bundle()

    # Invalid signature (wrong signing key or corrupted signature bytes)
    bad_sig = copy.deepcopy(base)
    other_priv = ed25519.Ed25519PrivateKey.generate()
    wrong_sig = other_priv.sign(str(bad_sig["events"][0]["event_hash"]).encode("utf-8"))
    bad_sig["events"][0]["signature"] = b64url_encode(wrong_sig)
    rep_sig = verify_bundle(bad_sig)
    assert rep_sig.verified is False
    assert any(e.code == "LEDGER_SIGNATURE_INVALID" for e in rep_sig.errors)

    # Also check swapped public key fails signature verification
    swapped_pub = copy.deepcopy(base)
    swapped_pub["public_keys"]["ledger"][MANDIT_LEDGER_KEY_ID] = b64url_encode(
        other_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    rep_swap = verify_bundle(swapped_pub)
    assert rep_swap.verified is False
    assert any(e.code == "LEDGER_SIGNATURE_INVALID" for e in rep_swap.errors)

    # Missing signer public key
    missing_key = copy.deepcopy(base)
    missing_key["public_keys"]["ledger"] = {}
    rep_mk = verify_bundle(missing_key)
    assert rep_mk.verified is False
    assert rep_mk.exit_code == 1
    assert any(e.code == "MISSING_PUBLIC_KEY" for e in rep_mk.errors)


def test_verify_bundle_detects_malformed_and_missing_fields(tmp_path: Path) -> None:
    base = _export_real_bundle()

    # Missing required top-level key
    missing_top = copy.deepcopy(base)
    del missing_top["events"]
    rep_top = verify_bundle(missing_top)
    assert rep_top.verified is False
    assert rep_top.exit_code == 2
    assert any(e.code == "MISSING_REQUIRED_FIELD" for e in rep_top.errors)

    # Missing required event field
    missing_ev_field = copy.deepcopy(base)
    del missing_ev_field["events"][0]["signature"]
    rep_ev = verify_bundle(missing_ev_field)
    assert rep_ev.verified is False
    assert rep_ev.exit_code == 1
    assert any(e.code == "MISSING_REQUIRED_FIELD" for e in rep_ev.errors)

    # Non-dict root
    rep_root = verify_bundle(["not", "an", "object"])
    assert rep_root.verified is False
    assert rep_root.exit_code == 2
    assert any(e.code == "BUNDLE_MALFORMED" for e in rep_root.errors)

    # Invalid JSON via CLI exits 2
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    assert cli_main([str(bad_file)]) == 2

    # Missing file via CLI exits 2
    assert cli_main([str(tmp_path / "does_not_exist.json")]) == 2
