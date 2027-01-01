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
from mandit.evidence.outbox import drain_once
from mandit.evidence.service import MANDIT_LEDGER_KEY_ID, LedgerService, close_transaction, snapshot
from mandit.policy import DEFAULT_POLICY_VERSION, DefaultPolicyEngine
from mandit.policy.schemas import to_snapshot_dict

REPO_ROOT = Path(__file__).resolve().parents[4]
VERIFY_BUNDLE_SCRIPT = REPO_ROOT / "tools" / "verify_bundle.py"

sys.path.insert(0, str(REPO_ROOT))
from tools.verify_bundle import main as cli_main  # noqa: E402
from tools.verify_bundle import parse_trusted_keys, verify_bundle  # noqa: E402


def _export_real_bundle(
    *,
    interleave_other_txn: bool = True,
) -> tuple[dict[str, Any], dict[str, dict[str, ed25519.Ed25519PublicKey]], dict[str, Any]]:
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
    pol_pub = ed25519.Ed25519PrivateKey.generate().public_key()
    tok_pub = ed25519.Ed25519PrivateKey.generate().public_key()
    kya_pub = ed25519.Ed25519PrivateKey.generate().public_key()
    svc = LedgerService(
        signer=signer,
        component_public_keys={
            "policy": {"pol-k1": pol_pub},
            "token": {"tok-k1": tok_pub},
            "kya": {"kya-k1": kya_pub},
        },
    )
    trusted_objs: dict[str, dict[str, ed25519.Ed25519PublicKey]] = {
        "ledger": {MANDIT_LEDGER_KEY_ID: signer.public_key},
        "policy": {"pol-k1": pol_pub},
        "token": {"tok-k1": tok_pub},
        "kya": {"kya-k1": kya_pub},
    }
    trusted_json: dict[str, dict[str, str]] = svc.export_bundle_public_keys_b64()

    try:
        with sessions() as sess:
            txn_id = "txn_01BUNDLETEST000000000001"
            inputs = _make_inputs(transaction_id=txn_id)
            dec_res = DefaultPolicyEngine().decide(inputs)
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
            if interleave_other_txn:
                _run(
                    svc.append_event(
                        sess,
                        event_id="evt_other_txn",
                        transaction_id="txn_01OTHERINTERLEAVED000001",
                        event_type="TRANSACTION_OPENED",
                        producer="evidence",
                        actor={"type": "AGENT", "id": inputs.identity.agent.agent_id},
                        refs={
                            "mandate_id": inputs.mandate.mandate_id,
                            "agent_id": inputs.identity.agent.agent_id,
                            "user_id": "usr_bob",
                        },
                        payload={"opened_at": "2026-11-24T09:30:15.500000Z"},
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
            _run(
                close_transaction(
                    sess,
                    txn_id,
                    "BLOCKED",
                    final_outcome="BLOCK",
                    closed_at=ts_2,
                )
            )
            _run(drain_once(sess, signer=signer))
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
            return resp.json(), trusted_objs, trusted_json
    finally:
        engine.dispose()


def test_verify_bundle_valid_trusted_keys_and_cli(tmp_path: Path) -> None:
    bundle, trusted_objs, trusted_json = _export_real_bundle(interleave_other_txn=True)
    report = verify_bundle(bundle, trusted_keys=trusted_objs)
    assert report.verified is True
    assert report.status == "VERIFIED"
    assert report.exit_code == 0
    assert report.checked_events == 3
    assert report.checked_snapshots == 1
    assert report.errors == []

    bundle_file = tmp_path / "valid_bundle.json"
    bundle_file.write_text(json.dumps(bundle), encoding="utf-8")
    keys_file = tmp_path / "trusted_keys.json"
    keys_file.write_text(json.dumps(trusted_json), encoding="utf-8")

    # Standalone subprocess without PYTHONPATH dependency
    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFY_BUNDLE_SCRIPT),
            "--trusted-keys",
            str(keys_file),
            "--json",
            str(bundle_file),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    out = json.loads(proc.stdout)
    assert out["verified"] is True
    assert out["status"] == "VERIFIED"

    # Missing --trusted-keys CLI argument fails non-zero
    missing_flag = subprocess.run(
        [sys.executable, str(VERIFY_BUNDLE_SCRIPT), str(bundle_file)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_flag.returncode == 2

    # Missing trusted-keys file path exits 2
    assert (
        cli_main(
            [
                "--trusted-keys",
                str(tmp_path / "missing_keys.json"),
                str(bundle_file),
            ]
        )
        == 2
    )


def test_verify_bundle_rejects_untrusted_embedded_and_substituted_keys() -> None:
    bundle, trusted_objs, trusted_json = _export_real_bundle(interleave_other_txn=False)

    # 1. Attacker re-signs bundle events with their own private key and embeds their public key
    attacker_priv = ed25519.Ed25519PrivateKey.generate()
    attacker_pub_b64 = b64url_encode(
        attacker_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    forged_self_signed = copy.deepcopy(bundle)
    forged_self_signed["public_keys"]["ledger"] = {MANDIT_LEDGER_KEY_ID: attacker_pub_b64}
    for ev in forged_self_signed["events"]:
        ev["signature"] = b64url_encode(attacker_priv.sign(str(ev["event_hash"]).encode("utf-8")))

    # Must NEVER trust embedded attacker key when checking against external trusted_objs!
    rep_attacker = verify_bundle(forged_self_signed, trusted_keys=trusted_objs)
    assert rep_attacker.verified is False
    assert rep_attacker.exit_code == 1
    assert any(e.code == "KEY_SUBSTITUTION" for e in rep_attacker.errors)
    assert any(e.code == "LEDGER_SIGNATURE_INVALID" for e in rep_attacker.errors)

    # 2. Unknown key_id in embedded public_keys or event signer_key_id
    unknown_kid = copy.deepcopy(bundle)
    unknown_kid["public_keys"]["ledger"] = {"rogue-key-99": attacker_pub_b64}
    unknown_kid["events"][0]["signer_key_id"] = "rogue-key-99"
    rep_unk = verify_bundle(unknown_kid, trusted_keys=trusted_objs)
    assert rep_unk.verified is False
    assert any(e.code == "UNTRUSTED_PUBLIC_KEY" for e in rep_unk.errors)

    # 3. Auxiliary component key substitution (e.g., policy key swapped in bundle)
    sub_aux = copy.deepcopy(bundle)
    sub_aux["public_keys"]["policy"]["pol-k1"] = attacker_pub_b64
    rep_aux = verify_bundle(sub_aux, trusted_keys=trusted_objs)
    assert rep_aux.verified is False
    assert any(e.code == "KEY_SUBSTITUTION" for e in rep_aux.errors)

    # 4. Invalid signature with valid trusted key
    bad_sig = copy.deepcopy(bundle)
    bad_sig["events"][0]["signature"] = b64url_encode(b"\x00" * 64)
    rep_sig = verify_bundle(bad_sig, trusted_keys=trusted_objs)
    assert rep_sig.verified is False
    assert any(e.code == "LEDGER_SIGNATURE_INVALID" for e in rep_sig.errors)

    # Flat trusted keys map still parses cleanly for ledger-only keys
    flat = parse_trusted_keys(trusted_json["ledger"])
    assert MANDIT_LEDGER_KEY_ID in flat["ledger"]


def test_verify_bundle_closure_commitment_and_historical_compatibility() -> None:
    bundle, trusted_objs, _ = _export_real_bundle(interleave_other_txn=True)

    # 1. Removed pre-closure event (DECISION_MADE removed even with non-consecutive seqs)
    removed = copy.deepcopy(bundle)
    removed["events"] = [removed["events"][0], removed["events"][2]]
    rep_removed = verify_bundle(removed, trusted_keys=trusted_objs)
    assert rep_removed.verified is False
    assert any(e.code == "TXN_COMMITMENT_MISMATCH" for e in rep_removed.errors)

    # 2. Inserted event (duplicate or extra signed event inserted before TRANSACTION_CLOSED)
    inserted = copy.deepcopy(bundle)
    extra_ev = copy.deepcopy(inserted["events"][0])
    extra_ev["seq"] = 2
    extra_ev["event_id"] = "evt_inserted_gap"
    inserted["events"].insert(1, extra_ev)
    rep_inserted = verify_bundle(inserted, trusted_keys=trusted_objs)
    assert rep_inserted.verified is False
    assert any(e.code == "TXN_COMMITMENT_MISMATCH" for e in rep_inserted.errors)

    # 3. Reordered events before closure
    reordered = copy.deepcopy(bundle)
    reordered["events"][0], reordered["events"][1] = (
        reordered["events"][1],
        reordered["events"][0],
    )
    rep_reordered = verify_bundle(reordered, trusted_keys=trusted_objs)
    assert rep_reordered.verified is False
    assert any(
        e.code in {"LEDGER_SEQ_GAP", "TXN_COMMITMENT_MISMATCH"} for e in rep_reordered.errors
    )

    # 4. Modified event_hash -> both LEDGER_HASH_MISMATCH and TXN_COMMITMENT_MISMATCH
    mod_hash = copy.deepcopy(bundle)
    mod_hash["events"][0]["event_hash"] = "sha256:" + "a" * 64
    rep_hash = verify_bundle(mod_hash, trusted_keys=trusted_objs)
    assert rep_hash.verified is False
    assert any(e.code == "LEDGER_HASH_MISMATCH" for e in rep_hash.errors)
    assert any(e.code == "TXN_COMMITMENT_MISMATCH" for e in rep_hash.errors)

    # 5. Missing closure commitment fails closed by default
    no_commit = copy.deepcopy(bundle)
    del no_commit["events"][-1]["payload"]["event_hashes"]
    rep_nc = verify_bundle(no_commit, trusted_keys=trusted_objs)
    assert rep_nc.verified is False
    assert any(e.code == "MISSING_CLOSURE_COMMITMENT" for e in rep_nc.errors)

    # 6. Historical bundle compatibility works when allow_legacy_uncommitted=True (still signed!)
    # Simulate an actual historical TRANSACTION_CLOSED signed without event_hashes.
    signer = Ed25519Signer(key_id=MANDIT_LEDGER_KEY_ID)
    from mandit.common import hashing
    from mandit.evidence.service import compute_event_hash, sign_event_hash

    hist = copy.deepcopy(bundle)
    # Remove event_hashes from payload and re-sign as historical ledger record with same key
    hist_trusted = copy.deepcopy(trusted_objs)
    hist_trusted["ledger"][MANDIT_LEDGER_KEY_ID] = signer.public_key
    for ev in hist["events"]:
        ev["signer_key_id"] = MANDIT_LEDGER_KEY_ID
    # Export a clean historical event using signer for every event to keep valid signatures
    prev_h = "sha256:" + "0" * 64
    hist_events = hist["events"]
    for i, ev in enumerate(hist_events):
        if i == len(hist_events) - 1:
            ev["payload"].pop("event_hashes", None)
        ev["seq"] = i + 1
        ev["prev_hash"] = prev_h
        ev["payload_hash"] = hashing.digest(ev["payload"])
        ev["event_hash"] = compute_event_hash(
            seq=ev["seq"],
            prev_hash=ev["prev_hash"],
            event_id=ev["event_id"],
            transaction_id=ev["transaction_id"],
            event_type=ev["event_type"],
            schema_version=ev["schema_version"],
            producer=ev["producer"],
            actor=ev["actor"],
            refs=ev["refs"],
            payload_hash=ev["payload_hash"],
            occurred_at=ev["occurred_at"],
        )
        ev["signature"] = sign_event_hash(signer, ev["event_hash"])
        prev_h = ev["event_hash"]
    hist["public_keys"]["ledger"] = {
        MANDIT_LEDGER_KEY_ID: b64url_encode(
            signer.public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
    }

    assert verify_bundle(hist, trusted_keys=hist_trusted).verified is False
    rep_legacy = verify_bundle(hist, trusted_keys=hist_trusted, allow_legacy_uncommitted=True)
    assert rep_legacy.verified is True
    assert any("Legacy compatibility" in w for w in rep_legacy.metadata_warnings)


def test_verify_bundle_snapshot_enforcement_and_unsigned_metadata_separation() -> None:
    bundle, trusted_objs, _ = _export_real_bundle(interleave_other_txn=False)

    # 1. Missing referenced snapshot fails fail-closed
    missing_snap = copy.deepcopy(bundle)
    missing_snap["snapshots"] = []
    rep_ms = verify_bundle(missing_snap, trusted_keys=trusted_objs)
    assert rep_ms.verified is False
    assert any(e.code == "MISSING_SNAPSHOT" for e in rep_ms.errors)

    # Also CHECKOUT_SNAPSHOT referencing missing snapshot fails
    missing_co_snap = copy.deepcopy(bundle)
    missing_co_snap["events"][0]["event_type"] = "CHECKOUT_SNAPSHOT"
    missing_co_snap["events"][0]["payload"] = {"snapshot_id": "snap_absent_co"}
    rep_cos = verify_bundle(missing_co_snap, trusted_keys=trusted_objs)
    assert rep_cos.verified is False
    assert any(e.code == "MISSING_SNAPSHOT" for e in rep_cos.errors)

    # 2. Modified snapshot body fails SNAPSHOT_DIGEST_MISMATCH (+ MISSING_SNAPSHOT ref)
    mod_snap = copy.deepcopy(bundle)
    mod_snap["snapshots"][0]["body"]["attempt"] = 99
    rep_mod = verify_bundle(mod_snap, trusted_keys=trusted_objs)
    assert rep_mod.verified is False
    assert any(e.code == "SNAPSHOT_DIGEST_MISMATCH" for e in rep_mod.errors)

    # 3. Unsigned metadata tampering NEVER passes tampered evidence or fails valid signed evidence:
    # 3a) Valid signed evidence + forged/tampered unsigned explanation & verification blocks ->
    # cryptographic verification STILL succeeds cleanly, while flagging unsigned metadata_warnings!
    tampered_meta = copy.deepcopy(bundle)
    tampered_meta["verification"]["status"] = "TAMPERED"
    tampered_meta["explanation"]["sources"].append(
        {"event_id": "evt_fake_meta", "event_type": "DECISION_MADE"}
    )
    tampered_meta["transaction"]["event_count"] = 999
    rep_meta = verify_bundle(tampered_meta, trusted_keys=trusted_objs)
    assert rep_meta.verified is True
    assert rep_meta.status == "VERIFIED"
    assert len(rep_meta.metadata_warnings) >= 3

    # 3b) Tampered signed event + forged unsigned verification.status = "VERIFIED" ->
    # verifier MUST STILL fail closed!
    bad_ev = copy.deepcopy(bundle)
    bad_ev["events"][1]["payload"]["outcome"] = "ALLOW"
    bad_ev["verification"]["status"] = "VERIFIED"
    rep_bad = verify_bundle(bad_ev, trusted_keys=trusted_objs)
    assert rep_bad.verified is False
    assert rep_bad.status == "FAILED"


def test_verify_bundle_malformed_and_missing_fields(tmp_path: Path) -> None:
    bundle, trusted_objs, trusted_json = _export_real_bundle(interleave_other_txn=False)
    keys_file = tmp_path / "trusted_keys.json"
    keys_file.write_text(json.dumps(trusted_json), encoding="utf-8")

    # Missing required top-level field
    missing_top = copy.deepcopy(bundle)
    del missing_top["events"]
    rep_top = verify_bundle(missing_top, trusted_keys=trusted_objs)
    assert rep_top.verified is False
    assert rep_top.exit_code == 2
    assert any(e.code == "MISSING_REQUIRED_FIELD" for e in rep_top.errors)

    # Non-dict root
    rep_root = verify_bundle(["not", "an", "object"], trusted_keys=trusted_objs)
    assert rep_root.verified is False
    assert rep_root.exit_code == 2

    # Broken JSON via CLI exits 2
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    assert cli_main(["--trusted-keys", str(keys_file), str(bad_file)]) == 2

    # Missing bundle file exits 2
    assert cli_main(["--trusted-keys", str(keys_file), str(tmp_path / "missing.json")]) == 2
