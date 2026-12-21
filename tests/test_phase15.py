"""
Phase 15 Verification Tests — updated to current core/ and xtractr_verify.py API.

Preserves all three original checks:
  1. test_ledger_seal_verification: valid custody ledger + seal passes verification
  2. test_ledger_tamper_detection: modifying a custody event after sealing fails verification
  3. test_merkle_disk_mismatch: modifying an evidence file on disk after baseline fails drift/export check
"""
import os
import sys
import sqlite3
from unittest.mock import patch

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from core.baseline import create_baseline, check_drift
from core.crypto import IdentityManager
from core.database import CaseDatabase
from core.export import ExportManager
from core.ingest import get_vfs
from core.timeline import TimelineEngine
import xtractr_verify

TEST_PASSPHRASE = b"phase15_test_passphrase"


@pytest.fixture
def phase15_case(tmp_path):
    """Create a clean sealed case using the current core/ API."""
    ev_dir = tmp_path / "evidence_src"
    ev_dir.mkdir()
    evidence_file = ev_dir / "evidence.txt"
    evidence_file.write_text("Original Content", encoding="utf-8")

    case_dir = tmp_path / "case"
    case_dir.mkdir()

    identity = IdentityManager(str(case_dir / "keys"))
    assert identity.load_or_generate_keys(TEST_PASSPHRASE)

    db = CaseDatabase(str(case_dir / "case.db"))
    db.set_metadata("case_id", "TEST-15")
    db.set_metadata("investigator_name", "INV-01")
    db.set_metadata("source_path", str(ev_dir))
    db.log_event("CASE_INIT", "Setup", actor="INV-01")

    vfs = get_vfs(str(ev_dir))
    create_baseline(vfs, db)
    TimelineEngine(db, str(case_dir)).build_timeline()
    (case_dir / "report.html").write_text("<html><body>Phase 15 Report</body></html>", encoding="utf-8")

    with patch("core.export.TSAClient.request_timestamp", return_value=None):
        ExportManager(db, identity, str(case_dir)).create_bundle()

    db.close()
    return {
        "case_dir": str(case_dir),
        "ev_dir": str(ev_dir),
        "evidence_file": str(evidence_file),
        "db_path": str(case_dir / "case.db"),
        "pub_key": str(case_dir / "investigator.pub"),
        "identity": identity,
    }


def test_ledger_seal_verification(phase15_case):
    """Test that ledger sealing works and verify_ledger / verify_merkle_seal pass."""
    ledger_ok, tip = xtractr_verify.verify_ledger(phase15_case["db_path"])
    assert ledger_ok is True
    assert tip is not None

    jsonl_ok, mismatches = xtractr_verify.verify_jsonl_ledger(
        phase15_case["case_dir"], phase15_case["db_path"]
    )
    assert jsonl_ok is True
    assert mismatches == 0

    seal_ok, exit_code, reason = xtractr_verify.verify_merkle_seal(
        phase15_case["case_dir"], phase15_case["pub_key"]
    )
    assert seal_ok is True, f"Seal verification failed: {reason}"
    assert exit_code == xtractr_verify.EXIT_OK


def test_ledger_tamper_detection(phase15_case):
    """Modify a custody ledger event after sealing and ensure verification fails."""
    conn = sqlite3.connect(phase15_case["db_path"])
    conn.execute("UPDATE custody_events SET details = 'TAMPERED' WHERE action = 'CASE_INIT'")
    conn.commit()
    conn.close()

    ledger_ok, _ = xtractr_verify.verify_ledger(phase15_case["db_path"])
    assert ledger_ok is False

    seal_ok, exit_code, _ = xtractr_verify.verify_merkle_seal(
        phase15_case["case_dir"], phase15_case["pub_key"]
    )
    assert seal_ok is False
    assert exit_code == xtractr_verify.EXIT_MERKLE_MISMATCH


def test_merkle_disk_mismatch(phase15_case):
    """
    Critical: DB says File Hash is X. Disk has File Hash Y.
    Seal still matches DB, so drift detection and re-export TOCTOU MUST fail.
    """
    # Seal still matches DB before disk modification
    seal_ok, _, _ = xtractr_verify.verify_merkle_seal(
        phase15_case["case_dir"], phase15_case["pub_key"]
    )
    assert seal_ok is True

    # Tamper with the evidence file on disk after baseline & seal
    with open(phase15_case["evidence_file"], "w", encoding="utf-8") as f:
        f.write("Tampered Content")

    db = CaseDatabase(phase15_case["db_path"])
    try:
        drift = check_drift(get_vfs(phase15_case["ev_dir"]), db)
        assert len(drift["modified"]) == 1

        with patch("core.export.TSAClient.request_timestamp", return_value=None):
            with pytest.raises(SystemExit) as exc:
                ExportManager(db, phase15_case["identity"], phase15_case["case_dir"]).create_bundle()
        assert exc.value.code == xtractr_verify.EXIT_MERKLE_MISMATCH
    finally:
        db.close()
