"""End-to-end baseline -> signed export -> independent recipient verification."""
import zipfile

import pytest

from core.baseline import create_baseline
from core.crypto import IdentityManager
from core.database import CaseDatabase
from core.export import ExportManager
from core.ingest import get_vfs
from core.tsa import TSAClient
from xtractr_verify import compute_public_key_fingerprint, verify_bundle_archive


@pytest.fixture
def exported_case(monkeypatch, tmp_path):
    evidence = tmp_path / "evidence"
    case_dir = tmp_path / "case"
    evidence.mkdir()
    case_dir.mkdir()
    (evidence / "record.txt").write_bytes(b"known evidence payload\n")
    monkeypatch.setattr(TSAClient, "request_timestamp", lambda self, data: None)

    db = CaseDatabase(str(case_dir / "case.db"))
    db.set_metadata("case_id", "CHAIN-TEST-001")
    db.set_metadata("investigator_name", "Test Investigator")
    db.set_metadata("source_path", str(evidence))
    db.log_event("EVIDENCE_ACQUIRED", "fixture source linked", actor="TEST")
    create_baseline(get_vfs(str(evidence)), db)
    db._conn.execute(
        "INSERT INTO derived_artifacts (artifact_type, source_path, sha256, plugin_name, "
        "plugin_version, timestamp_utc, details, actor) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("TEST_RECORD", "record.txt", "a" * 64, "fixture-parser", "1.0", 1700000000000,
         '{"value":"known"}', "TEST"),
    )
    db._conn.commit()
    (case_dir / "report.html").write_text("<html>fixture</html>", encoding="utf-8")
    identity = IdentityManager(str(case_dir / "keys"))
    assert identity.load_or_generate_keys(b"fixture-password-123")
    bundle = ExportManager(db, identity, str(case_dir)).create_bundle(include_evidence=True)
    fingerprint = identity.get_public_key_fingerprint()
    db.close()
    return str(bundle), fingerprint


def test_recipient_verifies_baseline_signed_bundle_and_evidence_bytes(exported_case):
    bundle, fingerprint = exported_case
    result = verify_bundle_archive(bundle, expected_fingerprint=fingerprint, check_evidence=True)
    assert result["overall"] == "verified", result["steps"]
    steps = {item["id"]: item["status"] for item in result["steps"]}
    assert steps["evidence-payload"] == "passed"
    assert steps["identity"] == "passed"
    assert steps["manifest-signature"] == "passed"


def test_recipient_rejects_modified_evidence_payload(exported_case, tmp_path):
    bundle, fingerprint = exported_case
    damaged = tmp_path / "damaged.zip"
    with zipfile.ZipFile(bundle, "r") as source, zipfile.ZipFile(damaged, "w", zipfile.ZIP_DEFLATED) as target:
        changed = False
        for info in source.infolist():
            data = source.read(info)
            if info.filename.startswith("evidence/") and not changed:
                data += b"tampered"
                changed = True
            target.writestr(info, data)
    assert changed, "test fixture expected an included evidence payload"
    result = verify_bundle_archive(str(damaged), expected_fingerprint=fingerprint, check_evidence=True)
    assert result["overall"] == "failed"
    assert any(step["id"] == "evidence-payload" and step["status"] == "failed" for step in result["steps"])


def test_recipient_rejects_modified_manifest_signature(exported_case, tmp_path):
    bundle, fingerprint = exported_case
    damaged = tmp_path / "bad-signature.zip"
    with zipfile.ZipFile(bundle, "r") as source, zipfile.ZipFile(damaged, "w", zipfile.ZIP_DEFLATED) as target:
        for info in source.infolist():
            data = source.read(info)
            if info.filename == "manifest.json.sig":
                data = b"00" * 64
            target.writestr(info, data)
    result = verify_bundle_archive(str(damaged), expected_fingerprint=fingerprint, check_evidence=True)
    assert result["overall"] == "failed"
    assert any(step["id"] == "manifest-signature" and step["status"] == "failed" for step in result["steps"])
