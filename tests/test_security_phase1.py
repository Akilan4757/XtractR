"""
Phase 1 Security Regression Tests for XtractR.

Covers:
  1. Missing required files/signatures must fail verification (exit 10 / 11).
  2. Unlisted files in verified directory must fail (exit 10), ignoring keys/ and exports/.
  3. Full TOCTOU check via check_drift() (new, missing, modified, missing source_path,
     unopenable VFS, BASELINE_ERROR).
  4. Signer pinning (--expect-fingerprint, --allow-unpinned, init prints fingerprint).
  5. RFC 3161 TSA request covers finished seal.json bytes, stale seal_tsa.tsr removed,
     no custody event written after log snapshot.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import zipfile
from unittest.mock import patch

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from core.baseline import create_baseline
from core.crypto import IdentityManager
from core.database import CaseDatabase
from core.export import ExportManager
from core.ingest import get_vfs
from core.timeline import TimelineEngine

MAIN_PY = os.path.join(REPO_ROOT, "main.py")
VERIFY_PY = os.path.join(REPO_ROOT, "xtractr_verify.py")
TEST_PASSPHRASE = b"phase1_test_passphrase_123"


def _make_clean_case(tmp_path, name="case1", mock_tsa_token=None):
    """Build a complete, clean sealed case directory and return metadata dict."""
    base = tmp_path / name
    ev_dir = base / "evidence_src"
    case_dir = base / "case"
    ev_dir.mkdir(parents=True)
    case_dir.mkdir(parents=True)

    f1 = ev_dir / "doc.txt"
    f1.write_text("original evidence data", encoding="utf-8")

    key_dir = case_dir / "keys"
    identity = IdentityManager(str(key_dir))
    assert identity.load_or_generate_keys(TEST_PASSPHRASE)

    db = CaseDatabase(str(case_dir / "case.db"))
    db.set_metadata("case_id", f"SEC-{name.upper()}")
    db.set_metadata("investigator_name", "Unit Tester")
    db.set_metadata("source_path", str(ev_dir))
    db.log_event("CASE_INIT", "init", actor="USER")

    vfs = get_vfs(str(ev_dir))
    create_baseline(vfs, db)
    TimelineEngine(db, str(case_dir)).build_timeline()
    (case_dir / "report.html").write_text("<html><body>clean report</body></html>", encoding="utf-8")

    with patch("core.export.TSAClient.request_timestamp", return_value=mock_tsa_token):
        exporter = ExportManager(db, identity, str(case_dir))
        bundle_path = exporter.create_bundle()

    fp = identity.get_public_key_fingerprint()
    db.close()
    return {
        "base": base,
        "ev_dir": ev_dir,
        "case_dir": case_dir,
        "bundle_path": bundle_path,
        "pub_key": str(case_dir / "investigator.pub"),
        "fingerprint": fp,
    }


def _extract_bundle(bundle_path, dest_dir):
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(bundle_path, "r") as zf:
        zf.extractall(dest_dir)
    return dest_dir


def _run_verify(target_dir, pub_key=None, extra_args=None):
    cmd = [sys.executable, VERIFY_PY, "verify", str(target_dir)]
    if pub_key:
        cmd.extend(["--pub-key", str(pub_key)])
    if extra_args:
        cmd.extend(extra_args)
    env = os.environ.copy()
    env.update({"PYTHONHASHSEED": "0", "LC_ALL": "C", "TZ": "UTC"})
    return subprocess.run(cmd, env=env, capture_output=True, text=True)


# ── 1. Missing files and signatures must fail ────────────────────────────────

class TestMissingFilesFail:
    def test_edit_report_and_delete_manifest_and_sigs_fails(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        (extracted / "report.html").write_text("<html>TAMPERED</html>", encoding="utf-8")
        for fn in ("manifest.json", "manifest.json.sig", "report.html.sig"):
            (extracted / fn).unlink()
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", info["fingerprint"]])
        assert res.returncode in (10, 11), f"Expected 10 or 11, got {res.returncode}\n{res.stdout}"

    def test_missing_manifest_exits_10(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        (extracted / "manifest.json").unlink()
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", info["fingerprint"]])
        assert res.returncode == 10, f"Expected 10, got {res.returncode}\n{res.stdout}"

    def test_missing_manifest_sig_exits_11(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        (extracted / "manifest.json.sig").unlink()
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", info["fingerprint"]])
        assert res.returncode == 11, f"Expected 11, got {res.returncode}\n{res.stdout}"

    @pytest.mark.parametrize("sig_name", ["case.db.sig", "seal.json.sig", "report.html.sig"])
    def test_missing_required_sig_exits_11(self, tmp_path, sig_name):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        (extracted / sig_name).unlink()
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", info["fingerprint"]])
        assert res.returncode == 11, f"Expected 11 for missing {sig_name}, got {res.returncode}\n{res.stdout}"

    def test_missing_jsonl_ledger_exits_10(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        (extracted / "case_custody_ledger.jsonl").unlink()
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", info["fingerprint"]])
        assert res.returncode == 10, f"Expected 10, got {res.returncode}\n{res.stdout}"

    def test_missing_report_html_exits_10(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        (extracted / "report.html").unlink()
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", info["fingerprint"]])
        assert res.returncode == 10, f"Expected 10, got {res.returncode}\n{res.stdout}"


# ── 2. Reject unlisted files ─────────────────────────────────────────────────

class TestUnlistedFilesRejected:
    def test_planted_top_level_file_exits_10(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        (extracted / "planted.txt").write_text("rogue file", encoding="utf-8")
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", info["fingerprint"]])
        assert res.returncode == 10, f"Expected 10, got {res.returncode}\n{res.stdout}"

    def test_planted_nested_file_exits_10(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        nested = extracted / "subdir"
        nested.mkdir()
        (nested / "hidden.bin").write_bytes(b"\xde\xad\xbe\xef")
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", info["fingerprint"]])
        assert res.returncode == 10, f"Expected 10, got {res.returncode}\n{res.stdout}"

    @pytest.mark.parametrize("dirname", ["exports", "keys"])
    def test_planted_file_in_exports_or_keys_exits_10(self, tmp_path, dirname):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        planted_dir = extracted / dirname
        planted_dir.mkdir()
        (planted_dir / "rogue.txt").write_text("planted", encoding="utf-8")
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", info["fingerprint"]])
        assert res.returncode == 10, f"Expected 10 for file planted in {dirname}/, got {res.returncode}\n{res.stdout}"

    def test_working_case_dir_requires_flag_for_keys_and_exports(self, tmp_path):
        info = _make_clean_case(tmp_path)
        # case_dir contains keys/ and exports/
        assert (info["case_dir"] / "keys").is_dir()
        assert (info["case_dir"] / "exports").is_dir()
        # Strict by default: rejects keys/ and exports/
        res_strict = _run_verify(info["case_dir"], info["pub_key"], ["--expect-fingerprint", info["fingerprint"]])
        assert res_strict.returncode == 10, f"Expected 10 without --working-case, got {res_strict.returncode}\n{res_strict.stdout}"
        # Explicit --working-case skips top-level keys/ and exports/
        res_wc = _run_verify(
            info["case_dir"], info["pub_key"],
            ["--expect-fingerprint", info["fingerprint"], "--working-case"]
        )
        assert res_wc.returncode == 0, f"Expected 0 with --working-case, got {res_wc.returncode}\n{res_wc.stdout}\n{res_wc.stderr}"


# ── 3. Full TOCTOU check ─────────────────────────────────────────────────────

class TestFullTOCTOU:
    def _setup_case(self, tmp_path):
        ev_dir = tmp_path / "ev"
        case_dir = tmp_path / "case"
        ev_dir.mkdir()
        case_dir.mkdir()
        (ev_dir / "a.txt").write_text("alpha", encoding="utf-8")

        identity = IdentityManager(str(case_dir / "keys"))
        identity.load_or_generate_keys(TEST_PASSPHRASE)

        db = CaseDatabase(str(case_dir / "case.db"))
        db.set_metadata("case_id", "TOCTOU-FULL")
        db.set_metadata("source_path", str(ev_dir))
        create_baseline(get_vfs(str(ev_dir)), db)
        (case_dir / "report.html").write_text("<html>ok</html>", encoding="utf-8")
        return ev_dir, case_dir, db, identity

    def test_new_file_after_scan_aborts_exit_10(self, tmp_path):
        ev_dir, case_dir, db, identity = self._setup_case(tmp_path)
        (ev_dir / "injected.txt").write_text("added later", encoding="utf-8")
        with patch("core.export.TSAClient.request_timestamp", return_value=None):
            with pytest.raises(SystemExit) as exc:
                ExportManager(db, identity, str(case_dir)).create_bundle()
        db.close()
        assert exc.value.code == 10

    def test_missing_file_after_scan_aborts_exit_10(self, tmp_path):
        ev_dir, case_dir, db, identity = self._setup_case(tmp_path)
        (ev_dir / "a.txt").unlink()
        with patch("core.export.TSAClient.request_timestamp", return_value=None):
            with pytest.raises(SystemExit) as exc:
                ExportManager(db, identity, str(case_dir)).create_bundle()
        db.close()
        assert exc.value.code == 10

    def test_modified_file_after_scan_aborts_exit_10(self, tmp_path):
        ev_dir, case_dir, db, identity = self._setup_case(tmp_path)
        (ev_dir / "a.txt").write_text("tampered", encoding="utf-8")
        with patch("core.export.TSAClient.request_timestamp", return_value=None):
            with pytest.raises(SystemExit) as exc:
                ExportManager(db, identity, str(case_dir)).create_bundle()
        db.close()
        assert exc.value.code == 10

    def test_missing_source_path_aborts_exit_10(self, tmp_path):
        _, case_dir, db, identity = self._setup_case(tmp_path)
        db._conn.execute("DELETE FROM case_metadata WHERE key = 'source_path'")
        db._conn.commit()
        with patch("core.export.TSAClient.request_timestamp", return_value=None):
            with pytest.raises(SystemExit) as exc:
                ExportManager(db, identity, str(case_dir)).create_bundle()
        db.close()
        assert exc.value.code == 10

    def test_unopenable_vfs_aborts_exit_10(self, tmp_path):
        _, case_dir, db, identity = self._setup_case(tmp_path)
        db.set_metadata("source_path", str(tmp_path / "does_not_exist"))
        with patch("core.export.TSAClient.request_timestamp", return_value=None):
            with pytest.raises(SystemExit) as exc:
                ExportManager(db, identity, str(case_dir)).create_bundle()
        db.close()
        assert exc.value.code == 10

    def test_baseline_error_aborts_exit_10(self, tmp_path):
        _, case_dir, db, identity = self._setup_case(tmp_path)
        db.log_event("BASELINE_ERROR", "failed to read locked.bin", actor="SYSTEM")
        with patch("core.export.TSAClient.request_timestamp", return_value=None):
            with pytest.raises(SystemExit) as exc:
                ExportManager(db, identity, str(case_dir)).create_bundle()
        db.close()
        assert exc.value.code == 10


# ── 4. Signer pinning ────────────────────────────────────────────────────────

class TestSignerPinning:
    def test_neither_flag_exits_11(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        res = _run_verify(extracted, extracted / "investigator.pub")
        assert res.returncode == 11, f"Expected 11, got {res.returncode}\n{res.stdout}\n{res.stderr}"

    def test_wrong_fingerprint_exits_11(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", "0" * 64])
        assert res.returncode == 11, f"Expected 11, got {res.returncode}\n{res.stdout}"

    def test_matching_fingerprint_exits_0(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", info["fingerprint"]])
        assert res.returncode == 0, f"Expected 0, got {res.returncode}\n{res.stdout}"
        assert "SIGNER UNAUTHENTICATED" not in res.stdout

    def test_allow_unpinned_warns_and_exits_0(self, tmp_path):
        info = _make_clean_case(tmp_path)
        extracted = _extract_bundle(info["bundle_path"], tmp_path / "ext")
        res = _run_verify(extracted, extracted / "investigator.pub", ["--allow-unpinned"])
        assert res.returncode == 0, f"Expected 0, got {res.returncode}\n{res.stdout}"
        assert "INTERNALLY CONSISTENT; SIGNER UNAUTHENTICATED" in res.stdout

    def test_init_prints_public_key_fingerprint(self, tmp_path):
        case_dir = tmp_path / "init_case"
        res = subprocess.run(
            [
                sys.executable, MAIN_PY, "init",
                "--case-id", "INIT-FP-001",
                "--output", str(case_dir),
                "--investigator-name", "Alice",
                "--passphrase", "pw123",
            ],
            cwd=REPO_ROOT, capture_output=True, text=True
        )
        assert res.returncode == 0, res.stderr
        identity = IdentityManager(str(case_dir / "keys"))
        identity.load_or_generate_keys(b"pw123")
        expected_fp = identity.get_public_key_fingerprint()
        combined = res.stdout + "\n" + res.stderr
        assert expected_fp in combined, f"Expected fingerprint {expected_fp} in output:\n{combined}"


# ── 5. Timestamp the finished seal.json ──────────────────────────────────────

class TestSealTimestamping:
    def test_tsa_receives_exact_seal_json_bytes_and_no_post_snapshot_logs(self, tmp_path):
        ev_dir = tmp_path / "ev"
        case_dir = tmp_path / "case"
        ev_dir.mkdir()
        case_dir.mkdir()
        (ev_dir / "sample.txt").write_text("evidence", encoding="utf-8")

        identity = IdentityManager(str(case_dir / "keys"))
        identity.load_or_generate_keys(TEST_PASSPHRASE)

        db = CaseDatabase(str(case_dir / "case.db"))
        db.set_metadata("case_id", "TSA-SEAL-001")
        db.set_metadata("source_path", str(ev_dir))
        create_baseline(get_vfs(str(ev_dir)), db)
        TimelineEngine(db, str(case_dir)).build_timeline()
        (case_dir / "report.html").write_text("<html>report</html>", encoding="utf-8")

        captured = {}
        fake_token = b"FAKE_RFC3161_DER_TOKEN"

        def fake_request(data):
            captured["data"] = data
            return fake_token

        with patch("core.export.TSAClient.request_timestamp", side_effect=fake_request):
            bundle_path = ExportManager(db, identity, str(case_dir)).create_bundle()

        seal_bytes = (case_dir / "seal.json").read_bytes()
        assert captured.get("data") == seal_bytes, "TSA request must cover exact finished seal.json bytes"

        # Manifest must include seal_tsa.tsr matching fake_token
        manifest = json.loads((case_dir / "manifest.json").read_text(encoding="utf-8"))
        assert "seal_tsa.tsr" in manifest["files"]
        assert manifest["files"]["seal_tsa.tsr"] == hashlib.sha256(fake_token).hexdigest()

        # Verify bundle passes with pinned fingerprint (proves no post-snapshot custody events broke log_root)
        fp = identity.get_public_key_fingerprint()
        db.close()

        extracted = _extract_bundle(bundle_path, tmp_path / "ext")
        res = _run_verify(extracted, extracted / "investigator.pub", ["--expect-fingerprint", fp])
        assert res.returncode == 0, f"Expected 0, got {res.returncode}\n{res.stdout}"
        assert "NOT cryptographically verified" in res.stdout

        # Ensure custody_events has TSA_REQUESTED and no post-seal TSA_ANCHORED/FAILED/DEGRADED
        conn = sqlite3.connect(str(case_dir / "case.db"))
        actions = [r[0] for r in conn.execute("SELECT action FROM custody_events ORDER BY id ASC").fetchall()]
        conn.close()
        assert "TSA_REQUESTED" in actions
        assert actions[-1] == "TSA_REQUESTED"

    def test_stale_tsa_token_deleted_on_export(self, tmp_path):
        ev_dir = tmp_path / "ev"
        case_dir = tmp_path / "case"
        ev_dir.mkdir()
        case_dir.mkdir()
        (ev_dir / "sample.txt").write_text("evidence", encoding="utf-8")

        identity = IdentityManager(str(case_dir / "keys"))
        identity.load_or_generate_keys(TEST_PASSPHRASE)

        db = CaseDatabase(str(case_dir / "case.db"))
        db.set_metadata("case_id", "TSA-STALE-001")
        db.set_metadata("source_path", str(ev_dir))
        create_baseline(get_vfs(str(ev_dir)), db)
        TimelineEngine(db, str(case_dir)).build_timeline()
        (case_dir / "report.html").write_text("<html>report</html>", encoding="utf-8")

        # Plant a stale seal_tsa.tsr from a previous run
        stale_tsr = case_dir / "seal_tsa.tsr"
        stale_tsr.write_bytes(b"STALE_OLD_TOKEN")

        with patch("core.export.TSAClient.request_timestamp", return_value=None):
            bundle_path = ExportManager(db, identity, str(case_dir)).create_bundle()
        db.close()

        assert not stale_tsr.exists(), "Stale seal_tsa.tsr must be deleted at start of export"
        with zipfile.ZipFile(bundle_path, "r") as zf:
            assert "seal_tsa.tsr" not in zf.namelist()
