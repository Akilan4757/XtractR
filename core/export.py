import os
import json
import base64
import zipfile
import shutil
import hashlib
import logging
from .database import CaseDatabase
from .crypto import IdentityManager
from .integrity import (
    compute_merkle_root, hash_file, hash_artifact,
    compute_system_root, canonical_json
)
from .time_provider import TimeProvider
from .tsa import TSAClient

logger = logging.getLogger("xtractr.export")

TOOL_VERSION = "1.1.0"
SCHEMA_VERSION = "3.0.0"


class ExportManager:
    def __init__(self, db: CaseDatabase, identity: IdentityManager, case_dir: str):
        self.db = db
        self.identity = identity
        self.case_dir = case_dir
        self.export_dir = os.path.join(self.case_dir, "exports")
        os.makedirs(self.export_dir, exist_ok=True)

    def create_bundle(self):
        case_id = self.db.get_metadata("case_id")
        timestamp_str = str(TimeProvider.now_ms())
        bundle_name = f"{case_id}_xtractr_bundle_{timestamp_str}.zip"
        bundle_path = os.path.join(self.export_dir, bundle_name)

        logger.info(f"Creating Sealed Export Bundle: {bundle_path}")

        # Remove any stale TSA token from a previous export attempt
        tsa_token_path = os.path.join(self.case_dir, "seal_tsa.tsr")
        if os.path.exists(tsa_token_path):
            os.unlink(tsa_token_path)

        # ── STEP 1: TOCTOU guard — before any hashing ────────────────────────
        toctou_passed = self._verify_evidence_integrity()
        if not toctou_passed:
            logger.critical("TOCTOU_TAMPER_DETECTED: Evidence integrity check failed at export time!")
            self.db.log_event("TOCTOU_TAMPER_DETECTED", "Evidence re-hash failed at export time", actor="SYSTEM")
            raise SystemExit(10)

        # ── STEP 2: Log TSA intent BEFORE computing any Merkle roots ─────────
        # All custody log_event writes MUST happen before the log snapshot below.
        self.db.log_event(
            "TSA_REQUESTED",
            "RFC 3161 timestamp will be requested over finished seal.json",
            actor="SYSTEM"
        )

        # ── STEP 3: Snapshot DB state for Merkle computations ────────────────
        # All log writes are done.  Now snapshot the DB with a read-only cursor.
        cursor = self.db._conn.cursor()

        # Evidence root
        cursor.execute("SELECT sha256 FROM baseline_files ORDER BY path ASC")
        evidence_hashes = [row[0] for row in cursor.fetchall()]
        evidence_root = compute_merkle_root(evidence_hashes)

        # Artifact Merkle root
        cursor.execute("""
            SELECT artifact_type, source_path, output_path, sha256,
                   plugin_name, plugin_version, timestamp_utc, details, actor
            FROM derived_artifacts ORDER BY id ASC
        """)
        artifact_rows = cursor.fetchall()
        artifact_hashes = []
        for row in artifact_rows:
            art_dict = {
                "artifact_type": row[0],
                "source_path": row[1],
                "output_path": row[2],
                "sha256": row[3],
                "plugin_name": row[4],
                "plugin_version": row[5],
                "timestamp_utc": row[6],
                "details": row[7],
                "actor": row[8],
            }
            artifact_hashes.append(hash_artifact(art_dict))
        artifact_root = compute_merkle_root(artifact_hashes)

        # Log Merkle root — includes TSA events logged above
        cursor.execute("""
            SELECT timestamp_utc, action, details, source_hash,
                   prev_event_hash, this_event_hash, actor
            FROM custody_events ORDER BY id ASC
        """)
        log_rows = cursor.fetchall()
        log_hashes = []
        for row in log_rows:
            log_entry = {
                "timestamp_utc": row[0],
                "action": row[1],
                "details": row[2],
                "source_hash": row[3],
                "prev_event_hash": row[4],
                "this_event_hash": row[5],
                "actor": row[6],
            }
            log_hashes.append(
                hashlib.sha256(canonical_json(log_entry)).hexdigest()
            )
        log_root = compute_merkle_root(log_hashes)

        system_root = compute_system_root(artifact_root, log_root)

        # Parser version manifest
        cursor.execute("""
            SELECT plugin_name, plugin_source_hash
            FROM plugin_runs ORDER BY plugin_name ASC
        """)
        parser_manifest = {}
        for row in cursor.fetchall():
            parser_manifest[row[0]] = row[1] or "UNKNOWN"

        build_hash = hashlib.sha256(
            canonical_json(parser_manifest)
        ).hexdigest()

        cursor.execute("""
            SELECT DISTINCT execution_id FROM plugin_runs
            ORDER BY execution_id ASC LIMIT 1
        """)
        exec_row = cursor.fetchone()
        execution_id = exec_row[0] if exec_row else "UNKNOWN"

        # ── STEP 4: Build and sign the seal ──────────────────────────────────
        signed_payload = {
            "system_root": system_root,
            "artifact_root": artifact_root,
            "log_root": log_root,
            "evidence_root": evidence_root,
            "case_id": case_id,
            "execution_id": execution_id,
            "investigator_fingerprint": self.identity.get_public_key_fingerprint(),
            "parser_version_manifest": parser_manifest,
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "build_hash": build_hash,
            "timestamp_utc": TimeProvider.now_ms(),
            "artifact_count": len(artifact_hashes),
            "log_entry_count": len(log_hashes),
            "baseline_file_count": len(evidence_hashes),
            "algorithm": "SHA256",
        }

        payload_bytes = canonical_json(signed_payload)
        signature_raw = self.identity.sign_data(payload_bytes)
        signature_b64 = base64.b64encode(signature_raw).decode('ascii')

        seal_data = dict(signed_payload)
        seal_data["signature"] = signature_b64

        seal_bytes = canonical_json(seal_data)
        seal_path = os.path.join(self.case_dir, "seal.json")
        with open(seal_path, "wb") as f:
            f.write(seal_bytes)

        # Request RFC 3161 timestamp over the finished seal.json bytes (NOT a pre-hashed digest).
        # Do NOT write any custody_events after the log snapshot above.
        try:
            tsa_token = TSAClient().request_timestamp(seal_bytes)
            if tsa_token:
                TSAClient.save_token(tsa_token, tsa_token_path)
            else:
                logger.warning("External TSA timestamp unavailable — continuing without seal_tsa.tsr")
        except Exception as e:
            logger.warning(f"TSA anchoring failed (non-fatal): {e}")

        # ── STEP 5: Sign individual files ────────────────────────────────────
        self._sign_file("seal.json")
        self._sign_file("case.db")
        self._sign_file("report.html")

        ledger_basename = os.path.basename(self.db.get_ledger_path())
        ledger_src = self.db.get_ledger_path()
        ledger_dst = os.path.join(self.case_dir, ledger_basename)
        if os.path.exists(ledger_src) and ledger_src != ledger_dst:
            shutil.copy(ledger_src, ledger_dst)
        self._sign_file(ledger_basename)

        # ── STEP 6: Build manifest and ZIP ────────────────────────────────────
        files_to_pack = [
            "case.db", "case.db.sig",
            "seal.json", "seal.json.sig",
            "report.html", "report.html.sig",
            "timeline.json", "timeline.csv",
            ledger_basename, ledger_basename + ".sig",
        ]

        if os.path.exists(tsa_token_path):
            files_to_pack.append("seal_tsa.tsr")

        # Copy public key
        pub_key_src = self.identity.public_key_path
        pub_key_dst = os.path.join(self.case_dir, "investigator.pub")
        shutil.copy(pub_key_src, pub_key_dst)
        files_to_pack.append("investigator.pub")

        # Copy X.509 certificate if it exists
        cert_pem = self.identity.get_certificate_pem()
        if cert_pem:
            cert_dst = os.path.join(self.case_dir, "investigator.crt")
            with open(cert_dst, "wb") as f:
                f.write(cert_pem)
            files_to_pack.append("investigator.crt")

        manifest = {
            "case_id": case_id,
            "created_at": TimeProvider.now_ms(),
            "files": {}
        }

        for fname in sorted(files_to_pack):
            fpath = os.path.join(self.case_dir, fname)
            if os.path.exists(fpath):
                with open(fpath, "rb") as f:
                    manifest["files"][fname] = hash_file(f)
            else:
                logger.warning(f"Export Warning: Missing file {fname}")

        manifest_path = os.path.join(self.case_dir, "manifest.json")
        with open(manifest_path, "wb") as f:
            f.write(canonical_json(manifest))

        self._sign_file("manifest.json")
        files_to_pack.append("manifest.json")
        files_to_pack.append("manifest.json.sig")

        with zipfile.ZipFile(bundle_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for fname in sorted(files_to_pack):
                fpath = os.path.join(self.case_dir, fname)
                if os.path.exists(fpath):
                    zf.write(fpath, arcname=fname)

        logger.info(f"Bundle created: {bundle_path} ({len(log_hashes)} log events sealed)")
        return bundle_path

    def _verify_evidence_integrity(self) -> bool:
        """
        TOCTOU Elimination: Fail closed if baseline had errors, source_path is missing,
        VFS cannot be opened, or check_drift() reports any modified, missing, or new file.
        """
        from .baseline import check_drift
        from .ingest import get_vfs

        cursor = self.db._conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM custody_events WHERE action = 'BASELINE_ERROR'")
        baseline_errors = cursor.fetchone()[0]
        if baseline_errors > 0:
            logger.critical(f"TOCTOU ABORT: {baseline_errors} BASELINE_ERROR event(s) recorded during baseline")
            return False

        src = self.db.get_metadata("source_path")
        if not src:
            logger.critical("TOCTOU ABORT: No source_path recorded in case_metadata")
            return False

        try:
            vfs = get_vfs(src)
        except Exception as e:
            logger.critical(f"TOCTOU ABORT: Cannot reconstruct VFS for source_path '{src}': {e}")
            return False

        drift = check_drift(vfs, self.db)
        modified = drift.get("modified", [])
        missing = drift.get("missing", [])
        new_files = drift.get("new", [])

        if modified or missing or new_files:
            logger.critical(
                f"TOCTOU DRIFT DETECTED: modified={len(modified)}, missing={len(missing)}, new={len(new_files)}"
            )
            for item in modified:
                logger.critical(f"  MODIFIED: {item}")
            for item in missing:
                logger.critical(f"  MISSING: {item}")
            for item in new_files:
                logger.critical(f"  NEW: {item}")
            return False

        cursor.execute("SELECT COUNT(*) FROM baseline_files")
        baseline_count = cursor.fetchone()[0]
        logger.info(f"TOCTOU check passed: {baseline_count} files verified with no drift")
        self.db.log_event("TOCTOU_VERIFIED", f"All {baseline_count} evidence files re-hashed OK (no drift)", actor="SYSTEM")
        return True

    def _sign_file(self, filename):
        path = os.path.join(self.case_dir, filename)
        if not os.path.exists(path):
            return

        with open(path, "rb") as f:
            data = f.read()

        sig = self.identity.sign_data(data)

        with open(path + ".sig", "w") as f:
            f.write(sig.hex())
