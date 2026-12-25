import os
import sys
import json
import sqlite3
import pytest
import hashlib
import zipfile
import tempfile
import shutil

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.integrity import compute_merkle_root, canonical_json
from core.database import CaseDatabase
from core.crypto import IdentityManager
from core.vfs.directory import DirectoryVFS
from core.vfs.archive import ArchiveVFS
from core.plugin_engine import PluginEngine
from core.plugin_interface import BasePlugin, Artifact
from core.correlation import CorrelationEngine
from core.export import ExportManager
import xtractr_verify

# 1. Merkle Tree Root Validation (§8.1)
def test_merkle_domain_separation_and_odd_leaves():
    # Odd number of leaves: odd leaf should pass up directly without duplicate padding
    # Domain separated: leaf prefixed with 0x00, node prefixed with 0x01
    hashes = ["a" * 64, "b" * 64, "c" * 64]
    
    # Let's manually calculate expected
    leaf_a = hashlib.sha256(b"\x00" + bytes.fromhex("a" * 64)).digest()
    leaf_b = hashlib.sha256(b"\x00" + bytes.fromhex("b" * 64)).digest()
    leaf_c = hashlib.sha256(b"\x00" + bytes.fromhex("c" * 64)).digest()
    node_ab = hashlib.sha256(b"\x01" + leaf_a + leaf_b).digest()
    expected = hashlib.sha256(b"\x01" + node_ab + leaf_c).hexdigest()
    
    computed = compute_merkle_root(hashes)
    assert computed == expected
    assert compute_merkle_root(hashes) != compute_merkle_root(list(reversed(hashes)))
    assert compute_merkle_root(hashes) != compute_merkle_root(hashes + [hashes[-1]])

# 2. Static AST Plugin Discovery & TOCTOU Protection (§4.1)
def test_static_discovery_no_parent_import(tmp_path):
    # Verify that PluginEngine discovery does not import module in parent process
    plugin_file = tmp_path / "mock_plugin_parser.py"
    plugin_file.write_text("""
import sys
# If imported, this top-level print will execute or write to sys
print("MOCK_PLUGIN_IMPORTED")
class MockPluginParser:
    NAME = "Mock AST Parser"
    VERSION = "2.0.0"
""")
    # Construct PluginEngine and discover
    db_path = tmp_path / "case.db"
    db = CaseDatabase(str(db_path))
    engine = PluginEngine(str(tmp_path), db)
    
    # Ensure the class name, name and version are statically parsed
    plugins = engine.plugins
    assert len(plugins) == 1
    p_info = plugins[0]
    assert p_info.NAME == "Mock AST Parser"
    assert p_info.VERSION == "2.0.0"
    
    # Ensure no print output or sys.modules inclusion in parent
    assert "mock_plugin_parser" not in sys.modules
    db.close()

# 3. SQLite RO mode & Schema Validation (§3.3)
def test_sqlite_readonly_and_schema_validation(tmp_path):
    # Setup database with a table
    db_path = tmp_path / "evidence.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE foo (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO foo VALUES (1, 'bar')")
    conn.commit()
    conn.close()
    
    vfs = DirectoryVFS(str(tmp_path))
    
    class TestPlugin(BasePlugin):
        NAME = "Test RO Plugin"
        VERSION = "1.0"
        def can_parse(self, vfs): return True
        def parse(self, vfs, context): return []
        
    plugin = TestPlugin()
    
    # 1. Assert required tables logic triggers OperationalError if missing
    with pytest.raises(sqlite3.OperationalError) as exc_info:
        with plugin.open_evidence_db(vfs, "evidence.db", ["missing_table"]) as c:
            pass
    assert "missing_table" in str(exc_info.value)
    
    # 2. Assert read-only URI blocks write operations
    with plugin.open_evidence_db(vfs, "evidence.db", ["foo"]) as c:
        with pytest.raises(sqlite3.OperationalError):
            c.execute("INSERT INTO foo VALUES (2, 'baz')")
            c.commit()

# 4. Passphrase Override & Identity Keys loading (§4.4)
def test_identity_manager_passphrase_override(tmp_path):
    key_dir = tmp_path / "keys"
    id_mgr = IdentityManager(str(key_dir))
    
    # Set XTRACTR_PASSPHRASE environment variable
    os.environ["XTRACTR_PASSPHRASE"] = "my_secret_phrase"
    try:
        # Load or generate keys should succeed non-interactively using the env variable
        success = id_mgr.load_or_generate_keys()
        assert success
        assert os.path.exists(key_dir / "investigator.pem")
        
        # Verify signing/verification works
        data = b"test payload"
        sig = id_mgr.sign_data(data)
        assert id_mgr.verify_signature(sig, data)
    finally:
        if "XTRACTR_PASSPHRASE" in os.environ:
            del os.environ["XTRACTR_PASSPHRASE"]

# 5. VFS Traversal Sibling Protection (§4.5)
def test_directory_vfs_sibling_traversal(tmp_path):
    dir1 = tmp_path / "case1"
    dir2 = tmp_path / "case12"
    dir1.mkdir()
    dir2.mkdir()
    
    (dir2 / "secret.txt").write_text("secret_data")
    
    vfs = DirectoryVFS(str(dir1))
    
    # Attempting to escape case1 via sibling prefix case12 must raise PermissionError
    with pytest.raises(PermissionError):
        vfs.read_bytes("../case12/secret.txt")

# 6. Decompression cumulative bomb guard (§4.7)
def test_archive_decompression_bomb_guard(tmp_path):
    zip_path = tmp_path / "test_bomb.zip"
    
    # Create a zip containing a highly compressed file
    with zipfile.ZipFile(zip_path, "w") as z:
        z.writestr("large_file.txt", "A" * (20 * 1024 * 1024)) # 20MB uncompressed
        
    vfs = ArchiveVFS(str(zip_path))
    # Cumulative extraction limits are enforced in walk / open.
    # Set a tiny cumulative read limit (e.g. 5MB) on the VFS to trigger the guard.
    vfs.max_cumulative_bytes = 5 * 1024 * 1024
    
    # Walking and opening should trigger size limits
    with pytest.raises(ValueError) as exc_info:
        # Read the file to trigger cumulative overflow
        vfs.read_bytes("large_file.txt")
    assert "MAX_CUMULATIVE_BYTES exceeded" in str(exc_info.value)

# 7. Correlation Analysis & Suspicious Gaps (§3.2)
def test_correlation_and_gaps_persistence(tmp_path):
    db_path = tmp_path / "case.db"
    db = CaseDatabase(str(db_path))
    
    # Insert derived artifacts with > 6 hours gap
    ts1 = 1000000000000 # 2001-09-09
    ts2 = ts1 + (7 * 60 * 60 * 1000) # 7 hours later
    
    cursor = db._conn.cursor()
    cursor.execute("""
        INSERT INTO derived_artifacts (execution_id, artifact_type, source_path, sha256, plugin_name, plugin_version, timestamp_utc, details, actor)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, ("exec_id", "SMS", "src", "hash1", "p", "v", ts1, json.dumps({"body": "hi"}), "actor1"))
    cursor.execute("""
        INSERT INTO derived_artifacts (execution_id, artifact_type, source_path, sha256, plugin_name, plugin_version, timestamp_utc, details, actor)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, ("exec_id", "SMS", "src", "hash2", "p", "v", ts2, json.dumps({"body": "bye"}), "actor2"))
    db._conn.commit()
    
    engine = CorrelationEngine(db)
    results = engine.run_correlations()
    
    # Assert gap of > 6 hours detected
    assert len(results["suspicious_gaps"]) == 1
    gap = results["suspicious_gaps"][0]
    assert gap["gap_duration_seconds"] == 7 * 3600
    
    db.close()

# 8. Export Atomicity & Rollback (§7.2)
def test_export_atomicity_and_rollback(tmp_path):
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    (evidence_dir / "file1.txt").write_text("Hello")
    
    db_path = case_dir / "case.db"
    db = CaseDatabase(str(db_path))
    db.set_metadata("case_id", "TEST_CASE")
    db.set_metadata("source_path", str(evidence_dir))
    
    # Add a file to baseline
    db.add_baseline_file("file1.txt", 5, 12345, "old_hash")
    
    # Setup key pair
    key_dir = case_dir / "keys"
    id_mgr = IdentityManager(str(key_dir))
    os.environ["XTRACTR_PASSPHRASE"] = "my_secret_phrase"
    id_mgr.load_or_generate_keys()
    
    # Create partial artifact report file
    (case_dir / "report.html").write_text("<html></html>")
    
    exporter = ExportManager(db, id_mgr, str(case_dir))
    
    # Running exporter should fail because file1.txt's real hash (computed from "Hello")
    # doesn't match the baseline hash "old_hash".
    with pytest.raises(SystemExit) as exc_info:
        exporter.create_bundle()
    assert exc_info.value.code == 10
    
    # Assert rollback occurred: no seal.json, manifest.json, or other export artifacts left in case_dir
    assert not os.path.exists(case_dir / "seal.json")
    assert not os.path.exists(case_dir / "seal.json.sig")
    assert not os.path.exists(case_dir / "manifest.json")
    
    db.close()
    if "XTRACTR_PASSPHRASE" in os.environ:
        del os.environ["XTRACTR_PASSPHRASE"]

# 9. Artifact reference_hash Population (§8.3)
def test_artifact_reference_hash_population(tmp_path):
    db_path = tmp_path / "case.db"
    db = CaseDatabase(str(db_path))
    
    # Write test plugin directly to real plugins directory to avoid namespace issues
    real_plugin_dir = os.path.abspath(os.path.join(os.path.dirname(os.path.dirname(__file__)), "plugins"))
    test_plugin_path = os.path.join(real_plugin_dir, "whatsapp_dummy_test.py")
    
    plugin_code = """
import sqlite3
from core.plugin_interface import BasePlugin, Artifact

class WhatsAppDummyTest(BasePlugin):
    NAME = "WhatsApp Dummy Test"
    VERSION = "1.0"
    def can_parse(self, vfs):
        return vfs.is_file("evidence.db")
    def parse(self, vfs, context):
        with self.open_evidence_db(vfs, "evidence.db") as conn:
            return [Artifact(
                artifact_id="dummy_art_1",
                artifact_type="SMS",
                source_path="evidence.db",
                timestamp_utc=12345,
                parser_name=self.NAME,
                parser_version=self.VERSION,
                actor="me",
                details={"body": "hello"}
            )]
"""
    try:
        with open(test_plugin_path, "w") as f:
            f.write(plugin_code)
            
        evidence_dir = tmp_path / "evidence"
        evidence_dir.mkdir()
        ev_db = evidence_dir / "evidence.db"
        conn = sqlite3.connect(ev_db)
        conn.execute("CREATE TABLE dummy (id INT)")
        conn.commit()
        conn.close()
        
        with open(ev_db, "rb") as f:
            expected_hash = hashlib.sha256(f.read()).hexdigest()
            
        vfs = DirectoryVFS(str(evidence_dir))
        
        os.environ["XTRACTR_PASSPHRASE"] = "my_secret_phrase"
        engine = PluginEngine(real_plugin_dir, db)
        artifacts = engine.run_all(vfs)
        
        # Filter artifacts to find the dummy test one
        dummy_arts = [a for a in artifacts if a.parser_name == "WhatsApp Dummy Test"]
        assert len(dummy_arts) == 1
        assert dummy_arts[0].reference_hash == expected_hash
    finally:
        if os.path.exists(test_plugin_path):
            try:
                os.unlink(test_plugin_path)
            except Exception:
                pass
        db.close()
        if "XTRACTR_PASSPHRASE" in os.environ:
            del os.environ["XTRACTR_PASSPHRASE"]
