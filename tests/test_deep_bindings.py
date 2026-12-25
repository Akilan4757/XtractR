"""
Verification tests for XtractR's deep bindings:
- Streaming BaseVFS (iter_chunks with overlap, stream_sha256, get_local_path)
- Zero-copy mmap SQLite carving
- Binary EVTX chunk + record recovery carving
- Windows Registry regf header & persistence-hint reader
- Safe SQLCipher PRAGMA key escaping & graceful fallback
"""
import hashlib
import os
import sqlite3
import struct
import tempfile
import unittest

from core.registry_reader import filetime_to_iso, parse_regf_header, query_hive_keys
from core.sqlcipher_helper import _safe_pragma_key_sql, try_open_sqlcipher_db
from core.vfs.directory import DirectoryVFS
from plugins.sqlite_carver import SQLiteCarverPlugin
from plugins.windows_artifacts import WindowsArtifactsPlugin


def _build_synthetic_evtx(record_id: int = 42, filetime: int = 133444736000000000) -> bytes:
    """Build a minimal valid EVTX file header + one ElfChnk + one **\\x00\\x00 record."""
    hdr = bytearray(4096)
    hdr[0:8] = b"ElfFile\x00"
    struct.pack_into("<Q", hdr, 24, record_id + 1)  # next_record_id
    struct.pack_into("<H", hdr, 42, 1)  # chunk_count

    chunk = bytearray(65536)
    chunk[0:8] = b"ElfChnk\x00"

    # Event record at offset 512 inside chunk: magic (4) + size (4) + id (8) + filetime (8) + body + tail_size (4)
    rec_size = 64
    rec = bytearray(rec_size)
    rec[0:4] = b"\x2a\x2a\x00\x00"
    struct.pack_into("<I", rec, 4, rec_size)
    struct.pack_into("<Q", rec, 8, record_id)
    struct.pack_into("<Q", rec, 16, filetime)
    struct.pack_into("<I", rec, rec_size - 4, rec_size)
    chunk[512:512 + rec_size] = rec

    return bytes(hdr) + bytes(chunk)


def _build_synthetic_regf() -> bytes:
    """Build a minimal valid Windows Registry `regf` base block."""
    raw = bytearray(4096)
    raw[0:4] = b"regf"
    struct.pack_into("<II", raw, 4, 10, 9)  # dirty hive (seq mismatch)
    struct.pack_into("<Q", raw, 12, 133444736000000000)  # FILETIME
    struct.pack_into("<II", raw, 20, 1, 5)  # version 1.5
    name = "SOFTWARE".encode("utf-16le")
    raw[48:48 + len(name)] = name
    marker = rb"Microsoft\Windows\CurrentVersion\Run"
    raw[2048:2048 + len(marker)] = marker
    return bytes(raw)


class TestDeepBindings(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_streaming_vfs_and_local_path(self):
        sample = b"0123456789" * 100
        path = os.path.join(self.tmpdir.name, "stream.bin")
        with open(path, "wb") as fh:
            fh.write(sample)

        vfs = DirectoryVFS(self.tmpdir.name)
        self.assertEqual(vfs.get_local_path("stream.bin"), os.path.realpath(path))
        self.assertEqual(vfs.stream_sha256("stream.bin", chunk_size=128), hashlib.sha256(sample).hexdigest())

        chunks = list(vfs.iter_chunks("stream.bin", chunk_size=256, overlap=32))
        self.assertGreaterEqual(len(chunks), 4)
        # Second chunk must overlap tail of first chunk by 32 bytes
        self.assertEqual(chunks[1][0], 256 - 32)
        self.assertEqual(chunks[0][1][-32:], chunks[1][1][:32])

    def test_mmap_sqlite_carving(self):
        db_file = os.path.join(self.tmpdir.name, "inner.db")
        conn = sqlite3.connect(db_file)
        conn.execute("CREATE TABLE calls (id INTEGER, number TEXT)")
        conn.commit()
        conn.close()
        with open(db_file, "rb") as fh:
            db_bytes = fh.read()
        with open(os.path.join(self.tmpdir.name, "phone.bin"), "wb") as fh:
            fh.write(b"\x00" * 2048 + db_bytes + b"\x00" * 1024)

        vfs = DirectoryVFS(self.tmpdir.name)
        arts = SQLiteCarverPlugin().parse(vfs, {})
        self.assertEqual(len(arts), 1)
        self.assertEqual(arts[0].details["offset_bytes"], 2048)
        self.assertEqual(arts[0].details["inferred_role"], "android_calls")

    def test_evtx_binary_recovery_and_registry_reader(self):
        ev_dir = os.path.join(self.tmpdir.name, "win")
        os.makedirs(ev_dir)
        with open(os.path.join(ev_dir, "Security.evtx"), "wb") as fh:
            fh.write(_build_synthetic_evtx(record_id=77))
        with open(os.path.join(ev_dir, "SOFTWARE"), "wb") as fh:
            fh.write(_build_synthetic_regf())

        vfs = DirectoryVFS(ev_dir)
        arts = WindowsArtifactsPlugin().parse(vfs, {})
        recovered = [a for a in arts if a.artifact_type == "WINDOWS_EVENT_RECOVERED"]
        self.assertEqual(len(recovered), 1)
        self.assertEqual(recovered[0].details["record_id"], 77)
        self.assertTrue(recovered[0].details["time_created_iso"].startswith("2023-"))

        hive_arts = [a for a in arts if a.artifact_type == "WINDOWS_REGISTRY_HIVE"]
        self.assertEqual(len(hive_arts), 1)
        self.assertTrue(hive_arts[0].details["header"]["valid_regf"])
        self.assertTrue(hive_arts[0].details["header"]["dirty_hive"])
        self.assertEqual(hive_arts[0].details["header"]["embedded_name"], "SOFTWARE")

        reg_direct = query_hive_keys(os.path.join(ev_dir, "SOFTWARE"))
        self.assertEqual(reg_direct["header"]["version"], "1.5")
        self.assertIn("2023-", filetime_to_iso(133444736000000000))

    def test_sqlcipher_escaping_and_missing_driver(self):
        # Must escape single quotes properly to prevent SQL injection
        self.assertEqual(_safe_pragma_key_sql("p'a'ss"), "PRAGMA key = 'p''a''ss'")
        raw_hex = "a" * 64
        self.assertEqual(_safe_pragma_key_sql(raw_hex), f"PRAGMA key = \"x'{raw_hex}'\"")
        with self.assertRaises(ValueError):
            _safe_pragma_key_sql("not-hex", is_raw_hex=True)

        dummy_db = os.path.join(self.tmpdir.name, "enc.db")
        with open(dummy_db, "wb") as fh:
            fh.write(b"\x00" * 1024)
        res = try_open_sqlcipher_db(dummy_db, ["secret"])
        self.assertIn(res["status"], ("driver_missing", "locked", "unlocked"))


if __name__ == "__main__":
    unittest.main()
