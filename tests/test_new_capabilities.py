"""
Unit tests for XtractR's newly integrated core engines and forensic plugins.
"""
import json
import os
import sqlite3
import tempfile
import unittest

from core.classifier import classify_file, identify_bytes
from core.correlation import CorrelationEngine
from core.database import CaseDatabase
from core.ioc_exporter import export_iocs
from core.redactor import ReportRedactor, scan_text_for_secrets
from core.timeline import TimelineEngine, format_utc_iso
from core.vfs.directory import DirectoryVFS
from plugins.aosp_browser_parser import AOSPBrowserParser
from plugins.calendar_parser import CalendarParser
from plugins.downloads_parser import DownloadsParser
from plugins.secret_scanner import SecretScannerPlugin
from plugins.signal_parser import SignalParser
from plugins.sqlite_carver import SQLiteCarverPlugin


def _insert_artifact(db: CaseDatabase, art_type: str, actor: str, ts_ms: int, source: str, details: dict):
    db._conn.execute(
        """
        INSERT INTO derived_artifacts
        (execution_id, artifact_type, source_path, output_path, sha256, plugin_name,
         plugin_version, timestamp_utc, details, actor)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("exec1", art_type, source, "", "a" * 64, "test", "1.0", ts_ms, json.dumps(details), actor),
    )
    db._conn.commit()


class TestNewCapabilities(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "case.db")
        self.db = CaseDatabase(self.db_path)
        self.db.set_metadata("case_id", "TEST_CASE_01")

    def tearDown(self):
        self.db.close()
        self.tmpdir.cleanup()

    def test_fts5_search_and_report_staleness(self):
        self.assertTrue(self.db.get_report_staleness()["stale"])
        self.db.record_report_generated()
        self.assertFalse(self.db.get_report_staleness()["stale"])

        _insert_artifact(
            self.db,
            "SMS",
            "+15551234567",
            1700000000000,
            "mmssms.db",
            {"body": "Meet at harbor pier with encrypted usb"},
        )
        # Inserting a row must mark previous report stale
        self.assertTrue(self.db.get_report_staleness()["stale"])

        hits = self.db.search_artifacts(query="encrypted harbor")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["actor"], "+15551234567")

        counts = self.db.get_artifact_counts()
        self.assertEqual(counts.get("SMS"), 1)

    def test_classifier_magic_and_masquerade(self):
        self.assertEqual(identify_bytes(b"SQLite format 3\x00" + b"\x00" * 32), "sqlite")
        self.assertEqual(identify_bytes(b"PK\x03\x04test", "sample.apk"), "android_apk")
        self.assertEqual(identify_bytes(b"\x7fELF\x02\x01"), "elf_binary")

        fake_jpg = os.path.join(self.tmpdir.name, "photo.jpg")
        with open(fake_jpg, "wb") as fh:
            fh.write(b"MZ\x90\x00" + b"\x00" * 64)
        res = classify_file(fake_jpg)
        self.assertEqual(res.detected_kind, "pe_executable")
        self.assertTrue(res.is_masqueraded)
        self.assertIn("disguised_executable", res.flags)

    def test_redactor_and_secret_scanner(self):
        fake_key = "AKIA" + "0123456789ABCDEF"
        sample = f"env AWS_KEY={fake_key}\nuser=alice\n"
        hits = scan_text_for_secrets(sample)
        self.assertGreaterEqual(len(hits), 1)
        for h in hits:
            self.assertNotIn(fake_key, h.masked_preview)

        redactor = ReportRedactor()
        clean, count = redactor.redact_text(sample)
        self.assertGreaterEqual(count, 1)
        self.assertNotIn(fake_key, clean)
        self.assertIn("[REDACTED]", clean)

        ev_dir = os.path.join(self.tmpdir.name, "ev_secrets")
        os.makedirs(ev_dir)
        with open(os.path.join(ev_dir, "app.env"), "w", encoding="utf-8") as fh:
            fh.write(sample)
        vfs = DirectoryVFS(ev_dir)
        plugin = SecretScannerPlugin()
        self.assertTrue(plugin.can_parse(vfs))
        arts = plugin.parse(vfs, {})
        self.assertGreaterEqual(len(arts), 1)
        self.assertNotIn(fake_key, json.dumps(arts[0].details))

    def test_stix_and_csv_ioc_export(self):
        _insert_artifact(
            self.db,
            "CHROME_HISTORY",
            "DEVICE",
            1700000005000,
            "History",
            {"url": "https://evil-example.xyz/payload", "ip": "203.0.113.42", "email": "ops@evil-example.xyz"},
        )
        summary = export_iocs(self.db, self.tmpdir.name, "TEST_CASE_01")
        self.assertGreaterEqual(summary["total_iocs"], 3)
        self.assertTrue(os.path.isfile(summary["stix_path"]))
        self.assertTrue(os.path.isfile(summary["csv_path"]))

        with open(summary["stix_path"], "r", encoding="utf-8") as fh:
            bundle = json.load(fh)
        self.assertEqual(bundle["type"], "bundle")
        types = {o["type"] for o in bundle["objects"]}
        self.assertIn("identity", types)
        self.assertIn("indicator", types)

    def test_timeline_iso_and_correlation_window(self):
        base_ts = 1700000000000
        self.assertEqual(format_utc_iso(base_ts), "2023-11-14T22:13:20Z")

        _insert_artifact(self.db, "SMS", "+15550001111", base_ts, "mmssms.db", {"body": "ping"})
        _insert_artifact(self.db, "CALL_LOG", "+15550001111", base_ts + 60_000, "calllog.db", {"duration": 30})
        _insert_artifact(self.db, "CHROME_HISTORY", "DEVICE", base_ts + 120_000, "History", {"url": "https://example.com"})

        tl_path = TimelineEngine(self.db, self.tmpdir.name).build_timeline()
        with open(tl_path, "r", encoding="utf-8") as fh:
            events = json.load(fh)
        self.assertEqual(events[0]["timestamp_iso"], "2023-11-14T22:13:20Z")

        corr = CorrelationEngine(self.db)
        win = corr.correlate_time_window(base_ts + 60_000, window_minutes=5)
        self.assertEqual(win["total_events"], 3)
        self.assertEqual(set(win["sources_found"]), {"SMS", "CALL_LOG", "CHROME_HISTORY"})

        full = corr.run_correlations()
        self.assertGreaterEqual(len(full["cross_source_bursts"]), 1)

    def test_sqlite_carver_and_new_mobile_parsers(self):
        ev_dir = os.path.join(self.tmpdir.name, "ev_mobile")
        os.makedirs(ev_dir)

        # Build embedded SQLite DB inside a raw .bin file
        temp_db = os.path.join(self.tmpdir.name, "embedded.sqlite")
        c = sqlite3.connect(temp_db)
        c.execute("CREATE TABLE sms (id INTEGER, body TEXT)")
        c.execute("CREATE TABLE threads (id INTEGER)")
        c.execute("INSERT INTO sms VALUES (1, 'hidden')")
        c.commit()
        c.close()
        with open(temp_db, "rb") as fh:
            db_bytes = fh.read()
        with open(os.path.join(ev_dir, "phone_dump.bin"), "wb") as fh:
            fh.write(b"\x00" * 1024 + db_bytes + b"\xff" * 512)

        # Signal DB
        sig = sqlite3.connect(os.path.join(ev_dir, "signal.db"))
        sig.execute("CREATE TABLE message (_id INTEGER, date_sent INTEGER, date_received INTEGER, body TEXT, type INTEGER, thread_id INTEGER)")
        sig.execute("INSERT INTO message VALUES (1, 1700000000000, 1700000000000, 'signal hi', 1, 7)")
        sig.commit()
        sig.close()

        # Downloads DB
        dl = sqlite3.connect(os.path.join(ev_dir, "downloads.db"))
        dl.execute("CREATE TABLE downloads (_id INTEGER, uri TEXT, _data TEXT, title TEXT, mimetype TEXT, total_bytes INTEGER, lastmod INTEGER, status INTEGER)")
        dl.execute("INSERT INTO downloads VALUES (1, 'https://example.org/a.apk', '/sdcard/a.apk', 'a.apk', 'application/vnd.android.package-archive', 1024, 1700000001000, 200)")
        dl.commit()
        dl.close()

        # Calendar DB
        cal = sqlite3.connect(os.path.join(ev_dir, "calendar.db"))
        cal.execute("CREATE TABLE Events (_id INTEGER, title TEXT, dtstart INTEGER, dtend INTEGER, description TEXT, eventLocation TEXT, organizer TEXT)")
        cal.execute("INSERT INTO Events VALUES (1, 'Sync', 1700000002000, 1700003600000, 'meet', 'Room 2', 'alice@example.com')")
        cal.commit()
        cal.close()

        # AOSP browser2.db
        br = sqlite3.connect(os.path.join(ev_dir, "browser2.db"))
        br.execute("CREATE TABLE bookmarks (_id INTEGER, url TEXT, title TEXT, date INTEGER, visits INTEGER, bookmark INTEGER)")
        br.execute("INSERT INTO bookmarks VALUES (1, 'https://news.example.com', 'News', 1700000003000, 4, 0)")
        br.commit()
        br.close()

        vfs = DirectoryVFS(ev_dir)

        carver = SQLiteCarverPlugin()
        self.assertTrue(carver.can_parse(vfs))
        carved = carver.parse(vfs, {})
        self.assertEqual(len(carved), 1)
        self.assertEqual(carved[0].details["inferred_role"], "android_sms")
        self.assertEqual(carved[0].details["offset_bytes"], 1024)

        self.assertEqual(len(SignalParser().parse(vfs, {})), 1)
        self.assertEqual(len(DownloadsParser().parse(vfs, {})), 1)
        self.assertEqual(len(CalendarParser().parse(vfs, {})), 1)
        self.assertEqual(len(AOSPBrowserParser().parse(vfs, {})), 1)


if __name__ == "__main__":
    unittest.main()
