"""
Tests for XtractR platform/category/profile/single-plugin selection,
AST metadata completeness, --auto detection, dry-run, and isolated execution.
"""
import json
import os
import sqlite3
import tempfile
import unittest

from core.database import CaseDatabase
from core.plugin_engine import PLUGIN_PROFILES, PluginEngine, load_profile_file
from core.vfs.directory import DirectoryVFS

PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "plugins"))


class TestPluginSelection(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "case.db")
        self.db = CaseDatabase(self.db_path)
        self.engine = PluginEngine(PLUGIN_DIR, self.db)

    def tearDown(self):
        self.db.close()
        self.tmpdir.cleanup()

    def test_all_plugins_have_unique_ids_and_valid_taxonomy(self):
        seen_ids = set()
        valid_costs = {"fast", "medium", "heavy"}
        self.assertGreaterEqual(len(self.engine.plugins), 25)
        for p in self.engine.plugins:
            self.assertTrue(p.ID, f"Missing ID on {p.NAME}")
            self.assertNotIn(p.ID, seen_ids, f"Duplicate plugin ID: {p.ID}")
            seen_ids.add(p.ID)
            self.assertGreaterEqual(len(p.PLATFORMS), 1, f"Missing PLATFORMS on {p.NAME}")
            self.assertTrue(p.CATEGORY, f"Missing CATEGORY on {p.NAME}")
            self.assertIn(p.COST, valid_costs, f"Invalid COST '{p.COST}' on {p.NAME}")

    def test_readonly_discovery_without_db(self):
        ro_engine = PluginEngine(PLUGIN_DIR, db=None)
        self.assertEqual(len(ro_engine.plugins), len(self.engine.plugins))
        mobile = ro_engine.list_plugins(platforms=["mobile"])
        self.assertTrue(any(item["id"] == "sms" for item in mobile))
        with self.assertRaises(RuntimeError):
            ro_engine.run_filtered(DirectoryVFS(self.tmpdir.name), include=["sms"])

    def test_platform_and_category_separation(self):
        mobile_ids = {p.ID for p in self.engine.resolve_plugins(platforms=["mobile"])}
        windows_ids = {p.ID for p in self.engine.resolve_plugins(platforms=["windows"])}
        cloud_ids = {p.ID for p in self.engine.resolve_plugins(platforms=["cloud"])}

        self.assertIn("sms", mobile_ids)
        self.assertIn("whatsapp", mobile_ids)
        self.assertIn("ios", mobile_ids)
        self.assertNotIn("windows", mobile_ids)

        self.assertIn("windows", windows_ids)
        self.assertIn("chrome", windows_ids)
        self.assertNotIn("sms", windows_ids)

        self.assertIn("linux-cloud", cloud_ids)
        self.assertIn("secrets", cloud_ids)
        self.assertNotIn("sms", cloud_ids)

        msg_ids = {p.ID for p in self.engine.resolve_plugins(categories=["messaging"])}
        self.assertTrue({"sms", "whatsapp", "telegram", "signal", "instagram"}.issubset(msg_ids))
        self.assertNotIn("chrome", msg_ids)

    def test_single_multi_exclude_and_typo_suggestion(self):
        only_sms = self.engine.resolve_plugins(include=["sms"])
        self.assertEqual([p.ID for p in only_sms], ["sms"])

        multi = self.engine.resolve_plugins(include=["sms,Chrome History Parser"])
        self.assertEqual({p.ID for p in multi}, {"sms", "chrome"})

        no_yara = self.engine.resolve_plugins(platforms=["windows"], exclude=["yara", "memory"])
        ids = {p.ID for p in no_yara}
        self.assertNotIn("yara", ids)
        self.assertNotIn("memory", ids)
        self.assertIn("windows", ids)

        with self.assertRaises(ValueError) as ctx:
            self.engine.resolve_plugins(include=["whastapp"])
        self.assertIn("whatsapp", str(ctx.exception))

        # Non-strict mode skips unknown tokens cleanly
        lenient = self.engine.resolve_plugins(include=["whastapp", "sms"], strict=False)
        self.assertEqual([p.ID for p in lenient], ["sms"])

    def test_profiles_and_custom_profile_file(self):
        for pname in PLUGIN_PROFILES:
            resolved = self.engine.resolve_plugins(profile=pname)
            self.assertGreaterEqual(len(resolved), 1, f"Profile '{pname}' matched 0 plugins")

        quick = {p.ID for p in self.engine.resolve_plugins(profile="quick-mobile")}
        self.assertIn("sms", quick)
        self.assertNotIn("yara", quick)
        self.assertNotIn("media", quick)

        prof_path = os.path.join(self.tmpdir.name, "custom_profile.json")
        with open(prof_path, "w", encoding="utf-8") as fh:
            json.dump({"include": ["sms", "calls"], "exclude": ["calls"]}, fh)
        pdata = load_profile_file(prof_path)
        self.assertEqual([p.ID for p in self.engine.resolve_plugins(profile_data=pdata)], ["sms"])

    def test_auto_detect_recommendations(self):
        ev_dir = os.path.join(self.tmpdir.name, "ev_auto")
        os.makedirs(ev_dir)
        for fname in ("mmssms.db", "History", "m365_audit.jsonl", "Security.evtx"):
            with open(os.path.join(ev_dir, fname), "wb") as fh:
                fh.write(b"x")
        rec = self.engine.recommend_plugins(DirectoryVFS(ev_dir))
        self.assertTrue({"sms", "chrome", "linux-cloud", "windows"}.issubset(set(rec)))
        self.assertNotIn("ios", rec)
        self.assertNotIn("pcap", rec)

    def test_single_plugin_isolated_run_and_dry_run(self):
        ev_dir = os.path.join(self.tmpdir.name, "ev_sms")
        os.makedirs(ev_dir)
        conn = sqlite3.connect(os.path.join(ev_dir, "mmssms.db"))
        conn.execute("CREATE TABLE sms (address TEXT, date INTEGER, body TEXT, type INTEGER, read INTEGER)")
        conn.execute("INSERT INTO sms VALUES ('+15550009999', 1700000000000, 'targeted run test', 1, 1)")
        conn.commit()
        conn.close()

        vfs = DirectoryVFS(ev_dir)

        # Dry run must execute nothing and write zero plugin_runs rows
        dry_arts = self.engine.run_filtered(vfs, include=["sms"], dry_run=True)
        self.assertEqual(dry_arts, [])
        count_after_dry = self.db._conn.execute("SELECT COUNT(*) FROM plugin_runs").fetchone()[0]
        self.assertEqual(count_after_dry, 0)

        # Real isolated run of ONLY sms plugin
        arts = self.engine.run_filtered(vfs, include=["sms"])
        self.assertEqual(len(arts), 1)
        self.assertEqual(arts[0].artifact_type, "SMS")

        runs = [r[0] for r in self.db._conn.execute("SELECT plugin_name FROM plugin_runs").fetchall()]
        self.assertEqual(runs, ["SMS Parser"])

        ev = self.db._conn.execute(
            "SELECT action, details FROM custody_events WHERE action = 'PLUGIN_RUN_FILTER'"
        ).fetchone()
        self.assertIsNotNone(ev)
        self.assertIn('"sms"', ev[1])


if __name__ == "__main__":
    unittest.main()
