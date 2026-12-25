"""
End-to-end tests for XtractR's expanded cross-platform DFIR suite:
Windows, Memory, PCAP/DNS, Linux/Cloud, Deep Chromium, Email/Docs,
Bulk IOC Carver, iOS SQLite, ATT&CK Navigator, Job Queue, Assets, and MCP.
"""
import io
import json
import os
import socket
import sqlite3
import struct
import tempfile
import unittest
import zipfile

from core.asset_manager import inspect_environment
from core.attack_navigator import export_attack_layer
from core.database import CaseDatabase
from core.job_queue import JobQueueManager
from core.mcp_server import XtractRMCPServer
from core.vfs.directory import DirectoryVFS
from plugins.bulk_ioc_carver import BulkIOCCarverPlugin
from plugins.chromium_deep_parser import ChromiumDeepParser
from plugins.ios_artifacts_parser import iOSArtifactsParser
from plugins.linux_cloud_parser import LinuxCloudParser
from plugins.mailbox_doc_parser import MailboxDocParser
from plugins.memory_analyzer import MemoryAnalyzerPlugin
from plugins.pcap_analyzer import PcapAnalyzerPlugin
from plugins.windows_artifacts import WindowsArtifactsPlugin


def _build_synthetic_dns_pcap(domain: str = "c2.example.org") -> bytes:
    """Construct a minimal valid little-endian PCAP containing one Ethernet/IPv4/UDP DNS query."""
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    dns_payload = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    udp_hdr = struct.pack("!HHHH", 55555, 53, 8 + len(dns_payload), 0)
    ip_total = 20 + len(udp_hdr) + len(dns_payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, ip_total, 1, 0, 64, 17, 0,
        socket.inet_aton("10.0.0.5"),
        socket.inet_aton("8.8.8.8"),
    )
    eth_hdr = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800)
    frame = eth_hdr + ip_hdr + udp_hdr + dns_payload

    pcap_global = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt_hdr = struct.pack("<IIII", 1700000000, 0, len(frame), len(frame))
    return pcap_global + pkt_hdr + frame


class TestFullDFIRSuite(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.ev_dir = os.path.join(self.tmpdir.name, "ev")
        os.makedirs(self.ev_dir)
        self.db_path = os.path.join(self.tmpdir.name, "case.db")
        self.db = CaseDatabase(self.db_path)
        self.db.set_metadata("case_id", "CASE_DFIR_ALL")

    def tearDown(self):
        self.db.close()
        self.tmpdir.cleanup()

    def test_windows_memory_pcap_linux_cloud(self):
        # Windows EVTX XML export + Registry hive header
        with open(os.path.join(self.ev_dir, "sec.evtx.xml"), "w", encoding="utf-8") as fh:
            fh.write("<Event><System><EventID>4624</EventID><Channel>Security</Channel><Computer>HOST1</Computer><TimeCreated SystemTime='2025-01-01T00:00:00Z'/></System></Event>")
        with open(os.path.join(self.ev_dir, "SAM"), "wb") as fh:
            fh.write(b"regf" + b"\x00" * 64)

        # Memory dump with embedded URL
        with open(os.path.join(self.ev_dir, "dump.mem"), "wb") as fh:
            fh.write(b"\x00" * 64 + b"https://beacon.example.net/api" + b"\x00" * 64)

        # PCAP with DNS query
        with open(os.path.join(self.ev_dir, "cap.pcap"), "wb") as fh:
            fh.write(_build_synthetic_dns_pcap("c2.example.org"))

        # Linux auth.log + M365 cloud audit JSONL
        with open(os.path.join(self.ev_dir, "auth.log"), "w", encoding="utf-8") as fh:
            fh.write("Jan 1 00:00:01 box sshd[1]: Failed password for invalid user admin from 198.51.100.9 port 22\n")
        with open(os.path.join(self.ev_dir, "m365_audit.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"UserId": "alice@corp.test", "Operation": "New-InboxRule", "Parameters": "forwarding"}) + "\n")

        vfs = DirectoryVFS(self.ev_dir)
        self.assertGreaterEqual(len(WindowsArtifactsPlugin().parse(vfs, {})), 2)
        self.assertGreaterEqual(len(MemoryAnalyzerPlugin().parse(vfs, {})), 1)
        pcap_arts = PcapAnalyzerPlugin().parse(vfs, {})
        self.assertEqual(len(pcap_arts), 1)
        self.assertEqual(pcap_arts[0].details["domain"], "c2.example.org")
        lc_arts = LinuxCloudParser().parse(vfs, {})
        self.assertGreaterEqual(len(lc_arts), 2)

    def test_chromium_docs_bulk_and_ios(self):
        # Chromium Bookmarks JSON
        bm_data = {"roots": {"bookmark_bar": {"children": [{"type": "url", "name": "Ex", "url": "https://ex.test"}]}}}
        with open(os.path.join(self.ev_dir, "Bookmarks"), "w", encoding="utf-8") as fh:
            json.dump(bm_data, fh)

        # Macro-enabled Office doc (.docm)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/vbaProject.bin", b"MACRO")
            zf.writestr("docProps/core.xml", "<core><dc:creator>mallory</dc:creator></core>")
        with open(os.path.join(self.ev_dir, "invoice.docm"), "wb") as fh:
            fh.write(buf.getvalue())

        # EML message
        with open(os.path.join(self.ev_dir, "phish.eml"), "w", encoding="utf-8") as fh:
            fh.write("From: attacker@evil.test\nTo: victim@corp.test\nSubject: Urgent\n\nClick here")

        # Raw binary for Bulk IOC Carver
        with open(os.path.join(self.ev_dir, "unalloc.bin"), "wb") as fh:
            fh.write(b"\xff\x00contact@evil.test\x00http://drop.example.com/a\x00203.0.113.7\x00")

        # iOS sms.db + Manifest.db
        sms = sqlite3.connect(os.path.join(self.ev_dir, "sms.db"))
        sms.execute("CREATE TABLE message (ROWID INTEGER, text TEXT, date INTEGER, is_from_me INTEGER)")
        sms.execute("INSERT INTO message VALUES (1, 'iOS hello', 700000000, 0)")
        sms.commit()
        sms.close()

        vfs = DirectoryVFS(self.ev_dir)
        self.assertEqual(len(ChromiumDeepParser().parse(vfs, {})), 1)
        doc_arts = MailboxDocParser().parse(vfs, {})
        self.assertTrue(any(a.artifact_type == "OFFICE_MACRO" for a in doc_arts))
        self.assertTrue(any(a.artifact_type == "EMAIL_MESSAGE" for a in doc_arts))
        self.assertGreaterEqual(len(BulkIOCCarverPlugin().parse(vfs, {})), 3)
        ios_arts = iOSArtifactsParser().parse(vfs, {})
        self.assertEqual(len(ios_arts), 1)
        self.assertGreater(ios_arts[0].timestamp_utc, 1_600_000_000_000)

    def test_attack_navigator_job_queue_assets_and_mcp(self):
        self.db._conn.execute(
            "INSERT INTO derived_artifacts (execution_id, artifact_type, source_path, output_path, sha256, "
            "plugin_name, plugin_version, timestamp_utc, details, actor) VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("e1", "CLOUD_AUDIT_ALERT", "m365.jsonl", "", "c" * 64, "lc", "1.0", 1700000000000,
             json.dumps({"rule_id": "CLOUD_INBOX_RULE"}), "alice"),
        )
        self.db._conn.commit()

        atk = export_attack_layer(self.db, self.tmpdir.name)
        self.assertGreaterEqual(atk["techniques_mapped"], 1)
        self.assertTrue(os.path.isfile(atk["output_path"]))

        jq = JobQueueManager(self.db_path, max_workers=2)
        bid = jq.submit_batch(
            [{"name": "t1", "params": {"x": 2}}, {"name": "t2", "params": {"x": 3}}],
            runner=lambda _n, p: p["x"] * 10,
        )
        summary = jq.get_batch_summary(batch_id=bid)
        self.assertEqual(summary["counts"].get("completed"), 2)

        env = inspect_environment()
        self.assertTrue(env["pure_python_ready"])

        mcp = XtractRMCPServer(self.db, self.tmpdir.name)
        init_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "xtractr-mcp")
        list_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertGreaterEqual(len(list_resp["result"]["tools"]), 6)
        call_resp = mcp.handle_request({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "get_artifact_counts", "arguments": {}},
        })
        self.assertFalse(call_resp["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
