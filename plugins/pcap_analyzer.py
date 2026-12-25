"""
Pure-Python Network Capture (PCAP / PCAPNG) & NetFlow Plugin — XtractR.

Zero `tshark`/`scapy` dependency. Parses Ethernet + IPv4 + TCP/UDP frames
directly from PCAP and PCAPNG files to extract DNS queries, HTTP Host/URI
requests, and connection metadata, plus detects NetFlow (`nfcapd.*`) files.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.pcap")

_PCAP_EXTS = (".pcap", ".pcapng", ".cap")
_HTTP_REQ_RE = re.compile(rb"^(?:GET|POST|PUT|HEAD|DELETE)\s+(\S+)\s+HTTP/1\.[01]\r?\n")
_HTTP_HOST_RE = re.compile(rb"(?im)^Host:\s*([^\r\n]+)")
_NFCAPD_RE = re.compile(r"^nfcapd\.\d{12}(?:\d{2})?$", re.IGNORECASE)
_MAX_PACKETS = 5000


def _decode_dns_name(payload: bytes, offset: int) -> str:
    labels: List[str] = []
    pos = offset
    length = len(payload)
    for _ in range(64):
        if pos >= length:
            break
        n = payload[pos]
        if n == 0:
            break
        if (n & 0xC0) == 0xC0:  # compression pointer
            break
        pos += 1
        if pos + n > length:
            break
        labels.append(payload[pos:pos + n].decode("ascii", errors="ignore"))
        pos += n
    return ".".join(labels)


def _parse_ipv4_frame(frame: bytes) -> Optional[Dict[str, Any]]:
    if len(frame) < 34:
        return None
    eth_type = struct.unpack_from("!H", frame, 12)[0]
    ip_off = 14
    if eth_type == 0x8100 and len(frame) >= 38:  # 802.1Q VLAN tag
        eth_type = struct.unpack_from("!H", frame, 16)[0]
        ip_off = 18
    if eth_type != 0x0800:
        return None

    ver_ihl = frame[ip_off]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if len(frame) < ip_off + ihl:
        return None

    proto = frame[ip_off + 9]
    src_ip = socket.inet_ntoa(frame[ip_off + 12:ip_off + 16])
    dst_ip = socket.inet_ntoa(frame[ip_off + 16:ip_off + 20])
    l4_off = ip_off + ihl

    if proto == 17 and len(frame) >= l4_off + 8:  # UDP
        src_port, dst_port = struct.unpack_from("!HH", frame, l4_off)
        payload = frame[l4_off + 8:]
        if (dst_port == 53 or src_port == 53) and len(payload) > 12:
            qname = _decode_dns_name(payload, 12)
            if qname:
                return {
                    "kind": "NETWORK_DNS",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "domain": qname,
                }
    elif proto == 6 and len(frame) >= l4_off + 20:  # TCP
        src_port, dst_port = struct.unpack_from("!HH", frame, l4_off)
        data_off = ((frame[l4_off + 12] >> 4) & 0x0F) * 4
        payload = frame[l4_off + data_off:]
        req = _HTTP_REQ_RE.match(payload)
        if req:
            host_m = _HTTP_HOST_RE.search(payload)
            host = host_m.group(1).decode("ascii", errors="ignore").strip() if host_m else dst_ip
            path = req.group(1).decode("ascii", errors="ignore")
            return {
                "kind": "NETWORK_HTTP",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "host": host,
                "url": f"http://{host}{path}",
            }
    return None


def _iter_pcap_packets(raw: bytes) -> List[Tuple[int, bytes]]:
    packets: List[Tuple[int, bytes]] = []
    if len(raw) < 24:
        return packets
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, ts_div = "<", 1_000_000.0
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, ts_div = ">", 1_000_000.0
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, ts_div = "<", 1_000_000_000.0
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, ts_div = ">", 1_000_000_000.0
    else:
        return packets

    off = 24
    while off + 16 <= len(raw) and len(packets) < _MAX_PACKETS:
        ts_sec, ts_sub, incl_len, _ = struct.unpack_from(endian + "IIII", raw, off)
        off += 16
        if off + incl_len > len(raw):
            break
        ts_ms = int((ts_sec + ts_sub / ts_div) * 1000)
        packets.append((ts_ms, raw[off:off + incl_len]))
        off += incl_len
    return packets


def _iter_pcapng_packets(raw: bytes) -> List[Tuple[int, bytes]]:
    packets: List[Tuple[int, bytes]] = []
    off = 0
    endian = "<"
    while off + 12 <= len(raw) and len(packets) < _MAX_PACKETS:
        btype = struct.unpack_from(endian + "I", raw, off)[0]
        if btype == 0x0A0D0D0A and off + 12 <= len(raw):
            bom = raw[off + 8:off + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
        blen = struct.unpack_from(endian + "I", raw, off + 4)[0]
        if blen < 12 or off + blen > len(raw):
            break
        if btype == 6 and blen >= 32:  # Enhanced Packet Block (EPB)
            cap_len = struct.unpack_from(endian + "I", raw, off + 20)[0]
            pkt_start = off + 28
            if pkt_start + cap_len <= off + blen:
                packets.append((0, raw[pkt_start:pkt_start + cap_len]))
        off += blen
    return packets


class PcapAnalyzerPlugin(BasePlugin):
    ID = "pcap"
    NAME = "PCAP & NetFlow Analyzer"
    VERSION = "1.0.0"
    DESCRIPTION = "Extracts DNS queries and HTTP requests from PCAP/PCAPNG (optional nfdump)"
    PLATFORMS = ["network", "cross-platform"]
    CATEGORY = "network"
    TAGS = ["pcap", "dns", "http", "netflow"]
    COST = "medium"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for _, _, files in vfs.walk(""):
            for f in files:
                if f.lower().endswith(_PCAP_EXTS) or _NFCAPD_RE.match(f):
                    return True
        return False

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                vfs_path = os.path.join(root, fname)
                if fname.lower().endswith(_PCAP_EXTS):
                    try:
                        raw = vfs.read_bytes(vfs_path)
                        ref_hash = self.get_reference_hash(vfs, vfs_path)
                        if raw[:4] == b"\x0a\x0d\x0d\x0a":
                            pkts = _iter_pcapng_packets(raw)
                        else:
                            pkts = _iter_pcap_packets(raw)
                        for idx, (ts_ms, frame) in enumerate(pkts):
                            parsed = _parse_ipv4_frame(frame)
                            if not parsed:
                                continue
                            kind = parsed.pop("kind")
                            artifacts.append(
                                Artifact(
                                    artifact_id=self.derive_artifact_id("net", vfs_path, idx, kind, str(parsed)),
                                    artifact_type=kind,
                                    source_path=vfs_path,
                                    timestamp_utc=ts_ms,
                                    parser_name=self.NAME,
                                    parser_version=self.VERSION,
                                    actor=parsed.get("src_ip", "NETWORK"),
                                    details=parsed,
                                    reference_hash=ref_hash,
                                )
                            )
                    except Exception as exc:
                        self.errors.append(f"PCAP parse failed on {vfs_path}: {exc}")
                elif _NFCAPD_RE.match(fname):
                    try:
                        raw = vfs.read_bytes(vfs_path)
                        ref_hash = self.get_reference_hash(vfs, vfs_path)
                        summary = {"filename": fname, "size_bytes": len(raw), "nfdump_available": bool(shutil.which("nfdump"))}
                        if shutil.which("nfdump"):
                            with tempfile.NamedTemporaryFile(delete=False) as tf:
                                tmp_nf = tf.name
                                tf.write(raw)
                            try:
                                proc = subprocess.run(
                                    ["nfdump", "-r", tmp_nf, "-c", "20", "-o", "line"],
                                    capture_output=True,
                                    text=True,
                                    timeout=60,
                                    check=False,
                                )
                                summary["sample"] = proc.stdout[:1500]
                            finally:
                                if os.path.exists(tmp_nf):
                                    os.unlink(tmp_nf)
                        artifacts.append(
                            Artifact(
                                artifact_id=self.derive_artifact_id("netflow", vfs_path, ref_hash),
                                artifact_type="NETWORK_NETFLOW",
                                source_path=vfs_path,
                                timestamp_utc=0,
                                parser_name=self.NAME,
                                parser_version=self.VERSION,
                                actor="NETWORK",
                                details=summary,
                                reference_hash=ref_hash,
                            )
                        )
                    except Exception as exc:
                        self.errors.append(f"NetFlow inspect failed on {vfs_path}: {exc}")
        return artifacts
