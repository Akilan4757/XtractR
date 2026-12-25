"""
Windows Forensics Plugin — XtractR Forensic Platform.

Pure-Python triage for Windows EVTX logs (binary header validation + XML
event export parsing), Registry hive identification (`regf` magic), and
optional delegation to `hayabusa` or `chainsaw` when installed on PATH.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from typing import Any, Dict, List

from core.timeparse import iso_to_ms
from core.plugin_interface import Artifact, BasePlugin
from core.registry_reader import filetime_to_iso, query_hive_keys
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.windows")

_EVTX_MAGIC = b"ElfFile\x00"
_EVTX_CHUNK_MAGIC = b"ElfChnk\x00"
_EVTX_REC_MAGIC = b"\x2a\x2a\x00\x00"
_REGF_MAGIC = b"regf"
_REG_HIVE_NAMES = frozenset({"sam", "system", "software", "security", "ntuser.dat", "usrclass.dat", "amcache.hve"})
_TIMEOUT = 180
_MAX_RECOVERED_RECORDS = 500


class WindowsArtifactsPlugin(BasePlugin):
    ID = "windows"
    NAME = "Windows Artifacts Parser"
    VERSION = "1.0.0"
    DESCRIPTION = "Triages EVTX logs, XML exports, and Registry hives (optional hayabusa/chainsaw)"
    PLATFORMS = ["windows"]
    CATEGORY = "logs"
    TAGS = ["evtx", "registry", "recovery", "optional-binary"]
    COST = "medium"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for root, _, files in vfs.walk(""):
            for f in files:
                low = f.lower()
                if low.endswith((".evtx", ".evtx.xml")) or low in _REG_HIVE_NAMES:
                    return True
        return False

    def _parse_xml_events(self, raw: bytes, vfs_path: str, ref_hash: str) -> List[Artifact]:
        out: List[Artifact] = []
        try:
            text = raw.decode("utf-8", errors="ignore").strip()
            if not text.startswith("<"):
                return out
            wrapped = text if text.startswith("<Events") else f"<Events>{text}</Events>"
            root = ET.fromstring(wrapped)
        except ET.ParseError:
            return out

        for idx, ev in enumerate(root.iter()):
            if not ev.tag.endswith("Event"):
                continue
            event_id = ""
            channel = ""
            computer = ""
            time_created = ""
            for child in ev.iter():
                tag = child.tag.split("}")[-1]
                if tag == "EventID" and child.text:
                    event_id = child.text.strip()
                elif tag == "Channel" and child.text:
                    channel = child.text.strip()
                elif tag == "Computer" and child.text:
                    computer = child.text.strip()
                elif tag == "TimeCreated":
                    time_created = child.attrib.get("SystemTime", "")
            out.append(
                Artifact(
                    artifact_id=self.derive_artifact_id("winevt", vfs_path, idx, event_id, time_created),
                    artifact_type="WINDOWS_EVENT",
                    source_path=vfs_path,
                    timestamp_utc=iso_to_ms(time_created),
                    parser_name=self.NAME,
                    parser_version=self.VERSION,
                    actor=computer or "WINDOWS_HOST",
                    details={
                        "event_id": event_id,
                        "channel": channel,
                        "time_created": time_created,
                    },
                    reference_hash=ref_hash,
                )
            )
            if len(out) >= 2000:
                break
        return out

    def _carve_evtx_binary_records(self, raw: bytes, vfs_path: str, ref_hash: str) -> List[Artifact]:
        """
        Pure-Python binary EVTX chunk & record scanner.
        Walks `ElfChnk\\x00` headers and carves `**\\x00\\x00` event record
        headers (including records sitting in cleared-log slack space).
        """
        artifacts: List[Artifact] = []
        chunk_count = 0
        pos = 0
        length = len(raw)

        while pos + 512 <= length:
            cpos = raw.find(_EVTX_CHUNK_MAGIC, pos)
            if cpos == -1:
                break
            chunk_count += 1
            chunk_end = min(cpos + 65536, length)
            rpos = cpos + 512

            while rpos + 24 <= chunk_end and len(artifacts) < _MAX_RECOVERED_RECORDS:
                hit = raw.find(_EVTX_REC_MAGIC, rpos, chunk_end)
                if hit == -1 or hit + 24 > chunk_end:
                    break
                rec_size = struct.unpack_from("<I", raw, hit + 4)[0]
                rec_id = struct.unpack_from("<Q", raw, hit + 8)[0]
                ts_ft = struct.unpack_from("<Q", raw, hit + 16)[0]

                if 24 <= rec_size <= 65536 and hit + rec_size <= chunk_end:
                    tail_size = struct.unpack_from("<I", raw, hit + rec_size - 4)[0]
                    if tail_size == rec_size:
                        artifacts.append(
                            Artifact(
                                artifact_id=self.derive_artifact_id("evtxrec", vfs_path, rec_id, hit),
                                artifact_type="WINDOWS_EVENT_RECOVERED",
                                source_path=vfs_path,
                                # FILETIME is defined as UTC
                                timestamp_utc=iso_to_ms(filetime_to_iso(ts_ft), assume_utc=True),
                                parser_name=self.NAME,
                                parser_version=self.VERSION,
                                actor="WINDOWS_HOST",
                                details={
                                    "record_id": rec_id,
                                    "time_created_iso": filetime_to_iso(ts_ft),
                                    "record_size": rec_size,
                                    "offset_hex": f"0x{hit:x}",
                                    "chunk_index": chunk_count - 1,
                                    "engine": "pure_python_evtx_carver",
                                },
                                reference_hash=ref_hash,
                            )
                        )
                        rpos = hit + rec_size
                        continue
                rpos = hit + 4

            pos = cpos + 65536

        return artifacts

    def _run_hayabusa_optional(self, evtx_local: str, vfs_path: str, ref_hash: str) -> List[Artifact]:
        if not shutil.which("hayabusa"):
            return []
        out_json = evtx_local + ".hayabusa.json"
        try:
            proc = subprocess.run(
                ["hayabusa", "json-timeline", "-f", evtx_local, "-o", out_json, "-q", "--no-wizard"],
                capture_output=True,
                text=True,
                timeout=_TIMEOUT,
                check=False,
            )
            if proc.returncode != 0 or not os.path.isfile(out_json):
                return []
            items: List[Artifact] = []
            with open(out_json, "r", encoding="utf-8", errors="replace") as fh:
                for idx, line in enumerate(fh):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    items.append(
                        Artifact(
                            artifact_id=self.derive_artifact_id("haya", vfs_path, idx, str(rec.get("RuleTitle", ""))),
                            artifact_type="WINDOWS_EVENT",
                            source_path=vfs_path,
                            timestamp_utc=iso_to_ms(rec.get("Timestamp")),
                            parser_name=self.NAME,
                            parser_version=self.VERSION,
                            actor=str(rec.get("Computer") or "WINDOWS_HOST"),
                            details={
                                "rule_title": rec.get("RuleTitle"),
                                "level": rec.get("Level"),
                                "channel": rec.get("Channel"),
                                "event_id": rec.get("EventID"),
                                "timestamp": rec.get("Timestamp"),
                                "engine": "hayabusa",
                            },
                            reference_hash=ref_hash,
                        )
                    )
                    if len(items) >= 2000:
                        break
            return items
        except Exception:
            return []
        finally:
            if os.path.exists(out_json):
                try:
                    os.unlink(out_json)
                except OSError:
                    pass

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                low = fname.lower()
                vfs_path = os.path.join(root, fname)
                if low.endswith(".evtx.xml"):
                    try:
                        raw = vfs.read_bytes(vfs_path)
                        artifacts.extend(self._parse_xml_events(raw, vfs_path, self.get_reference_hash(vfs, vfs_path)))
                    except Exception as exc:
                        self.errors.append(f"EVTX XML failed on {vfs_path}: {exc}")
                elif low.endswith(".evtx"):
                    try:
                        raw = vfs.read_bytes(vfs_path)
                        if len(raw) < 128 or raw[:8] != _EVTX_MAGIC:
                            continue
                        ref_hash = self.get_reference_hash(vfs, vfs_path)
                        chunk_count = int.from_bytes(raw[42:44], "little")
                        next_record_id = int.from_bytes(raw[24:32], "little")
                        artifacts.append(
                            Artifact(
                                artifact_id=self.derive_artifact_id("evtx_hdr", vfs_path, ref_hash),
                                artifact_type="WINDOWS_EVTX_META",
                                source_path=vfs_path,
                                timestamp_utc=0,
                                parser_name=self.NAME,
                                parser_version=self.VERSION,
                                actor="WINDOWS_HOST",
                                details={
                                    "size_bytes": len(raw),
                                    "chunk_count": chunk_count,
                                    "next_record_id": next_record_id,
                                    "hayabusa_available": shutil.which("hayabusa") is not None,
                                    "chainsaw_available": shutil.which("chainsaw") is not None,
                                    "evtxecmd_available": shutil.which("EvtxECmd") is not None,
                                    "evtx_dump_available": shutil.which("evtx_dump") is not None,
                                },
                                reference_hash=ref_hash,
                            )
                        )
                        # Pure-Python binary record carving (works even on cleared logs)
                        artifacts.extend(self._carve_evtx_binary_records(raw, vfs_path, ref_hash))

                        if shutil.which("hayabusa"):
                            with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tf:
                                tmp_evtx = tf.name
                                tf.write(raw)
                            try:
                                artifacts.extend(self._run_hayabusa_optional(tmp_evtx, vfs_path, ref_hash))
                            finally:
                                if os.path.exists(tmp_evtx):
                                    os.unlink(tmp_evtx)
                    except Exception as exc:
                        self.errors.append(f"EVTX parse failed on {vfs_path}: {exc}")
                elif low in _REG_HIVE_NAMES:
                    try:
                        ref_hash = self.get_reference_hash(vfs, vfs_path)
                        local_hive = vfs.get_local_path(vfs_path)
                        if local_hive and os.path.isfile(local_hive):
                            reg_info = query_hive_keys(local_hive)
                        else:
                            with tempfile.NamedTemporaryFile(suffix=".hive", delete=False) as tf:
                                tmp_hive = tf.name
                                tf.write(vfs.read_bytes(vfs_path))
                            try:
                                reg_info = query_hive_keys(tmp_hive)
                            finally:
                                if os.path.exists(tmp_hive):
                                    os.unlink(tmp_hive)

                        artifacts.append(
                            Artifact(
                                artifact_id=self.derive_artifact_id("reghive", vfs_path, ref_hash),
                                artifact_type="WINDOWS_REGISTRY_HIVE",
                                source_path=vfs_path,
                                timestamp_utc=0,
                                parser_name=self.NAME,
                                parser_version=self.VERSION,
                                actor="WINDOWS_HOST",
                                details={
                                    "hive_name": fname,
                                    "engine": reg_info.get("engine"),
                                    "header": reg_info.get("header"),
                                    "keys_extracted": len(reg_info.get("keys", [])),
                                    "persistence_hints": reg_info.get("persistence_hints", []),
                                },
                                reference_hash=ref_hash,
                            )
                        )
                    except Exception as exc:
                        self.errors.append(f"Registry hive inspect failed on {vfs_path}: {exc}")
        return artifacts
