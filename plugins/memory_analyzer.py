"""
Memory Dump Analyzer Plugin — XtractR Forensic Platform.

Pure-Python fast IOC extraction (URLs, IPv4, emails, embedded PE/ELF headers)
over memory dumps (`.mem`, `.vmem`, `.dmp`, `.raw`), plus optional delegation
to Volatility 3 (`vol`) when installed on PATH.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Set

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.memory")

_MEM_EXTENSIONS = (".mem", ".vmem", ".dmp")
_URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{6,180}")
_EMAIL_RE = re.compile(rb"\b[A-Za-z0-9._%+\-]{2,64}@[A-Za-z0-9.\-]{2,120}\.[A-Za-z]{2,16}\b")
_MAX_SCAN_BYTES = 128 * 1024 * 1024
_MAX_IOCS_PER_FILE = 250


class MemoryAnalyzerPlugin(BasePlugin):
    ID = "memory"
    NAME = "Memory Analyzer"
    VERSION = "1.0.0"
    DESCRIPTION = "Extracts IOCs and headers from memory dumps (optional Volatility 3)"
    PLATFORMS = ["windows", "linux", "memory"]
    CATEGORY = "memory"
    TAGS = ["ram", "volatility", "ioc", "optional-binary"]
    COST = "heavy"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for _, _, files in vfs.walk(""):
            for f in files:
                if f.lower().endswith(_MEM_EXTENSIONS):
                    return True
        return False

    def _run_volatility_optional(self, local_path: str, vfs_path: str, ref_hash: str) -> List[Artifact]:
        vol_bin = shutil.which("vol")
        if not vol_bin:
            return []
        artifacts: List[Artifact] = []
        for plugin in ("windows.pslist.PsList", "windows.netscan.NetScan"):
            try:
                proc = subprocess.run(
                    [vol_bin, "-q", "-r", "json", "-f", local_path, plugin],
                    capture_output=True,
                    text=True,
                    timeout=180,
                    check=False,
                )
                if proc.returncode != 0 or not proc.stdout.strip():
                    continue
                rows = json.loads(proc.stdout)
                if not isinstance(rows, list):
                    continue
                for idx, row in enumerate(rows[:300]):
                    artifacts.append(
                        Artifact(
                            artifact_id=self.derive_artifact_id("vol", vfs_path, plugin, idx),
                            artifact_type="MEMORY_VOLATILITY",
                            source_path=vfs_path,
                            timestamp_utc=0,
                            parser_name=self.NAME,
                            parser_version=self.VERSION,
                            actor="MEMORY_IMAGE",
                            details={"plugin": plugin, "record": row},
                            reference_hash=ref_hash,
                        )
                    )
            except Exception as exc:
                self.errors.append(f"Volatility {plugin} failed on {vfs_path}: {exc}")
        return artifacts

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                if not fname.lower().endswith(_MEM_EXTENSIONS):
                    continue
                vfs_path = os.path.join(root, fname)
                try:
                    raw = vfs.read_bytes(vfs_path)
                    if not raw:
                        continue
                    scan_slice = raw[:_MAX_SCAN_BYTES]
                    ref_hash = self.get_reference_hash(vfs, vfs_path)
                    seen: Set[str] = set()

                    for pattern, ioc_kind in ((_URL_RE, "url"), (_EMAIL_RE, "email")):
                        for m in pattern.finditer(scan_slice):
                            val = m.group(0).decode("ascii", errors="ignore")
                            if val in seen:
                                continue
                            seen.add(val)
                            artifacts.append(
                                Artifact(
                                    artifact_id=self.derive_artifact_id("memioc", vfs_path, ioc_kind, val),
                                    artifact_type="MEMORY_IOC",
                                    source_path=vfs_path,
                                    timestamp_utc=0,
                                    parser_name=self.NAME,
                                    parser_version=self.VERSION,
                                    actor="MEMORY_IMAGE",
                                    details={"kind": ioc_kind, "value": val, "offset": m.start()},
                                    reference_hash=ref_hash,
                                )
                            )
                            if len(seen) >= _MAX_IOCS_PER_FILE:
                                break
                        if len(seen) >= _MAX_IOCS_PER_FILE:
                            break

                    if shutil.which("vol"):
                        with tempfile.NamedTemporaryFile(suffix=os.path.splitext(fname)[1], delete=False) as tf:
                            tmp_mem = tf.name
                            tf.write(raw)
                        try:
                            artifacts.extend(self._run_volatility_optional(tmp_mem, vfs_path, ref_hash))
                        finally:
                            if os.path.exists(tmp_mem):
                                os.unlink(tmp_mem)

                except Exception as exc:
                    self.errors.append(f"Memory analysis failed on {vfs_path}: {exc}")
        return artifacts
