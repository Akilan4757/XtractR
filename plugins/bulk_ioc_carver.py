"""
Pure-Python Bulk IOC Carver Plugin — XtractR Forensic Platform.

Fast replacement for basic `bulk_extractor` feature extraction: scans
binary dumps and large unknown files in bounded slices to carve emails,
URLs, IPv4 addresses, and SHA-256 hashes with byte offsets.
"""
from __future__ import annotations

import logging
import os
import re
from typing import Any, Dict, List, Set, Tuple

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.bulk_carver")

_TARGET_EXTS = (".bin", ".raw", ".dd", ".img", ".dump", ".dat", ".unalloc")
_PATTERNS: Tuple[Tuple[str, re.Pattern[bytes]], ...] = (
    ("url", re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{6,180}")),
    ("email", re.compile(rb"\b[A-Za-z0-9._%+\-]{2,64}@[A-Za-z0-9.\-]{2,120}\.[A-Za-z]{2,16}\b")),
    ("ipv4", re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
)
_MAX_SCAN_BYTES = 64 * 1024 * 1024
_MAX_HITS_PER_FILE = 300


class BulkIOCCarverPlugin(BasePlugin):
    ID = "bulk-carve"
    NAME = "Bulk IOC Carver"
    VERSION = "1.0.0"
    DESCRIPTION = "Carves URLs, emails, and IPv4 indicators from raw binary artifacts"
    PLATFORMS = ["cross-platform"]
    CATEGORY = "carving"
    TAGS = ["ioc", "binary", "raw"]
    COST = "heavy"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for _, _, files in vfs.walk(""):
            for f in files:
                if f.lower().endswith(_TARGET_EXTS):
                    return True
        return False

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                if not fname.lower().endswith(_TARGET_EXTS):
                    continue
                vfs_path = os.path.join(root, fname)
                try:
                    raw = vfs.read_bytes(vfs_path)
                    if not raw:
                        continue
                    data = raw[:_MAX_SCAN_BYTES]
                    ref_hash = self.get_reference_hash(vfs, vfs_path)
                    seen: Set[Tuple[str, str]] = set()

                    for kind, regex in _PATTERNS:
                        for match in regex.finditer(data):
                            val = match.group(0).decode("ascii", errors="ignore")
                            key = (kind, val)
                            if key in seen:
                                continue
                            seen.add(key)
                            artifacts.append(
                                Artifact(
                                    artifact_id=self.derive_artifact_id("bulk", vfs_path, kind, val),
                                    artifact_type="CARVED_IOC",
                                    source_path=vfs_path,
                                    timestamp_utc=0,
                                    parser_name=self.NAME,
                                    parser_version=self.VERSION,
                                    actor="RAW_BINARY",
                                    details={"kind": kind, "value": val, "offset": match.start()},
                                    reference_hash=ref_hash,
                                )
                            )
                            if len(seen) >= _MAX_HITS_PER_FILE:
                                break
                        if len(seen) >= _MAX_HITS_PER_FILE:
                            break
                except Exception as exc:
                    self.errors.append(f"Bulk carve failed on {vfs_path}: {exc}")
        return artifacts
