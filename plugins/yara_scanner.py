"""
YARA Scanner Plugin — XtractR Forensic Platform.

Optional read-only YARA scanning against files inside the evidence VFS.
Requires the `yara` binary on PATH and a rule file or directory configured
via the `XTRACTR_YARA_RULES` environment variable.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.yara")

_MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MB per-file scan cap
_PER_FILE_TIMEOUT = 30
_TARGET_EXTENSIONS = (".apk", ".dex", ".so", ".elf", ".exe", ".dll", ".sh", ".py", ".js", ".jar", ".zip", ".bin")


class YaraScannerPlugin(BasePlugin):
    ID = "yara"
    NAME = "YARA Scanner"
    VERSION = "1.0.0"
    DESCRIPTION = "Scans executable/suspicious evidence files against YARA rules"
    PLATFORMS = ["windows", "linux", "mobile", "cross-platform"]
    CATEGORY = "security"
    TAGS = ["malware", "signatures", "optional-binary"]
    COST = "heavy"

    def can_parse(self, vfs: BaseVFS) -> bool:
        rules_path = os.environ.get("XTRACTR_YARA_RULES", "").strip()
        return bool(rules_path and os.path.exists(rules_path) and shutil.which("yara"))

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        rules_path = os.environ.get("XTRACTR_YARA_RULES", "").strip()
        if not rules_path or not os.path.exists(rules_path) or not shutil.which("yara"):
            return []

        artifacts: List[Artifact] = []
        rule_files: List[str] = []
        if os.path.isdir(rules_path):
            for r_root, _, r_files in os.walk(rules_path):
                for rf in sorted(r_files):
                    if rf.lower().endswith((".yar", ".yara")):
                        rule_files.append(os.path.join(r_root, rf))
        else:
            rule_files.append(rules_path)

        if not rule_files:
            return []

        for root, _, files in vfs.walk(""):
            for fname in files:
                if not fname.lower().endswith(_TARGET_EXTENSIONS):
                    continue
                vfs_path = os.path.join(root, fname)
                try:
                    data = vfs.read_bytes(vfs_path)
                    if not data or len(data) > _MAX_FILE_BYTES:
                        continue
                except Exception:
                    continue

                tmp_path = ""
                try:
                    with tempfile.NamedTemporaryFile(delete=False) as tf:
                        tmp_path = tf.name
                        tf.write(data)
                    ref_hash = self.get_reference_hash(vfs, vfs_path)
                    for rf in rule_files:
                        try:
                            proc = subprocess.run(
                                ["yara", "-s", rf, tmp_path],
                                capture_output=True,
                                text=True,
                                timeout=_PER_FILE_TIMEOUT,
                                check=False,
                            )
                        except subprocess.TimeoutExpired:
                            self.errors.append(f"YARA timeout on {vfs_path} with {os.path.basename(rf)}")
                            continue
                        if proc.returncode != 0 or not proc.stdout.strip():
                            continue
                        for line in proc.stdout.splitlines():
                            line = line.strip()
                            if not line or line.startswith("0x"):
                                continue
                            rule_name = line.split()[0]
                            artifacts.append(
                                Artifact(
                                    artifact_id=self.derive_artifact_id("yara", vfs_path, rule_name, rf),
                                    artifact_type="YARA_MATCH",
                                    source_path=vfs_path,
                                    timestamp_utc=0,
                                    parser_name=self.NAME,
                                    parser_version=self.VERSION,
                                    actor="DEVICE",
                                    details={
                                        "rule_name": rule_name,
                                        "rule_file": os.path.basename(rf),
                                        "file_size": len(data),
                                    },
                                    reference_hash=ref_hash,
                                )
                            )
                finally:
                    if tmp_path and os.path.exists(tmp_path):
                        try:
                            os.unlink(tmp_path)
                        except OSError:
                            pass

        return artifacts
