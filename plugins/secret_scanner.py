"""
Secret Scanner Plugin — XtractR Forensic Platform.

Scans text, configuration, log, JSON, XML, and properties files inside
evidence for exposed credentials, API keys, tokens, and private keys.
Stores ONLY masked previews so raw secrets never enter the case database
or exported forensic reports. Never loads scanner configs from evidence.
"""
from __future__ import annotations

import logging
import os
from typing import Any, Dict, List

from core.plugin_interface import Artifact, BasePlugin
from core.redactor import scan_text_for_secrets
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.secrets")

_TEXT_EXTENSIONS = (
    ".txt", ".log", ".json", ".xml", ".cfg", ".conf", ".ini",
    ".env", ".properties", ".yaml", ".yml", ".sh", ".js", ".py", ".pem",
)
_MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MB per text file
_MAX_HITS_PER_FILE = 50


class SecretScannerPlugin(BasePlugin):
    ID = "secrets"
    NAME = "Secret Scanner"
    VERSION = "1.0.0"
    DESCRIPTION = "Detects exposed API keys, tokens, and private keys (masked output)"
    PLATFORMS = ["cloud", "windows", "linux", "mobile", "cross-platform"]
    CATEGORY = "security"
    TAGS = ["credentials", "tokens", "masked"]
    COST = "medium"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for root, _, files in vfs.walk(""):
            for fname in files:
                if fname.lower().endswith(_TEXT_EXTENSIONS):
                    return True
        return False

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                if not fname.lower().endswith(_TEXT_EXTENSIONS):
                    continue
                vfs_path = os.path.join(root, fname)
                try:
                    raw = vfs.read_bytes(vfs_path)
                    if not raw or len(raw) > _MAX_FILE_BYTES:
                        continue
                    text = raw.decode("utf-8", errors="ignore")
                except Exception as exc:
                    self.errors.append(f"Failed reading {vfs_path}: {exc}")
                    continue

                hits = scan_text_for_secrets(text)
                if not hits:
                    continue

                ref_hash = self.get_reference_hash(vfs, vfs_path)
                for hit in hits[:_MAX_HITS_PER_FILE]:
                    artifacts.append(
                        Artifact(
                            artifact_id=self.derive_artifact_id(
                                "secret", vfs_path, hit.rule_id, hit.line_number, hit.start_offset
                            ),
                            artifact_type="SECRET_EXPOSURE",
                            source_path=vfs_path,
                            timestamp_utc=0,
                            parser_name=self.NAME,
                            parser_version=self.VERSION,
                            actor="DEVICE",
                            details={
                                "rule_id": hit.rule_id,
                                "masked_preview": hit.masked_preview,
                                "line_number": hit.line_number,
                            },
                            reference_hash=ref_hash,
                            confidence=0.85,
                        )
                    )
        return artifacts
