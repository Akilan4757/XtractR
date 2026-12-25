"""
MVT Android Spyware Triage Plugin — XtractR Forensic Platform.

Optional integration with Amnesty International's Mobile Verification Toolkit
(`mvt-android`). Executes only when `mvt-android` is installed on PATH and
a directory-backed evidence root is available. Supports STIX2 IOC matching
via the `XTRACTR_MVT_IOCS` environment variable.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.mvt")

_TIMEOUT_SECONDS = 300


class MVTAndroidScanner(BasePlugin):
    ID = "mvt"
    NAME = "MVT Android Scanner"
    VERSION = "1.0.0"
    DESCRIPTION = "Optional MVT spyware IOC triage for Android backups/bugreports"
    PLATFORMS = ["mobile", "android"]
    CATEGORY = "security"
    TAGS = ["spyware", "stix2", "optional-binary"]
    COST = "heavy"

    def can_parse(self, vfs: BaseVFS) -> bool:
        return shutil.which("mvt-android") is not None

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        if not shutil.which("mvt-android"):
            return []

        source_path = getattr(vfs, "root_path", None) or getattr(vfs, "base_path", None)
        if not source_path or not os.path.exists(source_path):
            return []

        ioc_file = os.environ.get("XTRACTR_MVT_IOCS", "").strip()
        if ioc_file and not os.path.isfile(ioc_file):
            self.errors.append(f"Configured XTRACTR_MVT_IOCS not found: {ioc_file}")
            ioc_file = ""

        artifacts: List[Artifact] = []
        with tempfile.TemporaryDirectory(prefix="xtractr_mvt_") as tmpdir:
            subcmd = "check-backup" if os.path.isdir(source_path) else "check-bugreport"
            cmd = ["mvt-android", subcmd, "-o", tmpdir, source_path]
            if ioc_file:
                cmd.extend(["--iocs", ioc_file])

            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=_TIMEOUT_SECONDS,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                self.errors.append(f"mvt-android timed out after {_TIMEOUT_SECONDS}s")
                return []
            except OSError as exc:
                self.errors.append(f"mvt-android launch failed: {exc}")
                return []

            out_root = Path(tmpdir)
            json_files = sorted(out_root.rglob("*.json"))
            if not json_files and proc.returncode != 0:
                self.errors.append(f"mvt-android exited {proc.returncode}: {(proc.stderr or proc.stdout)[:300]}")
                return []

            for jf in json_files:
                try:
                    payload = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError):
                    continue
                entries = payload if isinstance(payload, list) else [payload]
                is_alert = ("detected" in jf.stem.lower()) or ("warning" in jf.stem.lower())
                for idx, item in enumerate(entries):
                    artifacts.append(
                        Artifact(
                            artifact_id=self.derive_artifact_id("mvt", jf.name, idx, str(item)[:128]),
                            artifact_type="SPYWARE_ALERT" if is_alert else "MVT_RECORD",
                            source_path=str(source_path),
                            timestamp_utc=0,
                            parser_name=self.NAME,
                            parser_version=self.VERSION,
                            actor="DEVICE",
                            details={
                                "module": jf.stem,
                                "iocs_configured": bool(ioc_file),
                                "record": item,
                            },
                            confidence=0.95 if is_alert else 0.7,
                        )
                    )
        return artifacts
