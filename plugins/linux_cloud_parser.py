"""
Linux & Cloud Audit Log Plugin — XtractR Forensic Platform.

Pure-Python parser & rule evaluator for:
- Linux logs (`auth.log`, `secure`, `syslog`, `.bash_history`)
- Microsoft 365 & GCP JSON / JSONL audit logs with built-in high-signal
  detection rules mapped directly to MITRE ATT&CK Navigator IDs.
"""
from __future__ import annotations

import json
import logging
import os
import re
from typing import Any, Dict, List, Tuple

from core.timeparse import iso_to_ms
from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.linux_cloud")

_LINUX_NAMES = frozenset({"auth.log", "secure", "syslog", ".bash_history", "bash_history"})
_SSH_FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)", re.IGNORECASE)
_SUDO_RE = re.compile(r"sudo:\s*(\S+)\s*:.*COMMAND=(.+)", re.IGNORECASE)

# (rule_id, keywords_tuple, description)
_CLOUD_RULES: Tuple[Tuple[str, Tuple[str, ...], str], ...] = (
    ("CLOUD_MFA_DISABLED", ("disablestrongauth", "authenticationmethod", "mfa", "disablemfa"), "MFA / auth policy weakened"),
    ("CLOUD_INBOX_RULE", ("new-inboxrule", "set-inboxrule", "forwarding", "new-transportrule"), "Mail inbox or forwarding rule modified"),
    ("CLOUD_IAM_CHANGE", ("setiampolicy", "add member to role", "update-role", "addserviceprincipal"), "IAM or role privilege policy changed"),
    ("CLOUD_SA_KEY", ("createserviceaccountkey", "addapplicationpassword", "credential"), "Service account / app key created"),
    ("CLOUD_SECRET_ACCESS", ("accesssecretversion", "getsecret", "secretmanager"), "Cloud secret accessed"),
)


class LinuxCloudParser(BasePlugin):
    ID = "linux-cloud"
    NAME = "Linux & Cloud Log Parser"
    VERSION = "1.0.0"
    DESCRIPTION = "Parses Linux auth/history logs and M365/GCP JSON audit trails with detection rules"
    PLATFORMS = ["linux", "cloud"]
    CATEGORY = "logs"
    TAGS = ["m365", "gcp", "auth", "syslog", "audit"]
    COST = "fast"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for _, _, files in vfs.walk(""):
            for f in files:
                low = f.lower()
                if low in _LINUX_NAMES or (low.endswith((".json", ".jsonl")) and any(k in low for k in ("m365", "gcp", "audit", "cloud", "entra"))):
                    return True
        return False

    def _parse_linux_file(self, text: str, vfs_path: str, fname: str, ref_hash: str) -> List[Artifact]:
        out: List[Artifact] = []
        low = fname.lower()
        if "bash_history" in low:
            stamp = 0
            for idx, line in enumerate(text.splitlines()[:1000], start=1):
                cmd = line.strip()
                if re.fullmatch(r"#\d{9,10}", cmd):
                    stamp = int(cmd[1:]) * 1000
                    continue
                if not cmd:
                    continue
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("bash", vfs_path, idx, cmd),
                        artifact_type="LINUX_SHELL_CMD",
                        source_path=vfs_path,
                        timestamp_utc=stamp,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor="LINUX_USER",
                        details={"command": cmd, "line": idx},
                        reference_hash=ref_hash,
                    )
                )
            return out

        for idx, line in enumerate(text.splitlines()[:5000], start=1):
            # Only zone-qualified ISO stamps are converted. Classic syslog has
            # no year or zone, so the raw text is kept and the time stays unknown.
            raw_time = line.split(" ", 1)[0]
            line_ms = iso_to_ms(raw_time)
            time_info = {} if line_ms else {"time_status": "unknown", "raw_time": line[:25]}
            fail_m = _SSH_FAIL_RE.search(line)
            if fail_m:
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("sshfail", vfs_path, idx),
                        artifact_type="LINUX_AUTH_ALERT",
                        source_path=vfs_path,
                        timestamp_utc=line_ms,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor=fail_m.group(2),
                        details={"event": "ssh_failed_login", "user": fail_m.group(1), "src_ip": fail_m.group(2), **time_info},
                        reference_hash=ref_hash,
                    )
                )
                continue
            sudo_m = _SUDO_RE.search(line)
            if sudo_m:
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("sudo", vfs_path, idx),
                        artifact_type="LINUX_AUTH_ALERT",
                        source_path=vfs_path,
                        timestamp_utc=line_ms,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor=sudo_m.group(1),
                        details={"event": "sudo_exec", "command": sudo_m.group(2).strip(), **time_info},
                        reference_hash=ref_hash,
                    )
                )
        return out

    def _parse_cloud_json(self, text: str, vfs_path: str, ref_hash: str) -> List[Artifact]:
        records: List[Dict[str, Any]] = []
        stripped = text.strip()
        if stripped.startswith("["):
            try:
                loaded = json.loads(stripped)
                if isinstance(loaded, list):
                    records = [r for r in loaded if isinstance(r, dict)]
            except json.JSONDecodeError:
                return []
        else:
            for line in stripped.splitlines()[:5000]:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        records.append(obj)
                except json.JSONDecodeError:
                    continue

        out: List[Artifact] = []
        for idx, rec in enumerate(records):
            blob_low = json.dumps(rec, default=str).lower()
            actor = str(
                rec.get("UserId")
                or rec.get("actor")
                or rec.get("protoPayload", {}).get("authenticationInfo", {}).get("principalEmail")
                or "CLOUD_ACTOR"
            )
            action = str(
                rec.get("Operation")
                or rec.get("operation")
                or rec.get("protoPayload", {}).get("methodName")
                or ""
            )
            matched_rules = [
                {"rule_id": rid, "description": desc}
                for rid, kws, desc in _CLOUD_RULES
                if any(k in blob_low for k in kws)
            ]
            if matched_rules:
                for mr in matched_rules:
                    out.append(
                        Artifact(
                            artifact_id=self.derive_artifact_id("cloud", vfs_path, idx, mr["rule_id"]),
                            artifact_type="CLOUD_AUDIT_ALERT",
                            source_path=vfs_path,
                            # M365 CreationTime is documented as UTC without a suffix
                            timestamp_utc=(iso_to_ms(rec.get("CreationTime"), assume_utc=True)
                                           or iso_to_ms(rec.get("timestamp"))),
                            parser_name=self.NAME,
                            parser_version=self.VERSION,
                            actor=actor,
                            details={
                                "rule_id": mr["rule_id"],
                                "description": mr["description"],
                                "operation": action,
                            },
                            reference_hash=ref_hash,
                        )
                    )
        return out

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                low = fname.lower()
                vfs_path = os.path.join(root, fname)
                try:
                    if low in _LINUX_NAMES:
                        raw = vfs.read_bytes(vfs_path)
                        artifacts.extend(self._parse_linux_file(raw.decode("utf-8", errors="ignore"), vfs_path, fname, self.get_reference_hash(vfs, vfs_path)))
                    elif low.endswith((".json", ".jsonl")) and any(k in low for k in ("m365", "gcp", "audit", "cloud", "entra")):
                        raw = vfs.read_bytes(vfs_path)
                        artifacts.extend(self._parse_cloud_json(raw.decode("utf-8", errors="ignore"), vfs_path, self.get_reference_hash(vfs, vfs_path)))
                except Exception as exc:
                    self.errors.append(f"Linux/Cloud parse failed on {vfs_path}: {exc}")
        return artifacts
