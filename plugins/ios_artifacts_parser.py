"""
iOS Backup & Filesystem Artifacts Plugin — XtractR Forensic Platform.

Pure-Python parser for core iOS SQLite databases:
- `sms.db` (iMessage / SMS)
- `CallHistory.storedata` (Call records)
- `AddressBook.sqlitedb` (Contacts)
- `Manifest.db` (iTunes/Finder backup file inventory)
Also supports optional `mvt-ios` spyware triage when installed.
"""
from __future__ import annotations

import logging
import os
import re
import sqlite3
from typing import Any, Dict, List

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.ios")

_COCOA_EPOCH_OFFSET_SEC = 978307200  # 2001-01-01T00:00:00Z
_IOS_DB_NAMES = frozenset({"sms.db", "callhistory.storedata", "addressbook.sqlitedb", "manifest.db"})


def _cocoa_to_unix_ms(val: Any) -> int:
    if not val:
        return 0
    try:
        num = float(val)
    except (TypeError, ValueError):
        return 0
    # Modern iOS stores nanoseconds since Cocoa epoch
    if abs(num) > 1e14:
        num = num / 1e9
    unix_sec = num + _COCOA_EPOCH_OFFSET_SEC
    return int(unix_sec * 1000) if unix_sec > 0 else 0


class iOSArtifactsParser(BasePlugin):
    ID = "ios"
    NAME = "iOS Artifacts Parser"
    VERSION = "1.0.0"
    DESCRIPTION = "Parses iOS sms.db, CallHistory, AddressBook, and Manifest.db"
    PLATFORMS = ["mobile", "ios"]
    CATEGORY = "system"
    TAGS = ["sqlite", "sms", "calls", "contacts", "backup"]
    COST = "fast"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for _, _, files in vfs.walk(""):
            for f in files:
                if f.lower() in _IOS_DB_NAMES:
                    return True
        return False

    def _parse_sms(self, vfs: BaseVFS, path: str) -> List[Artifact]:
        out: List[Artifact] = []
        with self.open_evidence_db(vfs, path, required_tables=["message"]) as conn:
            ref = self.get_reference_hash(vfs, path)
            rows = conn.execute("SELECT ROWID, text, date, is_from_me FROM message LIMIT 2000").fetchall()
            for r in rows:
                ts = _cocoa_to_unix_ms(r["date"])
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("iossms", path, r["ROWID"], ts),
                        artifact_type="IOS_SMS",
                        source_path=path,
                        timestamp_utc=ts,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor="DEVICE" if r["is_from_me"] else "CONTACT",
                        details={"body": r["text"] or "", "is_from_me": bool(r["is_from_me"])},
                        reference_hash=ref,
                    )
                )
        return out

    def _parse_calls(self, vfs: BaseVFS, path: str) -> List[Artifact]:
        out: List[Artifact] = []
        with self.open_evidence_db(vfs, path, required_tables=["ZCALLRECORD"]) as conn:
            ref = self.get_reference_hash(vfs, path)
            rows = conn.execute("SELECT Z_PK, ZADDRESS, ZDATE, ZDURATION FROM ZCALLRECORD LIMIT 2000").fetchall()
            for r in rows:
                ts = _cocoa_to_unix_ms(r["ZDATE"])
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("ioscall", path, r["Z_PK"], ts),
                        artifact_type="IOS_CALL",
                        source_path=path,
                        timestamp_utc=ts,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor=str(r["ZADDRESS"] or "UNKNOWN"),
                        details={"address": r["ZADDRESS"], "duration_sec": r["ZDURATION"]},
                        reference_hash=ref,
                    )
                )
        return out

    def _parse_contacts(self, vfs: BaseVFS, path: str) -> List[Artifact]:
        out: List[Artifact] = []
        with self.open_evidence_db(vfs, path, required_tables=["ABPerson"]) as conn:
            ref = self.get_reference_hash(vfs, path)
            rows = conn.execute("SELECT ROWID, First, Last, Organization FROM ABPerson LIMIT 2000").fetchall()
            for r in rows:
                name = " ".join(p for p in (r["First"], r["Last"]) if p).strip() or (r["Organization"] or "UNKNOWN")
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("iosct", path, r["ROWID"], name),
                        artifact_type="IOS_CONTACT",
                        source_path=path,
                        timestamp_utc=0,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor=name,
                        details={"first": r["First"], "last": r["Last"], "org": r["Organization"]},
                        reference_hash=ref,
                    )
                )
        return out

    def _parse_manifest(self, vfs: BaseVFS, path: str) -> List[Artifact]:
        out: List[Artifact] = []
        with self.open_evidence_db(vfs, path, required_tables=["Files"]) as conn:
            ref = self.get_reference_hash(vfs, path)
            rows = conn.execute("SELECT fileID, domain, relativePath FROM Files LIMIT 2000").fetchall()
            for r in rows:
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("iosman", path, r["fileID"]),
                        artifact_type="IOS_BACKUP_FILE",
                        source_path=path,
                        timestamp_utc=0,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor=str(r["domain"] or "IOS"),
                        details={"file_id": r["fileID"], "domain": r["domain"], "relative_path": r["relativePath"]},
                        reference_hash=ref,
                    )
                )
        return out

    def _candidates(self, vfs: BaseVFS):
        """(logical name, evidence path), resolving hashed iTunes backup files."""
        found = {}
        manifests = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                low = fname.lower()
                if low in _IOS_DB_NAMES:
                    path = os.path.join(root, fname)
                    found[path] = low
                    if low == "manifest.db":
                        manifests.append((root, path))
        for root, manifest in manifests:
            try:
                with self.open_evidence_db(vfs, manifest, required_tables=["Files"]) as conn:
                    rows = conn.execute("SELECT fileID, relativePath FROM Files").fetchall()
            except Exception as exc:
                self.errors.append(f"iOS manifest unreadable on {manifest}: {exc}")
                continue
            for row in rows:
                file_id = str(row["fileID"] or "")
                low = str(row["relativePath"] or "").rsplit("/", 1)[-1].lower()
                # fileID is evidence-controlled: accept only a plain SHA-1
                if low not in _IOS_DB_NAMES or not re.fullmatch(r"[0-9a-fA-F]{40}", file_id):
                    continue
                path = os.path.join(root, file_id[:2], file_id)
                if vfs.is_file(path):
                    found[path] = low
        return [(low, path) for path, low in sorted(found.items())]

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for low, path in self._candidates(vfs):
                try:
                    if low == "sms.db":
                        artifacts.extend(self._parse_sms(vfs, path))
                    elif low == "callhistory.storedata":
                        artifacts.extend(self._parse_calls(vfs, path))
                    elif low == "addressbook.sqlitedb":
                        artifacts.extend(self._parse_contacts(vfs, path))
                    elif low == "manifest.db":
                        artifacts.extend(self._parse_manifest(vfs, path))
                except sqlite3.OperationalError as exc:
                    self.errors.append(f"iOS parse failed on {path}: {exc}")
                except Exception as exc:
                    self.errors.append(f"iOS parse failed on {path}: {exc}")
        return artifacts
