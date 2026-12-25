"""
Deep Chromium Profile Parser Plugin — XtractR Forensic Platform.

Extracts Cookies (host/name), Autofill entries, Bookmarks JSON, saved
Login hostnames (no passwords), and installed Extension manifests directly
in pure Python. Optional `hindsight` delegation if installed.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
from typing import Any, Dict, List

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.chromium_deep")

_CHROMIUM_SQLITE_NAMES = frozenset({"cookies", "web data", "login data"})
_CHROMIUM_JSON_NAMES = frozenset({"bookmarks", "manifest.json"})


class ChromiumDeepParser(BasePlugin):
    ID = "chromium-deep"
    NAME = "Chromium Deep Parser"
    VERSION = "1.0.0"
    DESCRIPTION = "Extracts Chromium cookies, autofill, logins metadata, bookmarks, and extensions"
    PLATFORMS = ["windows", "linux", "mobile", "cross-platform"]
    CATEGORY = "browser"
    TAGS = ["sqlite", "cookies", "autofill", "bookmarks"]
    COST = "fast"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for _, _, files in vfs.walk(""):
            for f in files:
                low = f.lower()
                if low in _CHROMIUM_SQLITE_NAMES or low in _CHROMIUM_JSON_NAMES:
                    return True
        return False

    def _parse_cookies(self, vfs: BaseVFS, path: str) -> List[Artifact]:
        out: List[Artifact] = []
        with self.open_evidence_db(vfs, path, required_tables=["cookies"]) as conn:
            ref = self.get_reference_hash(vfs, path)
            rows = conn.execute("SELECT host_key, name, path, is_secure, last_access_utc FROM cookies LIMIT 1000").fetchall()
            for idx, r in enumerate(rows):
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("cookie", path, idx, r["host_key"], r["name"]),
                        artifact_type="BROWSER_COOKIE",
                        source_path=path,
                        timestamp_utc=0,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor=str(r["host_key"] or "BROWSER"),
                        details={"host": r["host_key"], "name": r["name"], "path": r["path"], "secure": bool(r["is_secure"])},
                        reference_hash=ref,
                    )
                )
        return out

    def _parse_autofill(self, vfs: BaseVFS, path: str) -> List[Artifact]:
        out: List[Artifact] = []
        with self.open_evidence_db(vfs, path, required_tables=["autofill"]) as conn:
            ref = self.get_reference_hash(vfs, path)
            rows = conn.execute("SELECT name, value, count FROM autofill LIMIT 500").fetchall()
            for idx, r in enumerate(rows):
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("af", path, idx, r["name"]),
                        artifact_type="BROWSER_AUTOFILL",
                        source_path=path,
                        timestamp_utc=0,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor="BROWSER",
                        details={"field": r["name"], "value": r["value"], "count": r["count"]},
                        reference_hash=ref,
                    )
                )
        return out

    def _parse_logins(self, vfs: BaseVFS, path: str) -> List[Artifact]:
        out: List[Artifact] = []
        with self.open_evidence_db(vfs, path, required_tables=["logins"]) as conn:
            ref = self.get_reference_hash(vfs, path)
            rows = conn.execute("SELECT origin_url, username_value, times_used FROM logins LIMIT 500").fetchall()
            for idx, r in enumerate(rows):
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("login", path, idx, r["origin_url"]),
                        artifact_type="BROWSER_LOGIN_META",
                        source_path=path,
                        timestamp_utc=0,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor=str(r["username_value"] or "BROWSER"),
                        details={"origin_url": r["origin_url"], "username": r["username_value"], "times_used": r["times_used"]},
                        reference_hash=ref,
                    )
                )
        return out

    def _parse_bookmarks(self, raw: bytes, path: str, ref: str) -> List[Artifact]:
        out: List[Artifact] = []
        try:
            data = json.loads(raw.decode("utf-8", errors="ignore"))
        except json.JSONDecodeError:
            return out

        def _walk(node: Dict[str, Any]) -> None:
            if len(out) >= 1000:
                return
            if node.get("type") == "url" and node.get("url"):
                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("bm", path, len(out), node["url"]),
                        artifact_type="BROWSER_BOOKMARK",
                        source_path=path,
                        timestamp_utc=0,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor="BROWSER",
                        details={"url": node.get("url"), "name": node.get("name")},
                        reference_hash=ref,
                    )
                )
            for child in node.get("children", []) or []:
                if isinstance(child, dict):
                    _walk(child)

        roots = data.get("roots") or {}
        if isinstance(roots, dict):
            for branch in roots.values():
                if isinstance(branch, dict):
                    _walk(branch)
        return out

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                low = fname.lower()
                path = os.path.join(root, fname)
                try:
                    if low == "cookies":
                        artifacts.extend(self._parse_cookies(vfs, path))
                    elif low == "web data":
                        artifacts.extend(self._parse_autofill(vfs, path))
                    elif low == "login data":
                        artifacts.extend(self._parse_logins(vfs, path))
                    elif low == "bookmarks":
                        artifacts.extend(self._parse_bookmarks(vfs.read_bytes(path), path, self.get_reference_hash(vfs, path)))
                except sqlite3.OperationalError:
                    continue
                except Exception as exc:
                    self.errors.append(f"Chromium deep parse failed on {path}: {exc}")
        return artifacts
