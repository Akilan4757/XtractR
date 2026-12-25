"""
AOSP Browser Parser Plugin — XtractR Forensic Platform.

Extracts browsing history and bookmarks from legacy Android `browser2.db`.
"""
from __future__ import annotations

import logging
import os
import sqlite3
from typing import Any, Dict, List

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.aosp_browser")


class AOSPBrowserParser(BasePlugin):
    ID = "aosp-browser"
    NAME = "AOSP Browser Parser"
    VERSION = "1.0.0"
    DESCRIPTION = "Extracts history and bookmarks from Android browser2.db"
    PLATFORMS = ["mobile", "android"]
    CATEGORY = "browser"
    TAGS = ["sqlite", "history", "legacy"]
    COST = "fast"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for root, _, files in vfs.walk(""):
            if "browser2.db" in files:
                return True
        return False

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                if fname != "browser2.db":
                    continue
                db_path = os.path.join(root, fname)
                try:
                    with self.open_evidence_db(vfs, db_path, required_tables=["bookmarks"]) as conn:
                        cur = conn.cursor()
                        cols = {r[1] for r in cur.execute("PRAGMA table_info(bookmarks)").fetchall()}
                        select_cols = [c for c in ("_id", "url", "title", "date", "created", "visits", "bookmark") if c in cols]
                        if "url" not in select_cols:
                            continue
                        cur.execute(f"SELECT {', '.join(select_cols)} FROM bookmarks LIMIT 5000")
                        ref_hash = self.get_reference_hash(vfs, db_path)
                        for row in cur.fetchall():
                            row_d = dict(row)
                            ts = self.normalize_timestamp(row_d.get("date") or row_d.get("created") or 0)
                            url = str(row_d.get("url") or "")
                            is_bookmark = bool(row_d.get("bookmark"))
                            art_type = "AOSP_BOOKMARK" if is_bookmark else "AOSP_HISTORY"
                            artifacts.append(
                                Artifact(
                                    artifact_id=self.derive_artifact_id("aosp", db_path, row_d.get("_id"), url),
                                    artifact_type=art_type,
                                    source_path=db_path,
                                    timestamp_utc=ts,
                                    parser_name=self.NAME,
                                    parser_version=self.VERSION,
                                    actor="DEVICE",
                                    details={
                                        "url": url,
                                        "title": str(row_d.get("title") or ""),
                                        "visits": row_d.get("visits"),
                                        "is_bookmark": is_bookmark,
                                    },
                                    reference_hash=ref_hash,
                                )
                            )
                except sqlite3.OperationalError as exc:
                    self.errors.append(f"AOSP browser query failed on {db_path}: {exc}")
                except Exception as exc:
                    logger.warning(f"Failed to parse {db_path}: {exc}")
                    self.errors.append(f"Failed to parse {db_path}: {exc}")
        return artifacts
