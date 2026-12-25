"""
Android Downloads Parser Plugin — XtractR Forensic Platform.

Extracts download history (URLs, local paths, titles, MIME types, sizes,
timestamps) from Android DownloadProvider `downloads.db`.
"""
from __future__ import annotations

import logging
import os
import sqlite3
from typing import Any, Dict, List

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.downloads")


class DownloadsParser(BasePlugin):
    ID = "downloads"
    NAME = "Android Downloads Parser"
    VERSION = "1.0.0"
    DESCRIPTION = "Extracts download history from Android downloads.db"
    PLATFORMS = ["mobile", "android"]
    CATEGORY = "browser"
    TAGS = ["sqlite", "downloads"]
    COST = "fast"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for root, _, files in vfs.walk(""):
            if "downloads.db" in files:
                return True
        return False

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                if fname != "downloads.db":
                    continue
                db_path = os.path.join(root, fname)
                try:
                    with self.open_evidence_db(vfs, db_path, required_tables=["downloads"]) as conn:
                        cur = conn.cursor()
                        cols = {r[1] for r in cur.execute("PRAGMA table_info(downloads)").fetchall()}
                        select_cols = [c for c in ("_id", "uri", "_data", "title", "mimetype", "total_bytes", "lastmod", "status") if c in cols]
                        if not select_cols:
                            continue
                        cur.execute(f"SELECT {', '.join(select_cols)} FROM downloads LIMIT 5000")
                        ref_hash = self.get_reference_hash(vfs, db_path)
                        for row in cur.fetchall():
                            row_d = dict(row)
                            ts = self.normalize_timestamp(row_d.get("lastmod") or 0)
                            uri = str(row_d.get("uri") or "")
                            local_file = str(row_d.get("_data") or "")
                            artifacts.append(
                                Artifact(
                                    artifact_id=self.derive_artifact_id("dl", db_path, row_d.get("_id"), uri),
                                    artifact_type="DOWNLOAD",
                                    source_path=db_path,
                                    timestamp_utc=ts,
                                    parser_name=self.NAME,
                                    parser_version=self.VERSION,
                                    actor="DEVICE",
                                    details={
                                        "uri": uri,
                                        "local_path": local_file,
                                        "title": str(row_d.get("title") or ""),
                                        "mimetype": str(row_d.get("mimetype") or ""),
                                        "total_bytes": row_d.get("total_bytes"),
                                        "status": row_d.get("status"),
                                    },
                                    reference_hash=ref_hash,
                                )
                            )
                except sqlite3.OperationalError as exc:
                    self.errors.append(f"Downloads DB query failed on {db_path}: {exc}")
                except Exception as exc:
                    logger.warning(f"Failed to parse downloads DB {db_path}: {exc}")
                    self.errors.append(f"Failed to parse downloads DB {db_path}: {exc}")
        return artifacts
