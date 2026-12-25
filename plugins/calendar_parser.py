"""
Android Calendar Parser Plugin — XtractR Forensic Platform.

Extracts calendar events from Android `calendar.db` (`Events` table).
"""
from __future__ import annotations

import logging
import os
import sqlite3
from typing import Any, Dict, List

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.calendar")


class CalendarParser(BasePlugin):
    ID = "calendar"
    NAME = "Android Calendar Parser"
    VERSION = "1.0.0"
    DESCRIPTION = "Extracts events from Android calendar.db"
    PLATFORMS = ["mobile", "android"]
    CATEGORY = "system"
    TAGS = ["sqlite", "events"]
    COST = "fast"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for root, _, files in vfs.walk(""):
            if "calendar.db" in files:
                return True
        return False

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                if fname != "calendar.db":
                    continue
                db_path = os.path.join(root, fname)
                try:
                    with self.open_evidence_db(vfs, db_path, required_tables=["Events"]) as conn:
                        cur = conn.cursor()
                        cols = {r[1] for r in cur.execute("PRAGMA table_info(Events)").fetchall()}
                        select_cols = [
                            c for c in ("_id", "title", "dtstart", "dtend", "description", "eventLocation", "organizer")
                            if c in cols
                        ]
                        if not select_cols:
                            continue
                        cur.execute(f"SELECT {', '.join(select_cols)} FROM Events LIMIT 5000")
                        ref_hash = self.get_reference_hash(vfs, db_path)
                        for row in cur.fetchall():
                            row_d = dict(row)
                            ts = self.normalize_timestamp(row_d.get("dtstart") or 0)
                            organizer = str(row_d.get("organizer") or "DEVICE")
                            artifacts.append(
                                Artifact(
                                    artifact_id=self.derive_artifact_id("cal", db_path, row_d.get("_id"), ts),
                                    artifact_type="CALENDAR_EVENT",
                                    source_path=db_path,
                                    timestamp_utc=ts,
                                    parser_name=self.NAME,
                                    parser_version=self.VERSION,
                                    actor=organizer,
                                    details={
                                        "title": str(row_d.get("title") or ""),
                                        "description": str(row_d.get("description") or ""),
                                        "location": str(row_d.get("eventLocation") or ""),
                                        "dtstart": row_d.get("dtstart"),
                                        "dtend": row_d.get("dtend"),
                                    },
                                    reference_hash=ref_hash,
                                )
                            )
                except sqlite3.OperationalError as exc:
                    self.errors.append(f"Calendar DB query failed on {db_path}: {exc}")
                except Exception as exc:
                    logger.warning(f"Failed to parse calendar DB {db_path}: {exc}")
                    self.errors.append(f"Failed to parse calendar DB {db_path}: {exc}")
        return artifacts
