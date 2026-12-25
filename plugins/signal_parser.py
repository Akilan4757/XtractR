"""
Signal Messenger Parser Plugin — XtractR Forensic Platform.

Supports both legacy (`sms`/`mms` tables) and newer unified (`message` table)
Signal Android database schemas.
"""
from __future__ import annotations

import logging
import os
import sqlite3
from typing import Any, Dict, List

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.signal")


class SignalParser(BasePlugin):
    ID = "signal"
    NAME = "Signal Parser"
    VERSION = "1.0.0"
    DESCRIPTION = "Extracts messages from Signal Android signal.db"
    PLATFORMS = ["mobile", "android"]
    CATEGORY = "messaging"
    TAGS = ["sqlite", "comms", "encrypted-app"]
    COST = "fast"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for root, _, files in vfs.walk(""):
            if "signal.db" in files:
                return True
        return False

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        candidates: List[str] = []

        for root, _, files in vfs.walk(""):
            for fname in files:
                if fname == "signal.db":
                    candidates.append(os.path.join(root, fname))

        for db_path in candidates:
            try:
                with self.open_evidence_db(vfs, db_path) as conn:
                    cur = conn.cursor()
                    tables = {
                        r[0]
                        for r in cur.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                    }
                    ref_hash = self.get_reference_hash(vfs, db_path)

                    # Modern Signal schema uses unified `message` table
                    if "message" in tables:
                        try:
                            cur.execute(
                                "SELECT _id, date_sent, date_received, body, type, thread_id "
                                "FROM message ORDER BY date_sent DESC LIMIT 5000"
                            )
                            for row in cur.fetchall():
                                ts = self.normalize_timestamp(row["date_sent"] or row["date_received"] or 0)
                                body = row["body"] or ""
                                thread_id = str(row["thread_id"] or "UNKNOWN")
                                artifacts.append(
                                    Artifact(
                                        artifact_id=self.derive_artifact_id("sig", db_path, row["_id"], ts),
                                        artifact_type="SIGNAL",
                                        source_path=db_path,
                                        timestamp_utc=ts,
                                        parser_name=self.NAME,
                                        parser_version=self.VERSION,
                                        actor=f"thread:{thread_id}",
                                        details={"body": body, "msg_type": row["type"]},
                                        reference_hash=ref_hash,
                                    )
                                )
                        except sqlite3.OperationalError as exc:
                            self.errors.append(f"Signal message table query failed on {db_path}: {exc}")

                    # Legacy Signal schema uses `sms` table
                    elif "sms" in tables:
                        try:
                            cur.execute(
                                "SELECT _id, address, body, date_sent, date, type "
                                "FROM sms ORDER BY date_sent DESC LIMIT 5000"
                            )
                            for row in cur.fetchall():
                                ts = self.normalize_timestamp(row["date_sent"] or row["date"] or 0)
                                addr = str(row["address"] or "UNKNOWN")
                                body = row["body"] or ""
                                artifacts.append(
                                    Artifact(
                                        artifact_id=self.derive_artifact_id("sig_sms", db_path, row["_id"], ts),
                                        artifact_type="SIGNAL",
                                        source_path=db_path,
                                        timestamp_utc=ts,
                                        parser_name=self.NAME,
                                        parser_version=self.VERSION,
                                        actor=addr,
                                        details={"body": body, "msg_type": row["type"]},
                                        reference_hash=ref_hash,
                                    )
                                )
                        except sqlite3.OperationalError as exc:
                            self.errors.append(f"Signal sms table query failed on {db_path}: {exc}")

            except Exception as exc:
                logger.warning(f"Failed to parse Signal DB {db_path}: {exc}")
                self.errors.append(f"Failed to parse Signal DB {db_path}: {exc}")

        return artifacts
