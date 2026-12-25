import sqlite3
import json
import hashlib
import time
import os
import logging
from typing import Optional, List, Dict, Any
from .time_provider import TimeProvider

logger = logging.getLogger("xtractr.db")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS case_metadata (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS investigator_profile (
    id INTEGER PRIMARY KEY,
    name TEXT,
    agency TEXT,
    public_key_pem TEXT,
    created_at INTEGER
);

CREATE TABLE IF NOT EXISTS custody_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc INTEGER NOT NULL,
    action TEXT NOT NULL,
    details TEXT,
    source_hash TEXT,
    prev_event_hash TEXT NOT NULL, -- Merkle Link
    this_event_hash TEXT NOT NULL, -- SHA256(timestamp + action + details + source_hash + prev_hash)
    actor TEXT
);

CREATE TABLE IF NOT EXISTS baseline_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL,
    size INTEGER,
    mtime INTEGER,
    sha256 TEXT NOT NULL,
    UNIQUE(path)
);

CREATE TABLE IF NOT EXISTS derived_artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    execution_id TEXT,
    artifact_type TEXT,
    source_path TEXT,
    output_path TEXT,
    sha256 TEXT,
    plugin_name TEXT,
    plugin_version TEXT,
    timestamp_utc INTEGER,
    details TEXT,
    actor TEXT
);

CREATE TABLE IF NOT EXISTS plugin_registry (
    name TEXT PRIMARY KEY,
    version TEXT,
    description TEXT,
    enabled BOOLEAN DEFAULT 1
);

CREATE TABLE IF NOT EXISTS plugin_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    execution_id TEXT,
    plugin_name TEXT,
    plugin_source_hash TEXT,
    start_time INTEGER,
    end_time INTEGER,
    status TEXT,
    artifacts_count INTEGER,
    error_msg TEXT
);

CREATE TABLE IF NOT EXISTS audit_seals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seal_type TEXT, -- LEDGER, EVIDENCE, REPORT
    timestamp_utc INTEGER,
    merkle_root TEXT,
    signature_hex TEXT,
    snapshot_json TEXT
);

CREATE TABLE IF NOT EXISTS report_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    data_revision INTEGER NOT NULL DEFAULT 0,
    artifact_revision INTEGER NOT NULL DEFAULT 0,
    last_report_revision INTEGER,
    last_report_at INTEGER
);

CREATE INDEX IF NOT EXISTS ix_derived_ts ON derived_artifacts (timestamp_utc);
CREATE INDEX IF NOT EXISTS ix_derived_type ON derived_artifacts (artifact_type);
CREATE INDEX IF NOT EXISTS ix_derived_actor ON derived_artifacts (actor);
"""

FTS_SCHEMA_SQL = """
CREATE VIRTUAL TABLE IF NOT EXISTS artifacts_fts USING fts5(
    artifact_type,
    actor,
    source_path,
    details,
    content='derived_artifacts',
    content_rowid='id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS trg_artifacts_fts_ai AFTER INSERT ON derived_artifacts BEGIN
    INSERT INTO artifacts_fts(rowid, artifact_type, actor, source_path, details)
    VALUES (new.id, COALESCE(new.artifact_type, ''), COALESCE(new.actor, ''),
            COALESCE(new.source_path, ''), COALESCE(new.details, ''));
END;

CREATE TRIGGER IF NOT EXISTS trg_artifacts_fts_ad AFTER DELETE ON derived_artifacts BEGIN
    INSERT INTO artifacts_fts(artifacts_fts, rowid, artifact_type, actor, source_path, details)
    VALUES ('delete', old.id, COALESCE(old.artifact_type, ''), COALESCE(old.actor, ''),
            COALESCE(old.source_path, ''), COALESCE(old.details, ''));
END;

CREATE TRIGGER IF NOT EXISTS trg_artifacts_fts_au AFTER UPDATE ON derived_artifacts BEGIN
    INSERT INTO artifacts_fts(artifacts_fts, rowid, artifact_type, actor, source_path, details)
    VALUES ('delete', old.id, COALESCE(old.artifact_type, ''), COALESCE(old.actor, ''),
            COALESCE(old.source_path, ''), COALESCE(old.details, ''));
    INSERT INTO artifacts_fts(rowid, artifact_type, actor, source_path, details)
    VALUES (new.id, COALESCE(new.artifact_type, ''), COALESCE(new.actor, ''),
            COALESCE(new.source_path, ''), COALESCE(new.details, ''));
END;
"""

class CaseDatabase:
    """
    Manages the Case File (SQLite).
    Enforces Chain of Custody via Merkle Hashing.
    Parallel JSONL append-only ledger for immutable storage.
    """
    
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        
        # Load last hash for chaining
        self.last_hash = self._get_last_event_hash()

        # Initialize JSONL append-only ledger
        self._ledger_path = os.path.splitext(db_path)[0] + "_custody_ledger.jsonl"
        self._ledger_file = None
        self._init_ledger()

    def _init_schema(self):
        cursor = self._conn.cursor()
        cursor.executescript(SCHEMA_SQL)
        cursor.execute("INSERT OR IGNORE INTO report_state (id, data_revision, artifact_revision) VALUES (1, 0, 0)")

        # Install revision tracking triggers so staleness of generated reports is always detectable.
        for tbl in ("derived_artifacts", "baseline_files", "case_metadata"):
            bump_art = ", artifact_revision = artifact_revision + 1" if tbl == "derived_artifacts" else ""
            for op in ("INSERT", "UPDATE", "DELETE"):
                cursor.execute(f"""
                    CREATE TRIGGER IF NOT EXISTS trg_rev_{tbl}_{op.lower()}
                    AFTER {op} ON {tbl} BEGIN
                        UPDATE report_state
                        SET data_revision = data_revision + 1{bump_art}
                        WHERE id = 1;
                    END
                """)

        # Install SQLite FTS5 index if available in this Python/SQLite build.
        self._fts_enabled = False
        try:
            cursor.executescript(FTS_SCHEMA_SQL)
            self._fts_enabled = True
        except sqlite3.OperationalError as e:
            logger.warning(f"FTS5 unavailable; falling back to LIKE search: {e}")

        self._conn.commit()

    def _init_ledger(self):
        """Open the append-only JSONL ledger file."""
        try:
            self._ledger_file = open(self._ledger_path, "a", encoding="utf-8")
            logger.info(f"JSONL ledger initialized: {self._ledger_path}")
        except Exception as e:
            logger.warning(f"Could not open JSONL ledger: {e}")
            self._ledger_file = None

    def _get_last_event_hash(self) -> str:
        cursor = self._conn.cursor()
        cursor.execute("SELECT this_event_hash FROM custody_events ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        if row:
            return row["this_event_hash"]
        return "GENESIS_HASH_00000000000000000000000000000000"

    def log_event(self, action: str, details: str, source_hash: str = "N/A", actor: str = "SYSTEM"):
        """
        Log an immutable, chained custody event.
        Writes to BOTH SQLite and the append-only JSONL ledger.
        """
        timestamp = TimeProvider.now_ms()
        prev_hash = self.last_hash
        
        # Compute proper canonical hash
        payload = f"{timestamp}|{action}|{details}|{source_hash}|{prev_hash}|{actor}".encode("utf-8")
        this_hash = hashlib.sha256(payload).hexdigest()
        
        cursor = self._conn.cursor()
        cursor.execute("""
            INSERT INTO custody_events 
            (timestamp_utc, action, details, source_hash, prev_event_hash, this_event_hash, actor)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (timestamp, action, details, source_hash, prev_hash, this_hash, actor))
        
        self._conn.commit()

        if self._ledger_file:
            ledger_entry = {
                "timestamp_utc": timestamp,
                "action": action,
                "details": details,
                "source_hash": source_hash,
                "prev_event_hash": prev_hash,
                "this_event_hash": this_hash,
                "actor": actor
            }
            try:
                self._ledger_file.write(
                    json.dumps(ledger_entry, sort_keys=True, separators=(',', ':')) + "\n"
                )
                self._ledger_file.flush()
                os.fsync(self._ledger_file.fileno())
            except Exception as e:
                logger.error(f"JSONL write failed: {e}")

        self.last_hash = this_hash
        return this_hash

    def set_metadata(self, key: str, value: str):
        cursor = self._conn.cursor()
        cursor.execute("INSERT OR REPLACE INTO case_metadata (key, value) VALUES (?, ?)", (key, value))
        self._conn.commit()

    def get_metadata(self, key: str) -> Optional[str]:
        cursor = self._conn.cursor()
        cursor.execute("SELECT value FROM case_metadata WHERE key=?", (key,))
        row = cursor.fetchone()
        return row["value"] if row else None

    def add_baseline_file(self, path: str, size: int, mtime: int, sha256: str):
        cursor = self._conn.cursor()
        try:
            cursor.execute("""
                INSERT INTO baseline_files (path, size, mtime, sha256) 
                VALUES (?, ?, ?, ?)
            """, (path, size, mtime, sha256))
            self._conn.commit()
        except sqlite3.IntegrityError:
            pass # Already exists

    def get_ledger_path(self) -> str:
        """Return the path to the JSONL append-only ledger."""
        return self._ledger_path

    def rebuild_search_index(self) -> bool:
        """Rebuild the FTS5 index from existing derived_artifacts rows."""
        if not self._fts_enabled:
            return False
        try:
            cursor = self._conn.cursor()
            cursor.execute("INSERT INTO artifacts_fts(artifacts_fts) VALUES('rebuild')")
            self._conn.commit()
            return True
        except sqlite3.OperationalError as e:
            logger.warning(f"FTS5 rebuild failed: {e}")
            return False

    def search_artifacts(
        self,
        query: Optional[str] = None,
        artifact_type: Optional[str] = None,
        actor: Optional[str] = None,
        start_ms: Optional[int] = None,
        end_ms: Optional[int] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        Fast indexed + FTS5 search over derived_artifacts.
        Falls back to case-insensitive LIKE matching if FTS5 is unavailable.
        """
        cursor = self._conn.cursor()
        clauses: List[str] = []
        params: List[Any] = []

        use_fts = bool(query and query.strip() and self._fts_enabled)
        if use_fts:
            # Quote bare tokens safely for FTS5 MATCH syntax.
            safe_terms = [f'"{tok.replace(chr(34), "")}"' for tok in query.strip().split() if tok.strip()]
            match_expr = " AND ".join(safe_terms)
            sql = (
                "SELECT d.* FROM derived_artifacts d "
                "JOIN artifacts_fts f ON f.rowid = d.id "
            )
            clauses.append("artifacts_fts MATCH ?")
            params.append(match_expr)
        else:
            sql = "SELECT d.* FROM derived_artifacts d "
            if query and query.strip():
                like = f"%{query.strip()}%"
                clauses.append("(d.details LIKE ? OR d.actor LIKE ? OR d.source_path LIKE ? OR d.artifact_type LIKE ?)")
                params.extend([like, like, like, like])

        if artifact_type:
            clauses.append("d.artifact_type = ?")
            params.append(artifact_type)
        if actor:
            clauses.append("d.actor = ?")
            params.append(actor)
        if start_ms is not None:
            clauses.append("d.timestamp_utc >= ?")
            params.append(int(start_ms))
        if end_ms is not None:
            clauses.append("d.timestamp_utc <= ?")
            params.append(int(end_ms))

        if clauses:
            sql += "WHERE " + " AND ".join(clauses) + " "
        sql += "ORDER BY d.timestamp_utc ASC, d.id ASC LIMIT ?"
        params.append(max(1, min(int(limit), 5000)))

        try:
            cursor.execute(sql, params)
            return [dict(row) for row in cursor.fetchall()]
        except sqlite3.OperationalError:
            if use_fts:
                # Graceful fallback if query syntax trips FTS5 parser
                like = f"%{query.strip()}%"
                fallback_sql = (
                    "SELECT * FROM derived_artifacts "
                    "WHERE (details LIKE ? OR actor LIKE ? OR source_path LIKE ?) "
                    "ORDER BY timestamp_utc ASC, id ASC LIMIT ?"
                )
                cursor.execute(fallback_sql, (like, like, like, max(1, min(int(limit), 5000))))
                return [dict(row) for row in cursor.fetchall()]
            raise

    def get_artifact_counts(self) -> Dict[str, int]:
        """Return grouped counts per artifact_type via a single indexed query."""
        cursor = self._conn.cursor()
        cursor.execute(
            "SELECT artifact_type, COUNT(*) AS cnt FROM derived_artifacts "
            "GROUP BY artifact_type ORDER BY cnt DESC, artifact_type ASC"
        )
        return {row["artifact_type"] or "UNKNOWN": row["cnt"] for row in cursor.fetchall()}

    def get_artifacts_in_window(
        self,
        start_ms: int,
        end_ms: int,
        artifact_types: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Fetch all derived_artifacts within [start_ms, end_ms] ordered deterministically."""
        cursor = self._conn.cursor()
        sql = "SELECT * FROM derived_artifacts WHERE timestamp_utc BETWEEN ? AND ? "
        params: List[Any] = [int(start_ms), int(end_ms)]
        if artifact_types:
            placeholders = ",".join("?" for _ in artifact_types)
            sql += f"AND artifact_type IN ({placeholders}) "
            params.extend(artifact_types)
        sql += "ORDER BY timestamp_utc ASC, artifact_type ASC, source_path ASC, id ASC"
        cursor.execute(sql, params)
        return [dict(row) for row in cursor.fetchall()]

    def record_report_generated(self) -> None:
        """Snapshot the current data revision when a report is successfully written."""
        now_ms = TimeProvider.now_ms()
        cursor = self._conn.cursor()
        cursor.execute("""
            UPDATE report_state
            SET last_report_revision = data_revision,
                last_report_at = ?
            WHERE id = 1
        """, (now_ms,))
        self._conn.commit()

    def get_report_staleness(self) -> Dict[str, Any]:
        """Check whether the case database has changed since the last generated report."""
        cursor = self._conn.cursor()
        cursor.execute("SELECT * FROM report_state WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            return {"data_revision": 0, "last_report_revision": None, "stale": True}
        last_rev = row["last_report_revision"]
        cur_rev = row["data_revision"]
        return {
            "data_revision": cur_rev,
            "artifact_revision": row["artifact_revision"],
            "last_report_revision": last_rev,
            "last_report_at": row["last_report_at"],
            "stale": (last_rev is None) or (last_rev < cur_rev),
        }

    def checkpoint(self):
        """Flush WAL pages to case.db using checkpoint."""
        try:
            cursor = self._conn.cursor()
            cursor.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self._conn.commit()
            logger.info("Database WAL checkpoint completed.")
        except Exception as e:
            logger.warning(f"Database checkpoint failed: {e}")

    def close(self):
        if self._ledger_file:
            try:
                self._ledger_file.close()
            except Exception:
                pass
        self._conn.close()
