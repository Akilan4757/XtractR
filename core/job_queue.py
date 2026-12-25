"""
Cross-Platform Persistent Job Queue for XtractR.

SQLite-backed extraction/analysis job tracker that works identically on
Windows and Linux (no POSIX-only flock dependency). Marks unfinished
jobs from dead runs as `interrupted` so partial work is never mistaken
for completed extraction.
"""
from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional

from core.time_provider import TimeProvider

_JOBS_SCHEMA = """
CREATE TABLE IF NOT EXISTS background_jobs (
    job_id TEXT PRIMARY KEY,
    batch_id TEXT NOT NULL,
    task_name TEXT NOT NULL,
    worker_pid INTEGER NOT NULL,
    status TEXT NOT NULL, -- queued, running, completed, failed, interrupted
    params_json TEXT,
    result_json TEXT,
    error_text TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_jobs_batch ON background_jobs (batch_id);
"""


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


class JobQueueManager:
    """Thread-safe persistent job queue stored inside the case SQLite DB."""

    def __init__(self, db_path: str, max_workers: int = 4) -> None:
        self.db_path = db_path
        self.max_workers = max(1, int(max_workers))
        self._init_table()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_table(self) -> None:
        with contextlib.closing(self._connect()) as conn:
            conn.executescript(_JOBS_SCHEMA)
            conn.commit()

    def recover_interrupted(self) -> int:
        """Detect any `running` / `queued` jobs left by dead PIDs and mark them interrupted."""
        recovered = 0
        now = TimeProvider.now_ms()
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT job_id, worker_pid FROM background_jobs WHERE status IN ('queued', 'running')"
            ).fetchall()
            for r in rows:
                if not _pid_alive(int(r["worker_pid"])):
                    conn.execute(
                        "UPDATE background_jobs SET status='interrupted', updated_at=?, "
                        "error_text='Worker process exited before completion' WHERE job_id=?",
                        (now, r["job_id"]),
                    )
                    recovered += 1
            conn.commit()
        return recovered

    def submit_batch(
        self,
        tasks: List[Dict[str, Any]],
        runner: Callable[[str, Dict[str, Any]], Any],
        batch_id: Optional[str] = None,
    ) -> str:
        """
        Execute a batch of independent tasks concurrently while recording
        every state transition persistently in SQLite.
        Each item in `tasks`: {"name": str, "params": dict}.
        """
        bid = batch_id or f"batch_{uuid.uuid4().hex[:12]}"
        now = TimeProvider.now_ms()
        pid = os.getpid()

        registered: List[tuple[str, str, Dict[str, Any]]] = []
        with contextlib.closing(self._connect()) as conn:
            for item in tasks:
                jid = f"job_{uuid.uuid4().hex[:12]}"
                tname = str(item["name"])
                params = dict(item.get("params") or {})
                conn.execute(
                    "INSERT INTO background_jobs "
                    "(job_id, batch_id, task_name, worker_pid, status, params_json, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, 'queued', ?, ?, ?)",
                    (jid, bid, tname, pid, json.dumps(params, sort_keys=True), now, now),
                )
                registered.append((jid, tname, params))
            conn.commit()

        def _exec_one(job_id: str, name: str, params: Dict[str, Any]) -> None:
            t0 = TimeProvider.now_ms()
            with contextlib.closing(self._connect()) as conn:
                conn.execute(
                    "UPDATE background_jobs SET status='running', updated_at=? WHERE job_id=?",
                    (t0, job_id),
                )
                conn.commit()
            try:
                res = runner(name, params)
                t1 = TimeProvider.now_ms()
                with contextlib.closing(self._connect()) as conn:
                    conn.execute(
                        "UPDATE background_jobs SET status='completed', result_json=?, updated_at=? WHERE job_id=?",
                        (json.dumps(res, default=str, sort_keys=True), t1, job_id),
                    )
                    conn.commit()
            except Exception as exc:
                t1 = TimeProvider.now_ms()
                with contextlib.closing(self._connect()) as conn:
                    conn.execute(
                        "UPDATE background_jobs SET status='failed', error_text=?, updated_at=? WHERE job_id=?",
                        (str(exc), t1, job_id),
                    )
                    conn.commit()

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures: List[Future[None]] = [
                pool.submit(_exec_one, jid, tname, params)
                for jid, tname, params in registered
            ]
            for fut in futures:
                fut.result()

        return bid

    def get_batch_summary(self, batch_id: Optional[str] = None) -> Dict[str, Any]:
        """Return status counts and job rows (optionally filtered by batch_id)."""
        self.recover_interrupted()
        with contextlib.closing(self._connect()) as conn:
            if batch_id:
                rows = conn.execute(
                    "SELECT * FROM background_jobs WHERE batch_id=? ORDER BY created_at ASC, job_id ASC",
                    (batch_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM background_jobs ORDER BY created_at DESC LIMIT 100"
                ).fetchall()

        counts: Dict[str, int] = {}
        jobs: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            st = d["status"]
            counts[st] = counts.get(st, 0) + 1
            jobs.append(d)

        return {"batch_id": batch_id, "counts": counts, "total": len(jobs), "jobs": jobs}
