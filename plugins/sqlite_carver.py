"""
Raw SQLite Carver Plugin — XtractR Forensic Platform.

Scans binary dumps and unparsed image files inside the VFS for embedded
SQLite 3 databases via header magic bytes, validates each candidate
read-only, and reports recovered offsets, sizes, and table inventories.
"""
from __future__ import annotations

import hashlib
import logging
import mmap
import os
import sqlite3
import tempfile
from typing import Any, Dict, List, Set

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.sqlite_carver")

_SQLITE_HEADER = b"SQLite format 3\x00"
_VALID_PAGE_SIZES = frozenset({512, 1024, 2048, 4096, 8192, 16384, 32768, 65536})
_SCAN_EXTENSIONS = (".bin", ".raw", ".dd", ".img", ".dump", ".mem")
_MAX_CARVED_DB_BYTES = 256 * 1024 * 1024  # 256 MB safety cap per carved DB
_MAX_DBS_PER_FILE = 64

# Signature table name sets for automatic mobile database labeling
_TABLE_HINTS: Dict[str, Set[str]] = {
    "android_sms": {"sms", "threads"},
    "android_contacts": {"raw_contacts", "contacts"},
    "android_calls": {"calls"},
    "whatsapp_msgstore": {"message", "chat"},
    "whatsapp_legacy": {"messages", "chat_list"},
    "chrome_history": {"urls", "visits"},
    "signal": {"sms", "recipient"},
    "android_calendar": {"Events", "Calendars"},
    "android_downloads": {"downloads"},
}


def _infer_db_role(tables: List[str]) -> str:
    table_set = set(tables)
    for role, signature in _TABLE_HINTS.items():
        if signature.issubset(table_set):
            return role
    return "generic_sqlite"


def _parse_page_size(header: bytes) -> int:
    raw = int.from_bytes(header[16:18], "big")
    if raw == 1:
        return 65536
    return raw


def _inspect_candidate_bytes(raw_bytes: bytes) -> List[str]:
    """Validate candidate SQLite bytes in read-only mode and return table names."""
    tmp_path = ""
    conn = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as tf:
            tmp_path = tf.name
            tf.write(raw_bytes)
        uri = f"file:{os.path.abspath(tmp_path)}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        return [r[0] for r in rows if r[0]]
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


class SQLiteCarverPlugin(BasePlugin):
    ID = "sqlite-carve"
    NAME = "SQLite Carver"
    VERSION = "1.0.0"
    DESCRIPTION = "Carves embedded SQLite 3 databases from raw binary dumps"
    PLATFORMS = ["mobile", "cross-platform"]
    CATEGORY = "carving"
    TAGS = ["sqlite", "mmap", "binary", "raw"]
    COST = "heavy"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for root, _, files in vfs.walk(""):
            for fname in files:
                if fname.lower().endswith(_SCAN_EXTENSIONS):
                    return True
        return False

    def _carve_buffer(self, buf: bytes | mmap.mmap, source_path: str, buf_len: int) -> List[Artifact]:
        artifacts: List[Artifact] = []
        cursor = 0
        found = 0

        while found < _MAX_DBS_PER_FILE and cursor < buf_len:
            pos = buf.find(_SQLITE_HEADER, cursor)
            if pos == -1 or pos + 100 > buf_len:
                break

            header = bytes(buf[pos:pos + 100])
            page_size = _parse_page_size(header)
            page_count = int.from_bytes(header[28:32], "big")

            if page_size not in _VALID_PAGE_SIZES or page_count == 0:
                cursor = pos + len(_SQLITE_HEADER)
                continue

            total_size = page_size * page_count
            if total_size <= 0 or total_size > _MAX_CARVED_DB_BYTES or pos + total_size > buf_len:
                cursor = pos + page_size
                continue

            candidate = bytes(buf[pos:pos + total_size])
            try:
                tables = _inspect_candidate_bytes(candidate)
            except sqlite3.Error:
                cursor = pos + page_size
                continue

            digest = hashlib.sha256(candidate).hexdigest()
            role = _infer_db_role(tables)
            found += 1

            artifacts.append(
                Artifact(
                    artifact_id=self.derive_artifact_id("carved_db", source_path, pos, digest),
                    artifact_type="CARVED_SQLITE",
                    source_path=source_path,
                    timestamp_utc=0,
                    parser_name=self.NAME,
                    parser_version=self.VERSION,
                    actor="DEVICE",
                    details={
                        "offset_hex": f"0x{pos:x}",
                        "offset_bytes": pos,
                        "size_bytes": total_size,
                        "page_size": page_size,
                        "page_count": page_count,
                        "sha256": digest,
                        "inferred_role": role,
                        "table_count": len(tables),
                        "tables": tables[:64],
                    },
                    reference_hash=digest,
                )
            )
            cursor = pos + total_size

        return artifacts

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        results: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                if not fname.lower().endswith(_SCAN_EXTENSIONS):
                    continue
                vfs_path = os.path.join(root, fname)
                try:
                    local_path = vfs.get_local_path(vfs_path)
                    if local_path and os.path.isfile(local_path):
                        file_size = os.path.getsize(local_path)
                        if file_size < 512:
                            continue
                        with open(local_path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                            results.extend(self._carve_buffer(mm, vfs_path, file_size))
                    else:
                        # Streaming fallback for archive/disk-image VFS backends
                        seen_offsets: Set[int] = set()
                        for base_off, chunk in vfs.iter_chunks(vfs_path, chunk_size=8 * 1024 * 1024, overlap=100):
                            if len(chunk) < 512:
                                continue
                            carved = self._carve_buffer(chunk, vfs_path, len(chunk))
                            for art in carved:
                                abs_off = base_off + int(art.details["offset_bytes"])
                                if abs_off in seen_offsets:
                                    continue
                                seen_offsets.add(abs_off)
                                art.details["offset_bytes"] = abs_off
                                art.details["offset_hex"] = f"0x{abs_off:x}"
                                results.append(art)
                except Exception as exc:
                    msg = f"Carve failed on {vfs_path}: {exc}"
                    logger.warning(msg)
                    self.errors.append(msg)
        return results
