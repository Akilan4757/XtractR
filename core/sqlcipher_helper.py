"""
Safe SQLCipher Decryption Helper for XtractR.

Supports user-supplied passphrases and raw 64-hex keys with proper SQL
literal escaping (prevents the single-quote PRAGMA injection bug).
Gracefully reports unavailability if neither `pysqlcipher3` nor `sqlcipher3`
is installed in the current environment.
"""
from __future__ import annotations

import contextlib
import os
import re
from typing import Any, Dict, List, Optional

_HEX_KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _load_sqlcipher_driver() -> Any:
    for mod_name in ("sqlcipher3", "pysqlcipher3.dbapi2"):
        try:
            if mod_name == "sqlcipher3":
                import sqlcipher3  # type: ignore
                return sqlcipher3
            from pysqlcipher3 import dbapi2 as sqlcipher  # type: ignore
            return sqlcipher
        except ImportError:
            continue
    return None


def _safe_pragma_key_sql(secret: str, is_raw_hex: bool = False) -> str:
    """
    Build a safely escaped SQLCipher `PRAGMA key` statement.
    Escapes embedded single quotes (`'` -> `''`) and supports raw hex keys.
    """
    if is_raw_hex or _HEX_KEY_RE.match(secret):
        cleaned = secret.strip()
        if not _HEX_KEY_RE.match(cleaned):
            raise ValueError("Raw SQLCipher key must be exactly 64 hexadecimal characters")
        return f"PRAGMA key = \"x'{cleaned}'\""
    escaped = secret.replace("'", "''")
    return f"PRAGMA key = '{escaped}'"


def _safe_ident(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def try_open_sqlcipher_db(
    db_path: str,
    passphrases: List[str],
    preview_rows: int = 10,
    max_tables: int = 5,
    raw_hex: bool = False,
) -> Dict[str, Any]:
    """
    Attempt to unlock an encrypted SQLite/SQLCipher DB read-only-style
    using caller-supplied passphrases/keys. Returns structured results
    without ever returning the secret passphrase itself.
    """
    if not os.path.isfile(db_path):
        return {"status": "error", "error": f"Database not found: {db_path}", "tables": []}

    driver = _load_sqlcipher_driver()
    if driver is None:
        return {
            "status": "driver_missing",
            "error": "Install sqlcipher3 or pysqlcipher3 to decrypt SQLCipher databases",
            "tables": [],
        }

    for idx, secret in enumerate(passphrases):
        conn = None
        try:
            pragma_sql = _safe_pragma_key_sql(secret, is_raw_hex=raw_hex)
            conn = driver.connect(db_path)
            conn.execute(pragma_sql)
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
                ).fetchall()
            ]
            if not tables:
                continue

            previews: Dict[str, List[Dict[str, Any]]] = {}
            for tbl in tables[:max_tables]:
                quoted = _safe_ident(tbl)
                try:
                    cur = conn.execute(f"SELECT * FROM {quoted} LIMIT ?", (int(preview_rows),))
                    cols = [d[0] for d in cur.description] if cur.description else []
                    previews[tbl] = [dict(zip(cols, row)) for row in cur.fetchall()]
                except Exception:
                    continue

            return {
                "status": "unlocked",
                "key_index": idx,
                "key_was_empty": (secret == ""),
                "tables": tables,
                "previews": previews,
            }
        except Exception:
            continue
        finally:
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.close()

    return {
        "status": "locked",
        "error": f"None of the {len(passphrases)} supplied key(s) unlocked {os.path.basename(db_path)}",
        "tables": [],
    }
