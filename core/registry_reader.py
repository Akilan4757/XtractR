"""
Targeted Windows Registry Reader for XtractR.

Supports full key/value traversal (with FILETIME, REG_BINARY, and REG_MULTI_SZ
decoding) when `python-registry` is installed, plus pure-Python `regf` header
inspection and persistence-indicator carving when running dependency-free.
"""
from __future__ import annotations

import datetime
import re
import struct
from typing import Any, Dict, List, Optional

_REGF_MAGIC = b"regf"
_FILETIME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)

# High-value forensic persistence / execution key paths by hive type
DEFAULT_KEY_PATHS: Dict[str, List[str]] = {
    "software": [
        r"Microsoft\Windows\CurrentVersion\Run",
        r"Microsoft\Windows\CurrentVersion\RunOnce",
        r"Microsoft\Windows NT\CurrentVersion\Winlogon",
    ],
    "system": [
        r"CurrentControlSet\Services",
        r"ControlSet001\Enum\USBSTOR",
        r"ControlSet001\Control\ComputerName\ComputerName",
    ],
    "ntuser.dat": [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
    ],
}

_PERSIST_HINT_RE = re.compile(
    rb"(?:CurrentVersion\\Run|RunOnce|USBSTOR|PowerShell|cmd\.exe|AppData\\Roaming)",
    re.IGNORECASE,
)


def filetime_to_iso(ft: int) -> str:
    """Convert 64-bit Windows FILETIME (100ns ticks since 1601-01-01) to UTC ISO-8601."""
    if not ft or ft <= 0:
        return ""
    try:
        dt = _FILETIME_EPOCH + datetime.timedelta(microseconds=ft // 10)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def parse_regf_header(raw: bytes) -> Dict[str, Any]:
    """Pure-Python parser for Windows Registry `regf` base block header."""
    if len(raw) < 512 or raw[:4] != _REGF_MAGIC:
        return {"valid_regf": False}
    seq_primary, seq_secondary = struct.unpack_from("<II", raw, 4)
    timestamp_ft = struct.unpack_from("<Q", raw, 12)[0]
    major, minor = struct.unpack_from("<II", raw, 20)
    # Hive original path is UTF-16LE at offset 48..112
    hive_name = raw[48:112].decode("utf-16le", errors="ignore").split("\x00", 1)[0]
    return {
        "valid_regf": True,
        "sequence_primary": seq_primary,
        "sequence_secondary": seq_secondary,
        "dirty_hive": seq_primary != seq_secondary,
        "last_written_iso": filetime_to_iso(timestamp_ft),
        "version": f"{major}.{minor}",
        "embedded_name": hive_name,
        "size_bytes": len(raw),
    }


def _decode_reg_value(reg_mod: Any, val: Any) -> Dict[str, Any]:
    vtype = val.value_type()
    raw_val = val.value()
    type_name = str(vtype)

    if vtype == reg_mod.RegBin and isinstance(raw_val, (bytes, bytearray)):
        preview = raw_val[:64].hex()
        decoded: Any = f"hex:{preview}" + ("..." if len(raw_val) > 64 else "")
        type_name = "REG_BINARY"
    elif vtype == reg_mod.RegMultiSZ:
        decoded = list(raw_val) if isinstance(raw_val, (list, tuple)) else [str(raw_val)]
        type_name = "REG_MULTI_SZ"
    elif vtype == reg_mod.RegSZ:
        decoded = str(raw_val)
        type_name = "REG_SZ"
    elif vtype == reg_mod.RegExpandSZ:
        decoded = str(raw_val)
        type_name = "REG_EXPAND_SZ"
    elif vtype == reg_mod.RegDWord:
        decoded = int(raw_val)
        type_name = "REG_DWORD"
    elif vtype == reg_mod.RegQWord:
        decoded = int(raw_val)
        type_name = "REG_QWORD"
    else:
        decoded = str(raw_val)

    return {"name": val.name(), "type": type_name, "value": decoded}


def query_hive_keys(
    hive_path: str,
    key_paths: Optional[List[str]] = None,
    max_values: int = 200,
) -> Dict[str, Any]:
    """
    Query specific key paths from a Windows Registry hive file.
    Uses `python-registry` when installed; otherwise falls back cleanly
    to pure-Python `regf` header parsing + persistence marker scanning.
    """
    with open(hive_path, "rb") as fh:
        raw = fh.read()
    header = parse_regf_header(raw)
    if not header.get("valid_regf"):
        return {"engine": "none", "header": header, "keys": []}

    try:
        from Registry import Registry  # type: ignore
    except ImportError:
        hints = sorted({m.group(0).decode("ascii", errors="ignore") for m in _PERSIST_HINT_RE.finditer(raw)})
        return {
            "engine": "pure_python_header",
            "header": header,
            "persistence_hints": hints[:50],
            "keys": [],
            "note": "Install python-registry for full key/value traversal",
        }

    reg = Registry.Registry(hive_path)
    targets = key_paths or DEFAULT_KEY_PATHS.get(hive_path.lower().split("\\")[-1].split("/")[-1], [])
    results: List[Dict[str, Any]] = []
    emitted = 0

    for kpath in targets:
        if emitted >= max_values:
            break
        try:
            key = reg.open(kpath)
        except Exception:
            continue
        vals = []
        for v in key.values():
            if emitted >= max_values:
                break
            vals.append(_decode_reg_value(Registry, v))
            emitted += 1
        ts = key.timestamp()
        results.append(
            {
                "key_path": kpath,
                "last_written_iso": ts.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else "",
                "subkey_count": len(key.subkeys()),
                "values": vals,
            }
        )

    return {"engine": "python-registry", "header": header, "keys": results}
