"""
Optional Forensic Tool & Asset Readiness Inspector for XtractR.

Reports which optional binaries/packages/rules are available in the
current environment so analysts know immediately which enhanced plugins
are active vs running in pure-Python fallback mode.
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import shutil
from typing import Dict, List


_OPTIONAL_BINARIES: Dict[str, str] = {
    "yara": "YARA rule scanning (plugins/yara_scanner.py)",
    "mvt-android": "Android spyware triage (plugins/mvt_scanner.py)",
    "mvt-ios": "iOS spyware triage (plugins/ios_artifacts_parser.py)",
    "vol": "Volatility 3 memory forensics (plugins/memory_analyzer.py)",
    "hayabusa": "Windows EVTX Sigma detection (plugins/windows_artifacts.py)",
    "chainsaw": "Windows EVTX rapid hunting (plugins/windows_artifacts.py)",
    "hindsight": "Deep Chromium profile forensics (plugins/chromium_deep_parser.py)",
    "log2timeline.py": "Plaso super-timeline engine (optional)",
    "readpst": "Outlook PST/OST mailbox extraction (plugins/mailbox_doc_parser.py)",
    "nfdump": "NetFlow binary parsing (plugins/pcap_analyzer.py)",
    "ollama": "Air-gapped local AI inference (core/local_ai.py)",
}

_OPTIONAL_PACKAGES: Dict[str, str] = {
    "pytsk3": "Raw/DD/IMG disk image mounting (core/vfs/tsk.py)",
    "pyewf": "E01 expert witness disk image support",
    "detect_secrets": "Enhanced secret redaction backend (core/redactor.py)",
    "PIL": "EXIF / image metadata extraction (plugins/media_scanner.py)",
}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_environment() -> Dict[str, object]:
    """Return structured availability status for all optional binaries, libs, and env assets."""
    binaries: Dict[str, Dict[str, object]] = {}
    for name, purpose in _OPTIONAL_BINARIES.items():
        found = shutil.which(name)
        binaries[name] = {
            "available": bool(found),
            "path": found,
            "purpose": purpose,
        }

    packages: Dict[str, Dict[str, object]] = {}
    for pkg, purpose in _OPTIONAL_PACKAGES.items():
        spec = importlib.util.find_spec(pkg)
        packages[pkg] = {
            "available": spec is not None,
            "purpose": purpose,
        }

    env_assets: List[Dict[str, object]] = []
    for var in ("XTRACTR_YARA_RULES", "XTRACTR_MVT_IOCS", "XTRACTR_LOCAL_MODEL", "XTRACTR_EMBED_MODEL"):
        val = os.environ.get(var, "").strip()
        entry: Dict[str, object] = {"env_var": var, "value": val or None}
        if var.endswith(("_RULES", "_IOCS")) and val:
            entry["exists"] = os.path.exists(val)
            if os.path.isfile(val):
                entry["sha256"] = sha256_file(val)
        env_assets.append(entry)

    return {
        "binaries": binaries,
        "packages": packages,
        "env_assets": env_assets,
        "pure_python_ready": True,
    }
