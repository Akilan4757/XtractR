"""
Deterministic IOC Extractor & STIX 2.1 / CSV Exporter for XtractR.

Scans `derived_artifacts` rows for network, file-hash, and email indicators,
deduplicates them canonically, and exports SIEM/EDR-ready STIX 2.1 JSON
bundles and CSV tables without requiring external STIX dependencies.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple

from core.database import CaseDatabase

_STIX_NAMESPACE = uuid.UUID("c4b7a9e2-6b1f-4d30-9f5c-2f8a1e0b7741")

_IOC_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("url", re.compile(r"https?://[^\s\"'<>)\]]{4,300}", re.IGNORECASE)),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}\b")),
    ("sha256", re.compile(r"\b[a-fA-F0-9]{64}\b")),
    ("sha1", re.compile(r"\b[a-fA-F0-9]{40}\b")),
    ("md5", re.compile(r"\b[a-fA-F0-9]{32}\b")),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    (
        "domain",
        re.compile(
            r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
            r"(?:com|net|org|io|co|info|biz|gov|edu|mil|xyz|ru|cn|de|uk|in|app|dev|cloud|me|cc|tv|ly|top|site|online)\b",
            re.IGNORECASE,
        ),
    ),
)

_IGNORED_EXTENSIONS = (".db", ".sqlite", ".png", ".jpg", ".jpeg", ".json", ".csv", ".txt", ".xml")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _stix_id(stix_type: str, seed: str) -> str:
    return f"{stix_type}--{uuid.uuid5(_STIX_NAMESPACE, f'{stix_type}:{seed}')}"


def _classify_ip(value: str) -> str:
    try:
        addr = ipaddress.ip_address(value)
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            return "internal_ipv4" if addr.version == 4 else "internal_ipv6"
        return "external_ipv4" if addr.version == 4 else "external_ipv6"
    except ValueError:
        return "ipv4"


def _to_stix_pattern(ioc_type: str, value: str) -> str | None:
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    mapping = {
        "external_ipv4": f"[ipv4-addr:value = '{escaped}']",
        "internal_ipv4": f"[ipv4-addr:value = '{escaped}']",
        "external_ipv6": f"[ipv6-addr:value = '{escaped}']",
        "internal_ipv6": f"[ipv6-addr:value = '{escaped}']",
        "domain": f"[domain-name:value = '{escaped}']",
        "url": f"[url:value = '{escaped}']",
        "email": f"[email-addr:value = '{escaped}']",
        "md5": f"[file:hashes.MD5 = '{escaped}']",
        "sha1": f"[file:hashes.'SHA-1' = '{escaped}']",
        "sha256": f"[file:hashes.'SHA-256' = '{escaped}']",
    }
    return mapping.get(ioc_type)


def extract_iocs_from_records(records: Iterable[Dict[str, object]]) -> List[Dict[str, str]]:
    """Extract deduplicated, deterministically sorted IOCs from artifact rows."""
    seen: Set[Tuple[str, str]] = set()
    iocs: List[Dict[str, str]] = []

    for row in records:
        art_type = str(row.get("artifact_type") or "UNKNOWN")
        source = str(row.get("source_path") or "")
        actor = str(row.get("actor") or "")
        details = str(row.get("details") or "")
        blob = f"{actor}\n{details}"

        # Track SHA-256 recorded on the derived artifact row itself
        row_hash = str(row.get("sha256") or "").strip().lower()
        if len(row_hash) == 64 and all(c in "0123456789abcdef" for c in row_hash):
            key = ("sha256", row_hash)
            if key not in seen:
                seen.add(key)
                iocs.append({"type": "sha256", "value": row_hash, "source": source, "artifact_type": art_type})

        for raw_type, pattern in _IOC_PATTERNS:
            for match in pattern.finditer(blob):
                val = match.group(0).strip().rstrip(".,;:")
                if raw_type == "domain":
                    low = val.lower()
                    if any(low.endswith(ext) for ext in _IGNORED_EXTENSIONS):
                        continue
                    val = low
                elif raw_type in ("md5", "sha1", "sha256", "email"):
                    val = val.lower()
                elif raw_type == "ipv4":
                    raw_type_resolved = _classify_ip(val)
                    key = (raw_type_resolved, val)
                    if key not in seen:
                        seen.add(key)
                        iocs.append({"type": raw_type_resolved, "value": val, "source": source, "artifact_type": art_type})
                    continue

                key = (raw_type, val)
                if key not in seen:
                    seen.add(key)
                    iocs.append({"type": raw_type, "value": val, "source": source, "artifact_type": art_type})

    iocs.sort(key=lambda item: (item["type"], item["value"], item["source"]))
    return iocs


def build_stix_bundle(case_id: str, iocs: List[Dict[str, str]]) -> Dict[str, object]:
    """Construct a valid STIX 2.1 JSON bundle dict using deterministic UUIDv5 IDs."""
    created = _utc_now_iso()
    identity_id = _stix_id("identity", f"xtractr-case:{case_id}")
    objects: List[Dict[str, object]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": created,
            "modified": created,
            "name": f"XtractR Case {case_id}",
            "identity_class": "system",
        }
    ]

    for ioc in iocs:
        pattern = _to_stix_pattern(ioc["type"], ioc["value"])
        if not pattern:
            continue
        ind_id = _stix_id("indicator", f"{case_id}:{ioc['type']}:{ioc['value']}")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": created,
                "modified": created,
                "created_by_ref": identity_id,
                "name": f"{ioc['type']}: {ioc['value'][:80]}",
                "description": f"Extracted from {ioc['artifact_type']} ({ioc['source']})",
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": created,
            }
        )

    return {
        "type": "bundle",
        "id": _stix_id("bundle", case_id),
        "objects": objects,
    }


def export_iocs(db: CaseDatabase, output_dir: str, case_id: Optional[str] = None) -> Dict[str, object]:
    """
    Extract IOCs from the case database and write `iocs.stix.json` and `iocs.csv`.
    Returns summary metadata with output paths and counts.
    """
    resolved_case_id = case_id or db.get_metadata("case_id") or "UNKNOWN"
    cursor = db._conn.cursor()
    cursor.execute("SELECT artifact_type, source_path, actor, details, sha256 FROM derived_artifacts")
    rows = [dict(r) for r in cursor.fetchall()]

    iocs = extract_iocs_from_records(rows)
    bundle = build_stix_bundle(resolved_case_id, iocs)

    stix_path = os.path.join(output_dir, "iocs.stix.json")
    with open(stix_path, "w", encoding="utf-8") as fh:
        json.dump(bundle, fh, indent=2, sort_keys=True)

    csv_path = os.path.join(output_dir, "iocs.csv")
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["type", "value", "artifact_type", "source"])
        for ioc in iocs:
            writer.writerow([ioc["type"], ioc["value"], ioc["artifact_type"], ioc["source"]])

    return {
        "total_iocs": len(iocs),
        "stix_path": stix_path,
        "csv_path": csv_path,
    }
