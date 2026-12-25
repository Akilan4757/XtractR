"""
MITRE ATT&CK Navigator Layer Exporter for XtractR.

Maps extracted XtractR artifact types and rule IDs to ATT&CK techniques
(supporting both `enterprise-attack` and `mobile-attack` domains) and
writes a valid Navigator v4.5 JSON layer file.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

from core.database import CaseDatabase

# Maps (artifact_type or rule_id substring) -> (technique_id, default_score, color, rationale)
_TECHNIQUE_RULES: Tuple[Tuple[str, str, int, str, str], ...] = (
    ("SPYWARE_ALERT", "T1409", 95, "#e53935", "Mobile spyware / IOC detection alert"),
    ("YARA_MATCH", "T1204", 85, "#fb8c00", "Malicious payload signature matched via YARA"),
    ("SECRET_EXPOSURE", "T1552", 80, "#fdd835", "Exposed credentials/tokens found on device"),
    ("CLOUD_MFA_DISABLED", "T1556", 90, "#e53935", "Cloud MFA / authentication security weakened"),
    ("CLOUD_INBOX_RULE", "T1114.003", 80, "#fb8c00", "Mail forwarding or inbox rule created"),
    ("CLOUD_IAM_CHANGE", "T1098", 85, "#fb8c00", "IAM / role / privilege policy modified"),
    ("CLOUD_SA_KEY", "T1098.001", 80, "#fb8c00", "Service account key or credential created"),
    ("CLOUD_SECRET_ACCESS", "T1552.001", 75, "#fdd835", "Cloud secret manager entry accessed"),
    ("LINUX_AUTH_ALERT", "T1110", 75, "#fdd835", "Suspicious authentication or privilege event"),
    ("WINDOWS_EVENT", "T1059", 60, "#4fc3f7", "Windows event log activity observed"),
    ("OFFICE_MACRO", "T1204.002", 85, "#fb8c00", "Document contains embedded VBA macro project"),
    ("CARVED_SQLITE", "T1070", 55, "#4fc3f7", "Unlinked/embedded SQLite database carved from dump"),
    ("NETWORK_DNS", "T1071.004", 50, "#81c784", "DNS resolution activity captured"),
    ("NETWORK_HTTP", "T1071.001", 55, "#4fc3f7", "HTTP web traffic captured"),
    ("MEMORY_IOC", "T1055", 70, "#fdd835", "Indicator extracted directly from memory image"),
    ("DOWNLOAD", "T1105", 55, "#4fc3f7", "External file downloaded to device"),
)


def build_navigator_layer(
    case_id: str,
    records: List[Dict[str, Any]],
    domain: str = "enterprise-attack",
) -> Dict[str, Any]:
    """Build a MITRE ATT&CK Navigator v4.5 layer JSON dict."""
    hits: Dict[str, Dict[str, Any]] = {}

    for row in records:
        atype = str(row.get("artifact_type") or "").upper()
        details = str(row.get("details") or "").upper()

        for marker, tid, score, color, rationale in _TECHNIQUE_RULES:
            if atype == marker or marker in details:
                entry = hits.get(tid)
                if entry is None:
                    hits[tid] = {
                        "score": score,
                        "color": color,
                        "count": 1,
                        "notes": {rationale},
                    }
                else:
                    entry["count"] += 1
                    entry["notes"].add(rationale)
                    if score > entry["score"]:
                        entry["score"] = score
                        entry["color"] = color

    techniques: List[Dict[str, Any]] = []
    for tid in sorted(hits.keys()):
        item = hits[tid]
        node: Dict[str, Any] = {
            "techniqueID": tid,
            "score": item["score"],
            "color": item["color"],
            "comment": f"{item['count']} event(s): " + "; ".join(sorted(item["notes"])),
            "enabled": True,
        }
        if "." in tid:
            node["showSubtechniques"] = True
        techniques.append(node)

    return {
        "name": f"XtractR Case {case_id}",
        "versions": {"attack": "16", "navigator": "4.5", "layer": "4.5"},
        "domain": domain,
        "description": f"Automated ATT&CK technique mapping for XtractR case {case_id}",
        "sorting": 3,
        "layout": {"layout": "side", "showName": True, "showID": True},
        "techniques": techniques,
        "gradient": {
            "colors": ["#e0f7fa", "#4fc3f7", "#fdd835", "#fb8c00", "#e53935"],
            "minValue": 0,
            "maxValue": 100,
        },
        "metadata": [],
    }


def export_attack_layer(
    db: CaseDatabase,
    output_dir: str,
    domain: str = "enterprise-attack",
    case_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Export ATT&CK Navigator JSON layer file from derived_artifacts."""
    resolved_case = case_id or db.get_metadata("case_id") or "UNKNOWN"
    cur = db._conn.cursor()
    cur.execute("SELECT artifact_type, details FROM derived_artifacts")
    rows = [dict(r) for r in cur.fetchall()]

    layer = build_navigator_layer(resolved_case, rows, domain=domain)
    out_path = os.path.join(output_dir, "attack_navigator.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(layer, fh, indent=2, sort_keys=True)

    return {
        "domain": domain,
        "techniques_mapped": len(layer["techniques"]),
        "output_path": out_path,
    }
