"""Adapter from the canonical core case database to restored CASE/UCO export."""
import json
import os

from orchestrator.reporting.case_uco_export import generate_case_bundle


def export_case_uco(db, case_dir):
    """Export current core artifacts through the legacy UCO serializer.

    This is a one-way presentation adapter: it does not create a legacy DB,
    ledger, keypair, or alter evidence. The returned JSON-LD file should be
    included in a subsequent signed XtractR export to be covered by its manifest.
    """
    case_id = db.get_metadata("case_id") or os.path.basename(os.path.abspath(case_dir))
    cursor = db._conn.cursor()
    cursor.execute("""
        SELECT artifact_type, COUNT(*) AS records
        FROM derived_artifacts GROUP BY artifact_type ORDER BY artifact_type
    """)
    artifact_layer = {}
    for row in cursor.fetchall():
        name = str(row["artifact_type"] or "UNKNOWN")
        artifact_layer[name] = {
            "record_count": int(row["records"]),
            "status": "EXTRACTED",
        }
    seal_path = os.path.join(case_dir, "seal.json")
    merkle_root = "N/A"
    if os.path.isfile(seal_path):
        with open(seal_path, "r", encoding="utf-8") as stream:
            seal = json.load(stream)
        merkle_root = seal.get("system_root", seal.get("merkle_root", "N/A"))
    manifest = {
        "case_metadata": {"tool_version": "core"},
        "artifact_layer": artifact_layer,
        "integrity": {"merkle_root": merkle_root},
    }
    return generate_case_bundle(case_id, manifest, case_dir)
