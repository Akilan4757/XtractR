import json

from core.case_uco import export_case_uco
from core.database import CaseDatabase


def test_core_database_exports_case_uco_without_parallel_case_state(tmp_path):
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    db = CaseDatabase(str(case_dir / "case.db"))
    try:
        db.set_metadata("case_id", "UCO-TEST")
        db._conn.execute(
            "INSERT INTO derived_artifacts (artifact_type, source_path, sha256, plugin_name, plugin_version, details) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("SMS", "data/mmssms.db", "a" * 64, "SMS Parser", "1.0", '{"body":"fixture"}'),
        )
        db._conn.commit()
        path = export_case_uco(db, str(case_dir))
        with open(path, encoding="utf-8") as stream:
            bundle = json.load(stream)
        assert bundle["@type"] == "case-core:Bundle"
        objects = bundle["uco-core:object"]
        assert any(item.get("uco-core:name") == "SMS" for item in objects)
        sms = next(item for item in objects if item.get("uco-core:name") == "SMS")
        assert sms["uco-core:hasFacet"][0]["uco-observable:hash"] == []
        action = next(item for item in objects if item.get("uco-core:name") == "Extract SMS")
        assert action["uco-core:description"] == "1 records extracted"
        assert not (case_dir / "orchestrator.db").exists()
    finally:
        db.close()
