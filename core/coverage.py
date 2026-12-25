"""Per-file coverage record: which evidence files yielded artifacts, which did not."""


def build_coverage(db, evidence_files) -> dict:
    cur = db._conn.cursor()
    cur.execute("SELECT source_path, plugin_name, COUNT(*) FROM derived_artifacts "
                "GROUP BY source_path, plugin_name ORDER BY source_path, plugin_name")
    hits = {}
    for path, plugin, count in cur.fetchall():
        hits.setdefault(_norm(path), {})[plugin] = count
    cur.execute("SELECT details FROM custody_events WHERE action = 'PLUGIN_PARTIAL_FAILURE'")
    errors = sorted(str(row[0]) for row in cur.fetchall())
    cur.execute("SELECT plugin_name, status, error_msg FROM plugin_runs "
                "WHERE status != 'SUCCESS' ORDER BY plugin_name")
    failed_runs = [{"plugin": p, "status": s, "error": e} for p, s, e in cur.fetchall()]

    files = []
    for item in evidence_files:
        path = _norm(item["path"])
        file_errors = [e for e in errors if f" on {path}:" in e.replace("\\", "/")]
        status = "error" if file_errors else "artifacts" if path in hits else "no_artifacts"
        files.append({"path": item["path"], "sha256": item.get("hashes", {}).get("sha256"), "status": status,
                      "artifacts": hits.get(path, {}), "errors": file_errors})
    totals = {s: sum(f["status"] == s for f in files) for s in ("artifacts", "no_artifacts", "error")}
    return {"totals": totals, "files": files, "plugin_errors": errors, "failed_runs": failed_runs}


def _norm(path) -> str:
    return str(path or "").replace("\\", "/").lstrip("/")
