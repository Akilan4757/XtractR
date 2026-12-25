import pytest

from core import plugin_engine
from core.database import CaseDatabase
from core.ingest import get_vfs
from core.plugin_engine import PluginEngine, ResourceLimitError


def test_strict_mode_refuses_execution_without_filesystem_network_backend(tmp_path):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    db = CaseDatabase(str(tmp_path / "case.db"))
    try:
        engine = PluginEngine(str(plugins), db, isolation_mode="strict")
        with pytest.raises(RuntimeError, match="no enforced filesystem/network sandbox"):
            engine.run_filtered(get_vfs(str(evidence)))
        row = db._conn.execute(
            "SELECT action FROM custody_events ORDER BY id DESC LIMIT 1").fetchone()
        assert row[0] == "PLUGIN_ISOLATION_REFUSED"
    finally:
        db.close()


def test_windows_resource_limit_failure_is_not_silently_ignored(monkeypatch):
    monkeypatch.setattr(plugin_engine.platform, "system", lambda: "Windows")

    def fail():
        raise ResourceLimitError("job assignment failed")

    monkeypatch.setattr(plugin_engine, "_apply_windows_job_limits", fail)
    with pytest.raises(ResourceLimitError, match="job assignment failed"):
        plugin_engine._apply_resource_limits()


def test_invalid_isolation_mode_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="must be 'resource' or 'strict'"):
        PluginEngine(str(tmp_path), isolation_mode="none")
