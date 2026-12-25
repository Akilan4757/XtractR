import io, os, sqlite3, tarfile, zipfile

import pytest

from core.coverage import build_coverage
from core.database import CaseDatabase
from core.timeparse import iso_to_ms
from core.vfs.archive import ArchiveVFS
from core.vfs.directory import DirectoryVFS
from plugins.ios_artifacts_parser import iOSArtifactsParser
from plugins.linux_cloud_parser import LinuxCloudParser
from plugins.windows_artifacts import WindowsArtifactsPlugin

SMS_ID = "3d0d7e5fb2ce288813306e4d4636395e047a3d28"


@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_archive_walks_nested_folders(tmp_path, kind):
    path = tmp_path / f"e.{kind}"
    if kind == "zip":
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("data/a/b.txt", "x")
    else:
        with tarfile.open(path, "w") as t:
            info = tarfile.TarInfo("data/a/b.txt")
            info.size = 1
            t.addfile(info, io.BytesIO(b"x"))
    found = [f for _, _, files in ArchiveVFS(str(path)).walk("") for f in files]
    assert found == ["b.txt"]


def _db(path, *statements):
    conn = sqlite3.connect(path)
    for statement in statements:
        conn.execute(statement)
    conn.commit()
    conn.close()


def test_hashed_itunes_backup_is_parsed(tmp_path):
    _db(tmp_path / "Manifest.db", "create table Files(fileID,domain,relativePath)",
        f"insert into Files values('{SMS_ID}','HomeDomain','Library/SMS/sms.db')",
        "insert into Files values('../../x','HomeDomain','Library/SMS/sms.db')")
    (tmp_path / "3d").mkdir()
    _db(tmp_path / "3d" / SMS_ID, "create table message(text,date,is_from_me)",
        "insert into message values('hi',700000000,1)")
    arts = iOSArtifactsParser().parse(DirectoryVFS(str(tmp_path)), {})
    assert [a.details["body"] for a in arts if a.artifact_type == "IOS_SMS"] == ["hi"]


def test_timestamps(tmp_path):
    assert iso_to_ms("2025-01-02T03:04:05Z") == 1735787045000
    assert iso_to_ms("2025-01-02T03:04:05") == 0  # zone unknown
    (tmp_path / "s.evtx.xml").write_text(
        '<Event><System><EventID>1</EventID><TimeCreated SystemTime="2025-01-02T03:04:05.1234567Z"/></System></Event>')
    (tmp_path / "auth.log").write_text(
        "2025-01-02T08:34:05+05:30 h sshd[1]: Failed password for root from 1.2.3.4 port 22\n"
        "Jan  2 03:04:05 h sshd[1]: Failed password for root from 1.2.3.4 port 22\n")
    vfs = DirectoryVFS(str(tmp_path))
    assert WindowsArtifactsPlugin().parse(vfs, {})[0].timestamp_utc == 1735787045123
    first, second = LinuxCloudParser().parse(vfs, {})
    assert first.timestamp_utc == 1735787045000
    assert second.timestamp_utc == 0 and second.details["time_status"] == "unknown"


def test_coverage_reports_every_file(tmp_path):
    db = CaseDatabase(str(tmp_path / "case.db"))
    db.log_event("PLUGIN_PARTIAL_FAILURE", "Plugin=x: parse failed on bad.db: boom")
    report = build_coverage(db, [{"path": "bad.db"}, {"path": "other.bin"}])
    assert [f["status"] for f in report["files"]] == ["error", "no_artifacts"]
