"""scripts/lab/unzip_lab.py: lab round 1 lost every created time and moved modified times by the host's time zone
(Expand-Archive on an Eastern host, +5 h). The script must restore both from file-times.csv, and stay inside dest."""

import os
import sys
import zipfile
from datetime import datetime, timezone

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="unzip_lab.py sets times with SetFileTime")

from scripts.lab.unzip_lab import unzip  # noqa: E402

CREATED = datetime(2026, 12, 6, 2, 30, 11, tzinfo=timezone.utc)
MODIFIED = datetime(2026, 12, 6, 3, 12, 52, tzinfo=timezone.utc)


def _created(p) -> datetime:
    st = os.stat(p)
    return datetime.fromtimestamp(getattr(st, "st_birthtime", st.st_ctime), tz=timezone.utc)


def _modified(p) -> datetime:
    return datetime.fromtimestamp(os.stat(p).st_mtime, tz=timezone.utc)


def test_times_come_back_from_the_manifest(tmp_path):
    z = tmp_path / "round.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr(zipfile.ZipInfo("round/C/ProgramData/AnyDesk/ad_svc.trace", (2026, 12, 5, 22, 12, 52)), b"x")
        zf.writestr(zipfile.ZipInfo("round/collection.txt", (2026, 12, 6, 3, 20, 0)), b"notes")
        zf.writestr("round/file-times.csv", "Path,CreatedUtc,ModifiedUtc\r\n"
                    f"C\\ProgramData\\AnyDesk\\ad_svc.trace,{CREATED.isoformat()},{MODIFIED.isoformat()}\r\n")
    root, n, how = unzip(str(z), str(tmp_path / "out"))
    trace = os.path.join(root, "C", "ProgramData", "AnyDesk", "ad_svc.trace")
    assert n == 3 and "1 file(s) from file-times.csv" in how
    assert _created(trace) == CREATED and _modified(trace) == MODIFIED
    notes = os.path.join(root, "collection.txt")              # not in the manifest: zip time read as UTC
    assert _modified(notes) == datetime(2026, 12, 6, 3, 20, tzinfo=timezone.utc) == _created(notes)
    assert "UNZIP-NOTE.txt" in os.listdir(root)


def test_entries_outside_dest_and_a_full_target_are_refused(tmp_path):
    z = tmp_path / "evil.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("round/../../escaped.txt", b"x")
    with pytest.raises(SystemExit, match="outside"):
        unzip(str(z), str(tmp_path / "out"))
    assert not (tmp_path / "escaped.txt").exists()
    ok = tmp_path / "ok.zip"
    with zipfile.ZipFile(ok, "w") as zf:
        zf.writestr("round/a.txt", b"x")
    (tmp_path / "out2" / "round").mkdir(parents=True)
    (tmp_path / "out2" / "round" / "existing.txt").write_text("keep")
    with pytest.raises(SystemExit, match="not empty"):
        unzip(str(ok), str(tmp_path / "out2"))
