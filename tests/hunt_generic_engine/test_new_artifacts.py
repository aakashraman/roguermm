"""Phase 1 artifact parsers: Amcache, Prefetch, scheduled tasks, the file index."""

import struct

import pytest

from roguermm.artifacts import prefetch
from tests.builders import hosts, rich_host as rh
from tests.conftest import load_all


@pytest.fixture
def ev(rich_host):
    return load_all(rich_host)


def test_amcache_entries_with_sha1_and_original_name(ev):
    a = {x.name: x for x in ev.amcache}
    ren = a["support_tool.exe"]
    assert ren.original_name == "AnyDesk.exe" and ren.sha1 == rh.RENAMED_SHA1 and ren.publisher == "AnyDesk Software GmbH"
    assert ren.source.locator == "Root\\InventoryApplicationFile\\support_tool.exe|1a2b3c4d"


def test_prefetch_v30_run_count_times_and_path(ev):
    (p,) = ev.prefetch
    assert p.exe == "RUSTDESK.EXE" and p.run_count == 3
    assert p.last_runs == sorted(rh.PF_TIMES, reverse=True)
    assert p.path.endswith("\\APPDATA\\ROAMING\\RD\\RUSTDESK.EXE")


def test_prefetch_rejects_garbage():
    with pytest.raises(prefetch.PrefetchError):
        prefetch.parse_bytes(b"\x00" * 300)


def test_prefetch_variant_1_run_count_offset():
    """v30 with a 224-byte file information block keeps the run count at 0xD0."""
    data = bytearray(rh.prefetch_v30("X.EXE", "\\VOLUME{1}\\X.EXE", rh.PF_TIMES[:1], 7))
    struct.pack_into("<I", data, 84, 0x134)            # metrics offset of the 224-byte variant
    struct.pack_into("<I", data, 200, 0)
    struct.pack_into("<I", data, 208, 9)
    assert prefetch.parse_bytes(bytes(data))["run_count"] == 9


def test_scheduled_task_exec_hidden_author(ev):
    (t,) = ev.tasks
    assert t.name == "\\Microsoft\\Windows\\UpdateCheck" and t.hidden and t.run_as == "S-1-5-18"
    assert t.exe == f"C:\\Users\\{hosts.USER}\\AppData\\Roaming\\rd\\rustdesk.exe" and t.arguments == "--service"
    assert t.registered == "2026-03-04T09:01:55"                 # local time, kept as written


def test_file_index_records_host_paths_and_times(ev):
    paths = {f.path: f for f in ev.files}
    lure = paths[f"C:\\Users\\{hosts.USER}\\Downloads\\invitation_cp.ClientSetup.msi"]
    assert lure.modified.isoformat() == "2026-03-04T14:01:30+00:00"
    assert "C:\\ProgramData\\AnyDesk\\ad_svc.trace" in paths
    assert any(p.startswith("C:\\Program Files (x86)\\ScreenConnect Client (") for p in paths)
