"""Detection on the rich fictional host: the right tools, the right artifacts, nothing else."""

import pytest

from roguermm.engine.detect import detect
from tests.builders import hosts, rich_host as rh
from tests.conftest import load_all


@pytest.fixture
def found(rich_host):
    ev = load_all(rich_host)
    return ev, {i.tool.id: i for i in detect(ev)}


def test_exactly_the_three_planted_tools(found):
    _ev, inst = found
    assert set(inst) == {"anydesk", "rustdesk", "screenconnect"}      # setup.exe in Downloads is not a tool


def test_screenconnect_instance_and_its_artifacts(found):
    _ev, inst = found
    sc = inst["screenconnect"]
    assert sc.instance_id == hosts.SC_ID and sc.key == f"screenconnect:{hosts.SC_ID}"
    kinds = {h.kind for h in sc.hits}
    assert {"service", "uninstall", "file"} <= kinds
    assert any(h.path and h.path.endswith("invitation_cp.ClientSetup.msi") for h in sc.hits)   # the lure
    assert sc.modes == ["service"] and sc.install_time.isoformat().startswith("2026-03-04T14:01:30")


def test_anydesk_renamed_copy_found_through_amcache(found):
    _ev, inst = found
    ad = inst["anydesk"]
    am = [h for h in ad.hits if h.kind == "amcache"]
    assert am and am[0].record.name == "support_tool.exe" and ad.sha1s == [rh.RENAMED_SHA1]
    assert "j.rivera" in ad.users


def test_rustdesk_portable_with_task_run_key_and_prefetch(found):
    _ev, inst = found
    rd = inst["rustdesk"]
    assert set(rd.modes) == {"portable", "run key", "task"}
    pf = [h for h in rd.hits if h.kind == "prefetch"]
    assert pf and pf[0].record.run_count == 3 and pf[0].ts == max(rh.PF_TIMES)


def test_every_hit_points_at_its_artifact(found):
    _ev, inst = found
    for i in inst.values():
        for h in i.hits:
            assert h.source.path and h.summary, h


def test_weak_names_alone_never_create_an_instance(kape_host):
    """A generic setup.exe in Downloads (weak for several tools) must not invent an RMM."""
    from datetime import datetime, timezone

    from tests.builders import virtual_files
    virtual_files.record(kape_host / "C", f"Users\\{hosts.USER}\\Downloads\\setup.exe",
                         datetime(2026, 2, 1, 10, tzinfo=timezone.utc), 41)     # in memory: never on disk
    inst = detect(load_all(kape_host))
    assert {i.tool.id for i in inst} == {"anydesk", "rustdesk", "screenconnect"}
    assert not {a for i in inst for a in i.aliases} & {"Vizor", "Overlord"}   # weak-only tools: not even aliases
