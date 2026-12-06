"""Lab round 3 regressions (RustDesk 1.5.3, docs/LAB-VALIDATION.md): each test is a bug the real install exposed,
replayed on the fictional LAB-WS03 host that copies the real file formats."""

import json
from datetime import datetime, timezone

import pytest

from roguermm import report
from roguermm.engine.analysis import analyze
from roguermm.engine.hunts import renamed, self_housekeeping
from roguermm.parsers.top10 import _rd_ts
from tests.builders import rustdesk_lab_host as lh
from tests.conftest import load_all


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    root = tmp_path_factory.mktemp("lab-ws03")
    lh.build_rustdesk_lab_host(root)
    ev = load_all(root)
    ev.events += lh.process_events()
    ev.amcache += lh.amcache()
    ev.prefetch += lh.prefetch()
    return ev, analyze(ev)


def rustdesk(a):
    return next(i for i in a.instances if i.tool.id == "rustdesk")


def mine(a, fid):
    return [f for f in a.findings if f.id == fid]


def test_sessions_from_the_server_log(run):
    """Bug: '#N Connection opened from <ip>:<port>.' and '#N Connection closed' were not read: sessions 0."""
    d = rustdesk(run[1]).detail
    got = [(s.remote, s.start.strftime("%H:%M:%S"), s.end.strftime("%H:%M:%S"), s.direction) for s in d.sessions]
    assert got == [(lh.OPERATOR_IP, "09:08:47", "09:37:52", "incoming"), (lh.OPERATOR_IP, "09:11:26", "09:37:20",
                                                                          "incoming"),
                   (lh.OUTSIDE_IP, "09:50:00", "09:52:00", "incoming")]
    assert mine(run[1], "RR-H06")[0].title.startswith("3 remote session(s)")


def test_transfers_from_the_cm_log(run):
    """Bug: 'new write File' / 'new read File' sit in log\\cm, which was never read: files 0."""
    d = rustdesk(run[1]).detail
    got = [(t.ts.strftime("%H:%M:%S"), t.direction, t.files[0].rsplit("\\", 1)[-1]) for t in d.transfers]
    assert got == [("09:18:13", "to_endpoint", "linpeas.sh"), ("09:19:26", "to_endpoint", "linpeas.sh"),
                   ("09:36:07", "from_endpoint", "Admin Command Prompt.lnk")]
    assert mine(run[1], "RR-H07")[0].title.startswith("1 file(s) taken")
    assert mine(run[1], "RR-H05")[0].title.startswith("2 file(s) pushed")


def test_endpoint_public_ip_is_never_a_block_target_and_lan_operator_is(run):
    """'Handle intranet from <ip>' is this endpoint's own public IP (the operator behind the same router): kept as
    endpoint_public_ip, never a controller, pivot, hunt or block entry. The operator's LAN address and an outside
    relay requester are."""
    ev, a = run
    d = rustdesk(a).detail
    assert d.settings["endpoint_public_ip"] == lh.OWN_PUBLIC_IP
    assert sorted(c.value for c in d.controllers if c.kind == "remote-ip") == sorted([lh.OPERATOR_IP, lh.OUTSIDE_IP])
    rep = report.build(ev, a)
    blob = json.dumps([rep["pivots"], rep["fleet_hunts"], rep["summary"]["block"]])
    assert lh.OWN_PUBLIC_IP not in blob
    assert {lh.OPERATOR_IP, lh.OUTSIDE_IP} <= set(rep["summary"]["block"])
    assert any("behind the same router" in n for n in d.notes) and any("private address" in n for n in d.notes)


def test_direct_ip_access_and_settings(run):
    d = rustdesk(run[1]).detail
    assert d.settings["direct_ip_access"] == "enabled, port 21118"
    assert d.settings["verification_method"] == "use-permanent-password"
    assert d.settings["relay_used"].startswith("ovh-east2.rustdesk.com")
    assert d.settings["local_id"].startswith("(encrypted")
    assert any("Direct IP access is enabled" in n for n in d.notes)


def test_encrypted_password_never_reaches_any_output(run, tmp_path):
    ev, a = run
    rep = report.build(ev, a)
    paths = report.write_all(rep, str(tmp_path / "out"))
    blob = json.dumps(rep) + "".join(open(p, encoding="utf-8-sig").read() for p in paths.values())
    assert lh.FAKE_PW not in blob and lh.FAKE_PW[2:20] not in blob
    assert mine(a, "RR-P05")


def test_first_seen_ignores_installer_stamped_files(run):
    """Bug: first seen 2021-09-09 in the lab, the time RustDesk's installer stamps on its driver files (created ==
    modified, whole seconds). The download, five years later, is the first real trace."""
    assert rustdesk(run[1]).first_seen == lh.DOWNLOADED


def test_last_seen_includes_the_sessions_the_parser_read(run):
    """Bug: last seen 21:08 in the lab (the last detection hit) while the session ran until 21:37."""
    assert rustdesk(run[1]).last_seen == datetime(2026, 4, 4, 9, 52, tzinfo=timezone.utc)


def test_versioned_download_name_is_not_a_rename(run):
    """Bug: RR-S02 'RustDesk binary renamed to rustdesk-1.5.3-x86_64.exe', the official download name. A real
    rename (svchelper.exe) still fires."""
    titles = [f.title for f in mine(run[1], "RR-S02")]
    assert titles == ["RustDesk binary renamed to svchelper.exe"]
    assert not renamed("rustdesk-1.5.3-x86_64.exe", "rustdesk.exe") and renamed("svchelper.exe", "rustdesk.exe")


def test_tool_killing_its_own_helper_is_not_an_operator_shell(run):
    """Bug: RR-H01 'RustDesk spawned cmd.exe' twice for cmd /c "taskkill /F /IM RuntimeBroker_rustdesk.exe". A real
    shell from RustDesk still fires."""
    h01 = mine(run[1], "RR-H01")
    assert len(h01) == 1 and "whoami" in h01[0].evidence[0][0]
    assert self_housekeeping("RustDesk", 'cmd /c "taskkill /F /IM RuntimeBroker_rustdesk.exe"')
    assert not self_housekeeping("RustDesk", "cmd /c taskkill /F /IM MsMpEng.exe")


def test_linpeas_moved_through_rustdesk_is_tooling(run):
    """Bug: linpeas.sh came in through RustDesk and nothing flagged it (tooling looked at .exe/.txt files only)."""
    (f,) = [f for f in mine(run[1], "RR-H04") if "linpeas" in f.title]
    assert "PEASS" in f.title and f.evidence[0][0].startswith("RustDesk transfer (to endpoint)")


def test_collection_right_after_a_session_is_not_linked_to_it(run):
    """Bug: with 60 s of slack, the responder's collection (reg.exe, wevtutil 10 s after the operator left) became
    RR-H08 'hands-on programs'. whoami inside the session still is."""
    d = rustdesk(run[1]).detail
    progs = [c.text.split(" ")[0] for c in d.commands if c.kind == "session-program"]
    assert progs == ["whoami.exe"]


def test_log_times_carry_their_offset():
    got = _rd_ts("[2026-04-04 11:08:47.808468 +02:00] DEBUG [x] y")
    assert got == datetime(2026, 4, 4, 9, 8, 47, tzinfo=timezone.utc)
