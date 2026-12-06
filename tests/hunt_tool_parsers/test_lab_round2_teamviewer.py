"""Lab round 2 regressions (TeamViewer 15.84.6, docs/LAB-VALIDATION.md): each test is a bug the real install exposed,
replayed on the fictional LAB-WS02 host that copies the real file formats."""

import json
from datetime import datetime, timezone

import pytest

from roguermm import attack, report
from roguermm.engine.analysis import analyze
from roguermm.engine.detail_hunts import COMMAND_TECHNIQUES, HANDS_ON
from roguermm.engine.detect import file_time
from roguermm.model import FileEntry, SourceRef
from tests.builders import teamviewer_lab_host as lh
from tests.conftest import load_all


def at(text):
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    root = tmp_path_factory.mktemp("lab-ws02")
    lh.build_teamviewer_lab_host(root)
    ev = load_all(root)
    ev.prefetch += lh.prefetch()
    return ev, analyze(ev)


def teamviewer(a):
    return next(i for i in a.instances if i.tool.id == "teamviewer")


def test_15x_transfers_are_read_and_paired(run):
    """Bug: 15.84 writes 'Receiving file' / 'LogReceiveFileFinished' and 'Send file 0 (name)' / 'LogSendFileFinished';
    the parser knew only 'Download from' and 'Send file <path>': files 0."""
    d = teamviewer(run[1]).detail
    got = [(t.ts.strftime("%H:%M:%S"), t.direction, t.files, t.action) for t in d.transfers]
    assert got == [("09:14:24", "to_endpoint", ["C:\\lab-data\\access_enum.txt"], "received finished"),
                   ("09:14:40", "to_endpoint", ["C:\\lab-data\\tools.7z"], "received started, not finished"),
                   ("09:15:07", "from_endpoint", ["C:\\lab-data\\secret2.txt"], "sent finished")]
    by_id = {f.id: f for f in run[1].findings if teamviewer(run[1]).key in f.instances}
    assert by_id["RR-H07"].title.startswith("1 file(s) taken") and by_id["RR-H05"].title.startswith("2 file(s)")


def test_teamviewer_servers_are_never_controllers_or_block_targets(run):
    """Bug: the routers and keepalive servers on 5938 became 6 'remote-ip' controllers, the Block list, the pivots
    and the fleet hunts. They are TeamViewer's infrastructure: blocking them breaks every TeamViewer user."""
    ev, a = run
    d = teamviewer(a).detail
    assert [c.value for c in d.controllers if c.kind == "remote-ip"] == [lh.OPERATOR_IP]
    assert d.settings["teamviewer_servers"] == ", ".join(lh.SERVERS)
    rep = report.build(ev, a)
    blob = json.dumps({k: rep[k] for k in ("pivots", "fleet_hunts")}) + json.dumps(rep["summary"]["block"])
    assert not [s for s in lh.SERVERS if s in blob]
    assert lh.OWN_IP not in blob and d.settings["endpoint_ip"] == lh.OWN_IP


def test_operator_address_comes_from_the_udp_punch_even_on_a_private_range(run):
    """Bug: 'punch received a=<ip>' is the operator's own address on a direct session; the parser dropped every
    private IP, so a LAN operator (lab: the Kali VM) was invisible."""
    ev, a = run
    d = teamviewer(a).detail
    (c,) = [c for c in d.controllers if c.kind == "remote-ip"]
    assert (c.port, c.extra["teamviewer_ids"], c.extra["private"]) == (58948, [lh.REMOTE_ID], True)
    assert any(lh.REMOTE_ID in n and lh.OPERATOR_IP in n and "inside this network" in n for n in d.notes)
    rep = report.build(ev, a)
    assert lh.OPERATOR_IP in rep["summary"]["block"]
    piv = next(p for p in rep["pivots"] if p["value"] == lh.OPERATOR_IP)
    assert "operator's address" in piv["why"]


def test_first_seen_is_the_install_not_the_vendor_build_time(run):
    """Bug: first seen 2026-12-02 in the lab, the modified time TeamViewer's files carry from the build; their created
    time is the install, four days later."""
    inst = teamviewer(run[1])
    assert inst.first_seen == lh.INSTALLED


def test_created_after_the_host_timeline_is_the_copy_not_the_install():
    """A created time later than anything the host recorded comes from the copy (a zip keeps none): keep the
    earlier time, as before."""
    f = FileEntry(path="C:\\x.exe", size=1, created=at("2026-05-01T00:00:00"), modified=at("2026-03-30T09:14:27"),
                  zone_url=None, source=SourceRef("x"))
    assert file_time(f, horizon=at("2026-04-03T09:30:00")) == at("2026-03-30T09:14:27")
    assert file_time(f, horizon=at("2026-06-01T00:00:00")) == at("2026-05-01T00:00:00")
    assert file_time(f, horizon=None) == at("2026-03-30T09:14:27")


def test_program_run_inside_the_session_is_linked(run):
    """Bug: whoami.exe ran inside the session (Prefetch 20:13:15 in the lab) and nothing linked it: commands 0.
    Background programs in the same window, and programs before or after it, are not linked."""
    a = run[1]
    d = teamviewer(a).detail
    progs = [(c.ts.strftime("%H:%M:%S"), c.text.split(" ")[0]) for c in d.commands if c.kind == "session-program"]
    assert progs == [("09:13:15", "whoami.exe")]
    f = next(f for f in a.findings if f.id == "RR-H08")
    assert (f.severity, f.confidence, f.techniques) == ("medium", "likely", ["T1033"])
    assert lh.REMOTE_ID in f.evidence[0][0]
    assert not [f for f in a.findings if f.id == "RR-H02"]         # Prefetch says when, not who: not 'operator ran'


def test_session_and_identity(run):
    d = teamviewer(run[1]).detail
    (s,) = d.sessions
    assert (s.remote, s.operator, s.auth, s.start.strftime("%H:%M:%S"), s.end.strftime("%H:%M:%S")) == \
        (lh.REMOTE_ID, lh.OPERATOR, "RemoteControl", "09:11:43", "09:15:25")
    assert d.settings["local_id"] == lh.LOCAL_ID and "15.84.6" in d.versions


def test_hands_on_and_command_techniques_are_current_attack():
    assert attack.validate(list(HANDS_ON.values()) + [t for _rx, t in COMMAND_TECHNIQUES]) == []
