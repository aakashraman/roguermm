"""Lab round 1 regressions (AnyDesk 9.8.5, docs/LAB-VALIDATION.md): each test is a bug the real install exposed,
replayed on the fictional LAB-WS01 host that copies the real file formats."""

import json
from datetime import datetime, timezone

import pytest

from roguermm import report
from roguermm.engine.analysis import analyze
from tests.builders import anydesk_lab_host as lh
from tests.conftest import load_all


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    root = tmp_path_factory.mktemp("lab-ws01")
    lh.build_anydesk_lab_host(root)
    ev = load_all(root)
    ev.events += lh.set_password_events()
    a = analyze(ev)
    return ev, a


def anydesk(a):
    return next(i for i in a.instances if i.tool.id == "anydesk")


def test_utf16_without_bom_transfers_are_read_with_direction(run):
    """Bug: file_transfer_trace lines have a quoted name only (no C:\\ path) and 'YYYY-MM-DD, HH:MM': files 0."""
    d = anydesk(run[1]).detail
    got = {(t.files[0], t.direction, "not finished" in t.action) for t in d.transfers}
    assert got == {("tools.zip", "to_endpoint", False), ("payroll.xlsx", "from_endpoint", False),
                   ("mail.pst", "from_endpoint", True)}
    tz = next(t for t in d.transfers if t.files == ["tools.zip"])
    assert tz.ts == datetime(2026, 4, 2, 10, 24, tzinfo=timezone.utc) and "569 B" in tz.action
    fids = {f.id for f in run[1].findings if anydesk(run[1]).key in f.instances}
    assert {"RR-H05", "RR-H07"} <= fids


def test_endpoint_own_ip_is_never_a_controller_or_block_target(run):
    """Bug: 'External address' (the endpoint's own public IP) became a remote-ip controller and a Block entry."""
    ev, a = run
    d = anydesk(a).detail
    assert d.settings["endpoint_public_ip"] == lh.OWN_IP
    remote_ips = {c.value: c for c in d.controllers if c.kind == "remote-ip"}
    assert set(remote_ips) == {lh.OUTSIDE_IP} and remote_ips[lh.OUTSIDE_IP].extra["anydesk_ids"] == [lh.KALI_ID]
    assert any("same public IP this endpoint uses" in n and lh.PHONE_ID in n for n in d.notes)
    rep = report.build(ev, a)
    assert lh.OWN_IP not in rep["summary"]["block"] and lh.OUTSIDE_IP in rep["summary"]["block"]
    assert all(lh.OWN_IP not in str(p["value"]) for p in rep["pivots"])
    assert all(lh.OWN_IP not in json.dumps(h) for h in rep["fleet_hunts"])


def test_sessions_get_seconds_ends_auth_and_client_versions(run):
    d = anydesk(run[1]).detail
    got = [(s.remote, s.auth, s.start.strftime("%H:%M:%S"), s.end.strftime("%H:%M:%S")) for s in d.sessions]
    assert got == [(lh.PHONE_ID, "User", "10:00:41", "10:01:30"), (lh.PHONE_ID, "Passwd", "10:02:18", "10:08:54"),
                   (lh.KALI_ID, "Passwd", "10:20:09", "10:26:52")]
    versions = {c.value: c.extra.get("client_version") for c in d.controllers if c.kind == "remote-id"}
    assert versions == {lh.PHONE_ID: "8.3.0", lh.KALI_ID: "8.1.1"} and "9.8.5" in d.versions
    inst = next(i for i in report.build(*run)["rmm_instances"] if i["name"] == "AnyDesk")
    assert [s["auth"] for s in inst["detail"]["sessions"]] == ["User", "Passwd", "Passwd"]    # lab: JSON dropped it


def test_echoed_password_never_reaches_any_output(run, tmp_path):
    """Bug: in echo <pw> | "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe" --set-password only the text after the
    switch was masked; the password reached report.html, .json and .md seven times."""
    ev, a = run
    rep = report.build(ev, a)
    paths = report.write_all(rep, str(tmp_path / "out"))
    blob = json.dumps(rep) + "".join(open(p, encoding="utf-8-sig").read() for p in paths.values())
    assert lh.PASSWORD not in blob and "echo <redacted> |" in blob


def test_local_set_password_is_config_not_operator_commands(run):
    """Bug: the --set-password commands run locally by PowerShell were reported as RR-H02 'Operator ran 2 command
    script(s) through AnyDesk'. They are configuration: RR-P05, with their sources."""
    a = run[1]
    inst = anydesk(a)
    assert {c.kind for c in inst.detail.commands} == {"config"}
    assert not [f for f in a.findings if f.id == "RR-H02" and inst.key in f.instances]
    p05 = next(f for f in a.findings if f.id == "RR-P05")
    assert p05.severity == "high" and p05.title.endswith("from the command line")
    assert all(src is not None for _what, src in p05.evidence[:3])


def test_instance_name_and_no_false_gap(run):
    """Bugs: 'AnyDesk ( service)' (the regex group for 'Service' became an instance ID) and a gap claiming none of
    AnyDesk's log files were in the evidence while its sessions had been read."""
    a = run[1]
    assert anydesk(a).name == "AnyDesk"
    gaps = [s["text"] for s in a.story if s["phase"] == "Gaps"]
    assert gaps and not [g for g in gaps if g.startswith("AnyDesk:")]


def test_installer_hiding_its_own_msi_is_not_hidden_from_the_user(run):
    """Lab round 0: ZeroTier One shows one entry and hides its MSI product (SystemComponent=1): not RR-S01."""
    a = run[1]
    zt = [i for i in a.instances if "zerotier" in i.tool.id]
    assert zt and not [f for f in a.findings if f.id == "RR-S01" and zt[0].key in f.instances]
