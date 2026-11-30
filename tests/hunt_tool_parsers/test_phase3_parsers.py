"""Phase 3 parsers: AnyDesk, TeamViewer, LogMeIn, Atera, Splashtop on the fictional OPS-SRV02 host."""

from datetime import datetime, timezone

import pytest

from roguermm.engine.analysis import analyze
from roguermm.model import EventRecord, SourceRef
from roguermm.parsers import common
from tests.builders import tools_host as th
from tests.conftest import load_all


def rec(provider, eid, h, m, text=None, **data):
    return EventRecord(channel="", provider=provider, event_id=eid,
                       ts=datetime(2026, 3, 5, h, m, tzinfo=timezone.utc), computer=th.HOST, record_id=h * 100 + m,
                       data=data or {"Data": [text]}, source=SourceRef("Application.evtx", f"record {h * 100 + m}"))


@pytest.fixture
def a(tmp_path, monkeypatch):
    monkeypatch.setattr(common, "FREE_MAIL", common.FREE_MAIL | {"example.net"})   # stand-in for gmail & co
    th.build_tools_host(tmp_path)
    ev = load_all(tmp_path)
    ev.events += [
        rec("LogMeIn", 102, 12, 1, "User operator@example.org logged on from 198.51.100.61"),
        rec("LogMeIn", 202, 12, 2, "Remote control session started by operator@example.org from 198.51.100.61"),
        rec("LogMeIn", 205, 12, 31, "Remote control session ended by operator@example.org from 198.51.100.61"),
        rec("LogMeIn", 104, 11, 58, "Failed logon from 198.51.100.62"),
        rec("Splashtop-Splashtop Streamer-Status", 200, 9, 6, f"Joined team, owner {th.SPLASHTOP_OWNER}"),
        rec("Splashtop-Splashtop Streamer-Remote Session", 1000, 11, 0, f"Session start {th.SPLASHTOP_OWNER}"),
        rec("Splashtop-Splashtop Streamer-Remote Session", 1001, 11, 25, f"Session end {th.SPLASHTOP_OWNER}"),
        rec("Microsoft-Windows-Security-Auditing", 4688, 8, 56, NewProcessName="C:\\Program Files (x86)\\AnyDesk\\"
            "AnyDesk.exe", ParentProcessName="C:\\Windows\\System32\\cmd.exe",
            CommandLine='"AnyDesk.exe" --set-password S3cretPass'),
    ]
    return analyze(ev)


def tool(a, tid):
    return next(i for i in a.instances if i.tool.id == tid)


def ids(a, fid):
    return [f for f in a.findings if f.id == fid]


def test_all_five_tools_found_with_full_depth(a):
    assert {i.tool.id for i in a.instances} == {"anydesk", "teamviewer", "logmein", "atera", "splashtop"}
    assert all(i.tool.depth == "full" and i.detail is not None for i in a.instances)


def test_anydesk_unattended_password_and_command_redacted(a):
    d = tool(a, "anydesk").detail
    assert d.settings["unattended_password"].startswith("configured") and d.settings["local_id"] == "987654321"
    (c,) = d.commands
    assert c.text.endswith("--set-password <redacted>") and "S3cretPass" not in c.text    # never echo secrets
    p05 = ids(a, "RR-P05")[0]
    assert p05.severity == "high" and p05.title.endswith("from the command line") and p05.techniques == ["T1133"]


def test_the_unattended_password_never_reaches_any_output(a, tmp_path):
    """The secret typed after --set-password must not appear in the report, story, findings or CSVs."""
    import json
    from roguermm import report
    from roguermm.model import Evidence
    rep = report.build(Evidence(root="."), a)              # every finding, story line, pivot, artifact, timeline row
    paths = report.write_all(rep, str(tmp_path / "out"))
    blob = json.dumps(rep) + "".join(open(p, encoding="utf-8-sig").read() for p in paths.values())
    assert "S3cretPass" not in blob and "--set-password <redacted>" in blob


@pytest.mark.parametrize("cmd,secret", [
    ('"AnyDesk.exe" --set-password S3cretPass', "S3cretPass"),
    ("echo S3cret | anydesk.exe --set-password", "S3cret"),
    ("level.exe --key ABCDEF123 --action=run", "ABCDEF123"),
    ("setup.exe /password:hunter2 /quiet", "hunter2"),
    ('agent.exe --token "a b c"', "a b c"),
])
def test_command_line_secrets_are_masked(cmd, secret):
    from roguermm.util import redact_secrets
    out = redact_secrets(cmd)
    assert secret not in out and "<redacted>" in out
    assert redact_secrets("cmd.exe /c whoami /all") == "cmd.exe /c whoami /all"


def test_teamviewer_session_account_transfers(a):
    d = tool(a, "teamviewer").detail
    (s,) = d.sessions
    assert (s.remote, s.operator, s.minutes) == (th.TV_REMOTE_ID, "OPS-LAPTOP", 30)
    assert ("account", th.TV_ACCOUNT) in {(c.kind, c.value) for c in d.controllers}
    assert d.settings["local_id"] == "445566778"
    dirs = {t.files[0]: t.direction for t in d.transfers}
    assert dirs == {"C:\\Transfer\\config.cmd": "to_endpoint", "C:\\Transfer\\export.zip": "from_endpoint"}


def test_logmein_sessions_and_failed_logons(a):
    d = tool(a, "logmein").detail
    rc = [s for s in d.sessions if s.auth == "remote control"]
    assert rc and rc[0].minutes == 29 and rc[0].operator == "operator@example.org" and rc[0].remote == "198.51.100.61"
    assert d.settings["failed_logons"] == "1" and "198.51.100.62 x1" in d.notes[0]


def test_atera_tenant_free_mail_and_console_commands(a):
    d = tool(a, "atera").detail
    t = next(c for c in d.controllers if c.kind == "tenant")
    assert t.value == th.ATERA_ACCOUNT and t.extra["email"] == th.ATERA_EMAIL
    assert 'net group "domain admins" /domain' in d.commands[0].text
    c03 = [f for f in ids(a, "RR-C03") if tool(a, "atera").key in f.instances]
    assert c03 and c03[0].techniques == ["T1585", "T1219.002"]


def test_splashtop_owner_sessions_and_exfil(a):
    d = tool(a, "splashtop").detail
    assert ("account", th.SPLASHTOP_OWNER) in {(c.kind, c.value) for c in d.controllers}
    assert ("remote-ip", th.SPLASHTOP_IP) in {(c.kind, c.value) for c in d.controllers}
    (s,) = d.sessions
    assert s.minutes == 25
    taken = [f for f in ids(a, "RR-H07") if tool(a, "splashtop").key in f.instances]
    assert taken and "salaries.xlsx" in taken[0].evidence[0][0] and taken[0].techniques == ["T1041"]


def test_atera_then_splashtop_is_a_possible_daisy_chain(a):
    assert any(f.title.startswith("Splashtop appeared 4 min after Atera") for f in ids(a, "RR-P03"))


def test_pivots_and_controller_column(a):
    from roguermm import report
    piv = {(p["kind"], p["value"]) for p in a.pivots}
    assert ("tenant", th.ATERA_ACCOUNT) in piv and ("remote id", th.TV_REMOTE_ID) in piv
    assert ("account", th.SPLASHTOP_OWNER) in piv and ("ip", th.SPLASHTOP_IP) in piv
    rep_inst = {i.tool.id: report._instance(i, a.mined) for i in a.instances}
    assert report.controller_label(rep_inst["atera"]) == f"tenant {th.ATERA_ACCOUNT} +1"
    assert report.controller_label(rep_inst["teamviewer"]).startswith("account tv.operator@example.org")


def test_allowlist_by_tenant_and_account(tmp_path, monkeypatch):
    from roguermm.config import load_allowlist
    th.build_tools_host(tmp_path / "h")
    ev = load_all(tmp_path / "h")
    allow = tmp_path / "a.yml"
    allow.write_text(f"tools:\n  - id: atera\n    controllers: [{th.ATERA_ACCOUNT}]\n  - id: logmein\n",
                     encoding="utf-8")
    a = analyze(ev, load_allowlist(str(allow)))
    auth = {i.tool.id: i.authorized for i in a.instances}
    assert auth["atera"] is True and auth["logmein"] is True and auth["splashtop"] is False
