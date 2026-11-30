"""Phase 2: the ScreenConnect parser, its hunts, and how they reach the story, playbook, pivots and report."""

import io
from datetime import datetime, timezone

import pytest
from rich.console import Console

from roguermm import console, report
from roguermm.config import load_allowlist
from roguermm.engine.analysis import analyze
from roguermm.model import EventRecord, SourceRef, ServiceEntry
from roguermm.parsers.screenconnect import controller_from_query, parse_query
from tests.builders import hosts, rich_host as rh
from tests.conftest import load_all

SC_PROVIDER = f"ScreenConnect Client ({hosts.SC_ID})"


def sc_event(minute, text, provider=SC_PROVIDER, eid=0):
    return EventRecord(channel="Application", provider=provider, event_id=eid,
                       ts=datetime(2026, 3, 4, 14, minute, tzinfo=timezone.utc), computer=hosts.HOST,
                       record_id=minute, data={"Data": [text]}, source=SourceRef("Application.evtx", f"record {minute}"))


@pytest.fixture
def ev(rich_host):
    e = load_all(rich_host)
    e.events += [
        sc_event(5, "Cloud Account Administrator Connected\n\nVersion: 25.2.4.9229\nExecutable Path: C:\\x.exe"),
        sc_event(6, "Executed command of length: 33\n\nVersion: 25.2.4.9229", eid=200),
        sc_event(40, "Transferred files with action 'RunElevated':\nWebBrowserPassView.exe\n\nVersion: 25.2.4.9229",
                 eid=201),
        sc_event(52, "Cloud Account Administrator Disconnected\n\nVersion: 25.2.4.9229", eid=101),
        sc_event(30, "someone Connected", provider="ScreenConnect Client (ffffffffffffffff)"),   # other instance
    ]
    return e


@pytest.fixture
def a(ev):
    return analyze(ev)


def sc(a):
    return next(i for i in a.instances if i.key == f"screenconnect:{hosts.SC_ID}")


def test_a_second_instance_seen_only_in_events_is_its_own_row(a):
    keys = sorted(i.key for i in a.instances if i.tool.id == "screenconnect")
    assert keys == [f"screenconnect:{hosts.SC_ID}", "screenconnect:ffffffffffffffff"]      # no unkeyed third row
    assert any(h.path and h.path.endswith("invitation_cp.ClientSetup.msi") for h in sc(a).hits)


# --------------------------------------------------------------------------- ImagePath query string
def test_query_string_fields():
    q = parse_query(hosts.SC_IMAGEPATH)
    c = controller_from_query(q, None)
    assert (c.value, c.port, c.hosting) == ("instance-k2m9p1-relay.screenconnect.com", 443, "cloud")
    assert c.extra["session_type"] == "Access" and c.extra["role"] == "Guest" and c.extra["company"] == "Contoso"
    assert c.extra["session_guid"] == "0f6c2a9e-71d4-4c1b-9a3e-5d2f8b7c6a10"


@pytest.mark.parametrize("image,hosting,port,bare", [
    ('"x.exe" "?e=Access&y=Guest&h=wonderxp.example&p=8041&c="', "self-hosted", 8041, False),
    ('"x.exe" "?e=Support&y=Guest&h=192.0.2.10&p=8041"', "self-hosted", 8041, True),
    ('"x.exe" "?e=Access&y=Guest&h=server-nix0a1b2c3d-relay.screenconnect.com&p=443"', "cloud", 443, False),
])
def test_cloud_vs_self_hosted(image, hosting, port, bare):
    c = controller_from_query(parse_query(image), None)
    assert (c.hosting, c.port, c.extra["bare_ip"]) == (hosting, port, bare)


def test_no_query_is_not_a_controller():
    assert parse_query('"C:\\Program Files\\x\\agent.exe" --service') is None


# --------------------------------------------------------------------------- client files
def test_one_controller_per_relay_merged_from_every_source(a):
    relays = [c for c in sc(a).detail.controllers if c.kind == "relay"]
    assert len(relays) == 1
    c = relays[0]
    assert c.extra["session_type"] == "Access" and c.extra["also_in"][0].endswith("system.config")
    ips = [c for c in sc(a).detail.controllers if c.kind == "relay-ip"]
    assert [(i.value, i.extra["host"]) for i in ips] == [(rh.SC_RELAY_IP, "instance-k2m9p1-relay.screenconnect.com")]


def test_settings_only_the_hiding_flags_that_are_off(a):
    s = sc(a).detail.settings
    assert s["AccessShowSystemTrayIcon"] == "false" and s["AccessShowBalloonOnConnect"] == "false"
    assert "AccessShowUnderControlBanner" not in s                        # it is true in the fixture
    assert s["SendFilesDirectory"] == "C:\\Users\\j.rivera\\Documents\\Finance"


def test_run_scripts_hold_the_command_text(a):
    cmds = [c for c in sc(a).detail.commands if c.via == "run script"]
    assert [c.text.splitlines()[0] for c in cmds] == ["whoami /all", "Get-Process | Sort-Object CPU -Descending "
                                                                     "| Select-Object -First 20"]
    assert "25.2.4.9229" in sc(a).detail.versions


def test_extra_persistence_is_only_screenconnects_own(a):
    p = [w for w, _s in sc(a).detail.persistence]
    assert any(w.startswith(f"SafeBoot\\Network\\{hosts.SC_SERVICE}") for w in p)
    assert any("renamed" in w and "SC FeedbackTool" in w for w in p)
    assert not any("Dnscache" in w or "PasswordProvider" in w for w in p)


# --------------------------------------------------------------------------- Application log
def test_sessions_commands_and_transfers_from_events(a):
    d = sc(a).detail
    (s,) = d.sessions                                                    # the other instance's event is ignored
    assert s.operator == "Cloud Account Administrator" and s.minutes == 47
    assert [c.length for c in d.commands if c.via.startswith("event")] == [33]
    run = [t for t in d.transfers if t.action == "RunElevated"]
    assert run and run[0].files == ["WebBrowserPassView.exe"]


# --------------------------------------------------------------------------- hunts
def ids(a, fid):
    return [f for f in a.findings if f.id == fid]


def test_screenconnect_findings(a):
    assert ids(a, "RR-C02")[0].severity == "medium"                      # cloud instance, no allowlist: review it
    h02 = [f for f in ids(a, "RR-H02") if "script" in f.title][0]
    assert {"T1033", "T1069.002", "T1482", "T1057", "T1059.003", "T1059.001"} <= set(h02.techniques)
    assert any(f.severity == "high" and "ran" in f.title for f in ids(a, "RR-H05"))      # RunElevated
    assert ids(a, "RR-H06")[0].title.endswith("by Cloud Account Administrator")
    assert ids(a, "RR-S06") and ids(a, "RR-S06")[0].techniques == ["T1564.003"]
    s07 = {f.severity: f.techniques for f in ids(a, "RR-S07")}
    assert s07["high"] == ["T1556"] and s07["medium"] == ["T1688", "T1112"]


def test_allowlisted_controller_is_trusted(ev, tmp_path):
    allow = tmp_path / "a.yml"
    allow.write_text("tools:\n  - id: screenconnect\n    controllers: [instance-k2m9p1-relay.screenconnect.com]\n",
                     encoding="utf-8")
    a = analyze(ev, load_allowlist(str(allow)))
    assert sc(a).authorized is True and not ids(a, "RR-C02")
    assert not [f for f in ids(a, "RR-C01") if sc(a).key in f.instances]


def test_same_product_other_controller_is_not_trusted(ev, tmp_path):
    """The key distinction: your MSP's ScreenConnect is allowlisted, the attacker's cloud instance is not."""
    allow = tmp_path / "a.yml"
    allow.write_text("tools:\n  - id: screenconnect\n    controllers: [support.mymsp.example]\n", encoding="utf-8")
    a = analyze(ev, load_allowlist(str(allow)))
    assert sc(a).authorized is False and "instance-k2m9p1-relay.screenconnect.com" in sc(a).allow_reason
    assert [f for f in ids(a, "RR-C01") if sc(a).key in f.instances]


def test_self_hosted_8041_and_two_controllers(ev):
    other = "ScreenConnect Client (0011223344556677)"
    ev.services.append(ServiceEntry(name=other, display_name=other,
                                    image_path=f'"C:\\Program Files (x86)\\{other}\\ScreenConnect.ClientService.exe"'
                                               ' "?e=Access&y=Guest&h=192.0.2.10&p=8041&c=Exploited"',
                                    exe=f"C:\\Program Files (x86)\\{other}\\ScreenConnect.ClientService.exe", start=2,
                                    service_type=16, account="LocalSystem", description=None, last_write=None,
                                    source=SourceRef("SYSTEM", f"ControlSet001\\Services\\{other}")))
    a = analyze(ev)
    c05 = ids(a, "RR-C05")[0]
    assert "192.0.2.10:8041" in c05.title and "T1571" in c05.techniques
    assert ids(a, "RR-C04")[0].severity == "high"                         # two different ScreenConnect servers
    assert any("Exploited" in f.title for f in ids(a, "RR-C06"))


# --------------------------------------------------------------------------- story, playbook, pivots, report
def test_story_says_who_controls_it_and_what_was_typed(a):
    texts = [s["text"] for s in a.story]
    assert any("controlled by instance-k2m9p1-relay.screenconnect.com:443 (cloud, Access = persistent" in t
               for t in texts)
    assert any(t.startswith("Operator ran through ConnectWise ScreenConnect: whoami /all; net group") for t in texts)
    assert any("Operator 'Cloud Account Administrator' session" in t and "(47 min)" in t for t in texts)
    assert any("Documents\\Finance" in t for t in texts)


def test_playbook_targets_the_controller_and_extra_persistence(a):
    steps = [s for st in a.playbook.values() for s in st]
    cmd = [s["commands"].get("cmd", "") for s in steps if s.get("commands")]
    assert 'echo 0.0.0.0 instance-k2m9p1-relay.screenconnect.com>> "C:\\Windows\\System32\\drivers\\etc\\hosts"' in cmd
    assert any(c.startswith("netsh advfirewall firewall add rule") and f"remoteip={rh.SC_RELAY_IP}" in c for c in cmd)
    assert f'reg delete "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Network\\{hosts.SC_SERVICE}" /f' in cmd
    assert any("Credential Providers\\{6FF59A85-BC37-4CD4-C175-070CC4814204}" in c for c in cmd)
    assert any("reg query" in c and "instance-k2m9p1-relay.screenconnect.com" in c for c in cmd)
    assert any(c.startswith('robocopy "C:\\Windows\\Temp\\ScreenConnect\\25.2.4.9229"') for c in cmd)


def test_pivots_for_the_fleet(a):
    piv = {(p["kind"], p["value"]) for p in a.pivots}
    assert ("relay", "instance-k2m9p1-relay.screenconnect.com:443") in piv
    assert ("ip", rh.SC_RELAY_IP) in piv and ("company property", "Contoso") in piv
    assert ("operator", "Cloud Account Administrator") in piv and ("version", "25.2.4.9229") in piv


def test_report_and_terminal_show_the_detail(ev, a):
    rep = report.build(ev, a)
    det = next(i for i in rep["rmm_instances"] if i["key"] == f"screenconnect:{hosts.SC_ID}")["detail"]
    assert det["controllers"][0]["hosting"] == "cloud" and det["sessions"][0]["minutes"] == 47
    html = report.render_html(rep)
    assert "<h4>Controller</h4>" in html and "<h4>Commands</h4>" in html and "whoami /all" in html
    buf = io.StringIO()
    console.render(rep, "windows-tree", {"html": "r.html"}, Console(file=buf, width=220))
    out = buf.getvalue()
    assert "instance-k2m9p1-relay.screenconnect.com:443 (cloud)" in out and "> whoami /all" in out


def test_a_parser_failure_is_a_warning_not_a_crash(rich_host, monkeypatch):
    from roguermm import parsers

    def boom(_ev, _inst):
        raise RuntimeError("bad file")
    monkeypatch.setattr(parsers, "parsers", lambda: {"screenconnect": boom})
    ev = load_all(rich_host)
    a = analyze(ev)
    assert sc(a).detail is None and any("ScreenConnect parser: RuntimeError" in w for w in ev.warnings)
    assert a.verdict["label"] == "ROGUE RMM"                             # generic analysis still complete
