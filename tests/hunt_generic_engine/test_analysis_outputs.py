"""Findings, story, playbook, pivots, verdict, allowlist and the terminal view on the rich fictional host."""

import io

import pytest
from rich.console import Console

from roguermm import console, report
from roguermm.cli import main
from roguermm.config import ConfigError, load_allowlist
from roguermm.engine.analysis import analyze
from roguermm.engine.logmine import mine_file
from roguermm.model import SourceRef
from tests.builders import hosts, rich_host as rh
from tests.conftest import load_all


@pytest.fixture
def result(rich_host):
    ev = load_all(rich_host)
    return ev, analyze(ev)


def by_id(a, fid):
    return [f for f in a.findings if f.id == fid]


def test_verdict_and_the_crucial_findings(result):
    _ev, a = result
    assert a.verdict["status"] == "rogue" and a.verdict["label"] == "ROGUE RMM"
    expected = {"RR-P04", "RR-S02", "RR-S01", "RR-H04", "RR-I03", "RR-D02", "RR-D01", "RR-P01", "RR-P02", "RR-P06"}
    assert expected <= {f.id for f in a.findings}
    assert by_id(a, "RR-D02")[0].instances == [f"screenconnect:{hosts.SC_ID}"]
    assert any("webbrowserpassview" in f.title.lower() and "T1555.003" in f.techniques for f in by_id(a, "RR-H04"))
    assert all(f.evidence for f in a.findings)                              # every finding names its artifacts


def test_findings_are_ordered_high_first(result):
    _ev, a = result
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    assert [order[f.severity] for f in a.findings] == sorted(order[f.severity] for f in a.findings)


def test_story_is_chronological_with_gaps_last(result):
    _ev, a = result
    timed = [s["ts"] for s in a.story if s["phase"] != "Gaps"]
    assert timed == sorted(timed, key=lambda t: t or "~")
    assert a.story[-1]["phase"] == "Gaps" and any("4688" in s["text"] for s in a.story if s["phase"] == "Gaps")
    assert any(s["phase"] == "Delivery" and "lure" in s["text"] for s in a.story)


def test_playbook_is_filled_with_this_hosts_values(result):
    _ev, a = result
    pb = a.playbook
    steps = [s for st in ("preserve", "contain", "eradicate", "recover") for s in pb[st] if s["commands"]]
    assert all(set(s["commands"]) == {"powershell", "cmd"} for s in steps)    # every command in both shells
    ps = [s["commands"]["powershell"] for s in steps]
    cmd = [s["commands"]["cmd"] for s in steps]
    svc = hosts.SC_SERVICE
    assert f"Stop-Service -Name '{svc}' -Force; sc.exe delete \"{svc}\"" in ps
    assert f'sc stop "{svc}" & sc delete "{svc}"' in cmd
    assert any(c.startswith("New-NetFirewallRule") and "AnyDesk.exe" in c for c in ps)
    assert any(c.startswith("netsh advfirewall firewall add rule") and "AnyDesk.exe" in c for c in cmd)
    assert "msiexec /x {6A1C1B7E-9F3D-4B21-8E55-3C0F1D2A7B90} /qn" in cmd                  # quiet MSI uninstall
    run_key = f"HKU\\{hosts.SID}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"     # the user's own hive
    assert f'reg delete "{run_key}" /v "Support" /f' in cmd
    assert any(c.startswith(f"Remove-ItemProperty -Path 'Registry::HKEY_USERS\\{hosts.SID}") for c in ps)
    assert 'schtasks /Delete /TN "\\Microsoft\\Windows\\UpdateCheck" /F' in cmd
    assert ("Unregister-ScheduledTask -TaskPath '\\Microsoft\\Windows\\' -TaskName 'UpdateCheck' -Confirm:$false"
            in ps)
    assert any(c.startswith("robocopy ") and "/COPY:DAT" in c for c in cmd)               # preserve keeps timestamps
    assert any("wevtutil epl" in c for c in ps)
    assert any("browser" in s["text"] and "stolen" in s["text"] for s in pb["recover"])     # WebBrowserPassView ran
    assert any(hosts.SC_ID in s["text"] for s in pb["eradicate"])                          # KB placeholder filled
    assert len(pb["mistakes"]) == 4


def test_pivots_hold_the_fleet_hunting_values(result):
    _ev, a = result
    piv = {(p["kind"], p["value"]) for p in a.pivots}
    assert ("instance id", hosts.SC_ID) in piv and ("service name", hosts.SC_SERVICE) in piv
    assert ("sha1", rh.RENAMED_SHA1) in piv and ("ip", rh.RELAY_IP) in piv


def test_attack_matrix_observed_vs_capability(result):
    _ev, a = result
    obs = {t["id"] for row in a.matrix for t in row["observed"]}
    cap = {t["id"] for row in a.matrix for t in row["capability"]}
    assert {"T1219.002", "T1543.003", "T1564", "T1036.003", "T1555.003", "T1056.002"} <= obs
    assert not obs & cap
    assert "T1059.003" in obs                              # run.cmd proves it: no longer only a capability
    assert "T1041" in cap                                  # ScreenConnect can pull files: a "look for" hint


def test_log_miner_keeps_session_lines_and_ips(tmp_path):
    p = tmp_path / "ad_svc.trace"
    p.write_bytes(rh.FILES["ProgramData\\AnyDesk\\ad_svc.trace"][1])
    mf = mine_file(str(p), "C:\\ProgramData\\AnyDesk\\ad_svc.trace", SourceRef("x"), "AnyDesk service log")
    assert mf.ips == [rh.RELAY_IP]
    assert any("Logged in from" in text for _n, text in mf.lines)
    assert not any("main - * AnyDesk Windows" in t for _n, t in mf.lines)    # banner line: nothing to pivot on


def test_allowlist_tool_and_instance(rich_host, tmp_path):
    allow = tmp_path / "allow.yml"
    allow.write_text(f"tools:\n  - id: anydesk\n  - id: screenconnect\n    instances: [{hosts.SC_ID}]\n",
                     encoding="utf-8")
    ev = load_all(rich_host)
    a = analyze(ev, load_allowlist(str(allow)))
    auth = {i.tool.id: i.authorized for i in a.instances}
    assert auth == {"anydesk": True, "screenconnect": True, "rustdesk": False}
    assert [f.instances for f in a.findings if f.id == "RR-C01"] == [["rustdesk"]]


def test_allowlisted_and_quiet_host_is_authorized_only(kape_host, tmp_path):
    """Only an IT-installed AnyDesk service: allowlisted, no abuse signals -> AUTHORIZED ONLY."""
    import shutil
    ev = load_all(kape_host)
    ev.services = [s for s in ev.services if s.name == "AnyDesk"]
    ev.uninstall = [u for u in ev.uninstall if u.display_name == "AnyDesk"]
    ev.run_keys, ev.bam = [], []
    allow = tmp_path / "a.yml"
    allow.write_text("tools: [anydesk]\n", encoding="utf-8")
    a = analyze(ev, load_allowlist(str(allow)))
    assert a.verdict["label"] == "AUTHORIZED ONLY"
    assert analyze(ev).verdict["label"] == "REVIEW"                       # without an allowlist: review it
    del shutil


@pytest.mark.parametrize("text,err", [("tools: anydesk", "'tools:' list"), ("tools: [{instances: [x]}]", "needs an 'id'"),
                                      ("tools: [", "not valid YAML")])
def test_bad_allowlist_is_a_clear_error(tmp_path, text, err):
    p = tmp_path / "a.yml"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match=err):
        load_allowlist(str(p))


def test_terminal_view_shows_the_essentials(result):
    ev, a = result
    rep = report.build(ev, a)
    buf = io.StringIO()
    console.render(rep, "windows-tree", {"html": "out/report.html"}, Console(file=buf, width=200))
    text = buf.getvalue()
    for must in ("ROGUE RMM", "RMM Tools (3)", "Findings (", "HIGH", "RR-S02", "MITRE ATT&CK Mapping",
                 "Activity Summary", "IOCs / Pivots", hosts.SC_ID, "Immediate Actions", "PS> ", "Evidence Gaps",
                 "out/report.html"):
        assert must in text, must
    assert "MEDI " not in text


def test_report_headings_are_short(result):
    ev, a = result
    rep = report.build(ev, a)
    html = report.render_html(rep)
    for h in ("RMM Tools (3)", "Activity Summary", "MITRE ATT&amp;CK Mapping", "IOCs and Pivots", "Response Playbook",
              "Preserve Evidence", "Containment", "Eradication", "Recovery", "Artifacts by Tool", "Evidence Coverage"):
        assert h in html, h
    assert "RogueRMM never runs them" not in html and "what the evidence can and cannot show" not in html
    assert ">PowerShell<" in html and ">CMD<" in html
    md = report.render_markdown(rep)
    assert "## MITRE ATT&CK Mapping" in md and "```powershell" in md and "```bat" in md


def test_playbook_commands_are_well_quoted(result):
    """Quotes balance in every PowerShell and CMD line (pure Python: no shell is ever started).

    Never test these commands by launching PowerShell with them: a command line holding `reg save HKLM\\SYSTEM`,
    `sc delete` and firewall block-all is what Microsoft Defender flags as Trojan:Win32/Commando.A!ml (it did,
    2026-11-29). The one-off manual check with PowerShell's own parser found all 35 lines valid."""
    _ev, a = result
    steps = [s for st in a.playbook.values() for s in st if s.get("commands")]
    assert steps
    for s in steps:
        ps_line = s["commands"]["powershell"].replace("''", "")
        assert ps_line.count("'") % 2 == 0, s["commands"]["powershell"]
        cmd_line = s["commands"]["cmd"]
        assert cmd_line.count('"') % 2 == 0, cmd_line
        assert "\n" not in ps_line and "\n" not in cmd_line


def test_cli_end_to_end_with_allowlist(rich_host, tmp_path, capsys):
    allow = tmp_path / "allow.yml"
    allow.write_text("tools: [teamviewer]\n", encoding="utf-8")
    out = tmp_path / "out"
    assert main(["triage", "--root", str(rich_host), "--allow", str(allow), "--out", str(out), "-q"]) == 0
    text = capsys.readouterr().out
    assert "RR-C01" in text and "NO" in text
    assert (out / "timeline.csv").read_text(encoding="utf-8-sig").startswith("Timestamp (UTC),Tool,Kind")
    assert "instance id" in (out / "pivots.csv").read_text(encoding="utf-8-sig")
    assert main(["triage", "--root", str(rich_host), "--allow", str(tmp_path / "missing.yml"), "-q"]) == 2


def test_playbook_never_targets_windows_binaries_or_device_paths(result):
    """Owner-found (2026-11-29): MsiExec.exe from an uninstall string got a firewall block and a fleet hunt, and
    Prefetch's VOLUME-style path reached robocopy and Remove-Item. Both are wrong and the first is harmful."""
    _ev, a = result
    lines = [c for st in a.playbook.values() for s in st for c in (s.get("commands") or {}).values()]
    assert lines
    assert not any("VOLUME{" in c for c in lines)
    assert not any("msiexec.exe'" in c.lower() and ("firewall" in c.lower() or "test-path" in c.lower())
                   for c in lines)
    for i in a.instances:
        lows = [p.lower() for p in i.exe_paths]
        assert len(lows) == len(set(lows)), i.exe_paths                 # no case duplicates
        assert all(p[1:3] == ":\\" for p in i.exe_paths), i.exe_paths   # real drive paths only
        assert not any(p.lower().endswith(r"\msiexec.exe") or p.lower() == "msiexec.exe" for p in i.exe_paths)
