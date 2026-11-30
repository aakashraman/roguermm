"""The report is a stable JSON contract rendered to Markdown and self-contained HTML; the CLI drives it end to end."""

import json
import re

from roguermm import __version__, report
from roguermm.cli import main
from roguermm.loader import load
from tests.builders import hosts

SECTIONS = ["schema", "tool", "generated", "evidence", "host", "users", "verdict", "rmm_instances", "story",
            "attack_matrix", "findings", "pivots", "playbook", "timeline", "coverage", "warnings",
            "fleet_hunts", "summary"]


def test_report_contract(kape_host):
    ev, _ = load(str(kape_host))
    r = report.build(ev)
    assert list(r) == SECTIONS
    assert r["schema"] == "roguermm.report/0.3" and r["tool"]["attack_version"] == "20.1"
    assert r["host"]["hostname"] == hosts.HOST and r["host"]["os_install_time"] == "2025-06-10T08:00:00Z"
    assert [t["name"] for t in r["attack_matrix"]][6:8] == ["Stealth", "Defense Impairment"]
    assert set(r["playbook"]) == {"preserve", "contain", "eradicate", "recover", "mistakes"}
    assert r["coverage"]["artifact_counts"]["services"] == len(ev.services)
    json.dumps(r)                                                       # plain JSON types only


def test_html_is_self_contained_and_escapes_evidence(kape_host):
    ev, _ = load(str(kape_host))
    ev.host.hostname = "<script>alert(1)</script>"                      # evidence is attacker-controlled text
    ev.warnings.append('<img src=x onerror="alert(2)">')
    html = report.render_html(report.build(ev))
    assert "<script>alert" not in html and "&lt;script&gt;" in html and "<img src=x" not in html
    # nothing is loaded from the network (links to attack.mitre.org are plain anchors, which is fine)
    assert not re.search(r'(\bsrc\s*=|@import|<link[^>]*href\s*=)\s*["\']?https?:', html, re.I)


def test_markdown_has_host_and_coverage(kape_host):
    ev, _ = load(str(kape_host))
    md = report.render_markdown(report.build(ev))
    assert f"| Hostname | {hosts.HOST} |" in md and "| Security | empty |" in md


def test_cli_triage_writes_report_files(kape_host, tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["triage", "--root", str(kape_host), "--out", str(out), "-q"]) == 0
    assert sorted(p.name for p in out.iterdir()) == ["fleet-hunts.md", "pivots.csv", "report.html", "report.json",
                                                     "report.md", "summary.txt", "timeline.csv"]
    text = capsys.readouterr().out
    assert hosts.HOST in text and "ROGUE RMM" in text and "report.html" in text
    assert json.loads((out / "report.json").read_text(encoding="utf-8"))["host"]["hostname"] == hosts.HOST


def test_cli_triage_json_to_stdout(kape_host, tmp_path, capsys):
    assert main(["triage", "--root", str(kape_host), "--out", str(tmp_path / "o"), "--json", "-q"]) == 0
    assert json.loads(capsys.readouterr().out)["schema"] == "roguermm.report/0.3"


def test_cli_bad_root_exits_2(tmp_path, capsys):
    assert main(["triage", "--root", str(tmp_path), "-q"]) == 2
    assert "no Windows evidence" in capsys.readouterr().err


def test_cli_attack_and_kb(capsys):
    assert main(["attack", "T1219.002"]) == 0
    assert main(["attack", "T1562.001"]) == 1
    assert main(["kb", "validate"]) == 0
    assert "knowledge base OK" in capsys.readouterr().out


def test_cli_version_and_help(capsys):
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert f"RogueRMM {__version__} (ATT&CK 20.1)" in capsys.readouterr().out
    assert main([]) == 0
    help_text = capsys.readouterr().out
    assert "/____/" in help_text and "RMM threat hunting & incident response" in help_text


def test_headings_show_just_the_tool(kape_host):
    """Owner's rule: a small heading with the tool name; the long title stays out of banners and headings."""
    from roguermm.banner import banner
    b = banner()
    assert "Threat Hunting & Incident Response" not in b and "RMM threat hunting & incident response" in b and "Find it" not in b
    assert len(b.strip().splitlines()) == 7                          # 6 lines of art + one short line
    ev, _ = load(str(kape_host))
    r = report.build(ev)
    assert f"<h1>RogueRMM <span class=\"host\">{hosts.HOST}</span></h1>" in report.render_html(r)
    assert report.render_markdown(r).splitlines()[0] == f"# RogueRMM: {hosts.HOST}"
