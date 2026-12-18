"""Lab round 4 regressions (Action1 agent 6.1, docs/LAB-VALIDATION.md): each test is a bug the real install exposed,
replayed on the fictional LAB-WS04 host that copies the real formats. The round itself ran no console script (the
account needed verification), so the custom-script case is the same formats with one script that is not built-in."""

import json

import pytest

from roguermm import report
from roguermm.engine.analysis import analyze
from roguermm.engine.hunts import agent_runner
from roguermm.util import redact_secrets
from tests.builders import action1_lab_host as lh
from tests.conftest import load_all


def _run(tmp_path_factory, custom):
    root = tmp_path_factory.mktemp("lab-ws04-custom" if custom else "lab-ws04")
    lh.build_action1_lab_host(root, custom=custom)
    ev = load_all(root)
    ev.events += lh.process_events(custom)
    return ev, analyze(ev)


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    return _run(tmp_path_factory, custom=False)


@pytest.fixture(scope="module")
def run_custom(tmp_path_factory):
    return _run(tmp_path_factory, custom=True)


def action1(a):
    return next(i for i in a.instances if i.tool.id == "action1")


def mine(a, fid):
    return [f for f in a.findings if f.id == fid]


def test_agent_runner_is_one_info_line_not_an_alarm_each(run):
    """Bug: 48 RR-H01 'Action1 spawned powershell.exe' (high) for the agent's own inventory queries."""
    (h01,) = mine(run[1], "RR-H01")
    assert h01.severity == "info"
    assert h01.title == "Action1 ran PowerShell 5 time(s) through its script runner (built-in inventory only)"
    assert "4 run(s) of 4 built-in inventory queries" in h01.description


def test_agent_relaunching_itself_from_its_runner_is_not_rr_d03(run):
    """Bug: 5 RR-D03 'installed or started by a script host' for powershell -> action1_agent.exe loggedonuser, where
    that PowerShell was the agent's own runner."""
    assert mine(run[1], "RR-D03") == []


def test_json_log_lines_are_not_operator_commands(run):
    """Bug: RR-H02 'Operator ran 9 command script(s)': a keyword rule took JSON lines (script_text, .exe) as
    deployments."""
    assert mine(run[1], "RR-H02") == []
    assert [c for c in action1(run[1]).detail.commands if c.kind == "operator"] == []


def test_agent_facts_from_the_log_and_files(run):
    """Missed: agent ID, version, computer name, the cloud server, install time and last logged-on user."""
    d = action1(run[1]).detail
    assert {(c.kind, c.value) for c in d.controllers} == {("tenant", lh.ORG)}
    assert d.controllers[0].source.locator.lower() == "wow6432node\\action1\\agent"
    assert d.versions == ["6.1.728.1"]
    s = d.settings
    assert s["agent_id"] == lh.AGENT_ID and s["agent_computer_name"] == lh.HOST
    assert s["cloud_server"] == f"{lh.SERVER}:443 (Action1 cloud, region eu-9)"
    assert s["installed_at"] == "2026-05-05 10:02:01 UTC (first_install)"
    assert s["last_logged_on_user"] == f"{lh.HOST}\\{lh.USER}"


def test_action1_cloud_is_never_a_block_target(run):
    a = run[1]
    rep = report.build(run[0], a)
    assert lh.SERVER not in json.dumps(rep.get("pivots", []))
    assert all(c.value != lh.SERVER for c in action1(a).detail.controllers)


def test_install_token_and_private_key_never_reach_output(run, tmp_path):
    """The install token (4688 'inst_token:<b64>') enrols endpoints into the organisation; the agent's PrivateKey sits
    next to CustomerId in the registry. Neither may appear in any output."""
    ev, a = run
    rep = report.build(ev, a)
    paths = report.write_all(rep, str(tmp_path / "out"))
    blob = json.dumps(rep) + "".join(open(p, encoding="utf-8-sig").read() for p in paths.values())
    assert lh.FAKE_TOKEN not in blob and lh.FAKE_KEY not in blob
    assert "inst_token:<redacted>" in blob
    assert redact_secrets(f'"x.exe" inst_token:{lh.FAKE_TOKEN}') == '"x.exe" inst_token:<redacted>'


def test_console_script_that_is_not_builtin_is_reported(run_custom):
    """A script written in the console arrives with "builtin": "no": RR-H02 with its text, and the runner summary
    turns high."""
    a = run_custom[1]
    (h02,) = mine(a, "RR-H02")
    assert h02.severity == "high" and "Collect Info: " + lh.CUSTOM_SCRIPT in h02.evidence[0][0]
    assert "T1033" in h02.techniques                            # whoami
    (h01,) = mine(a, "RR-H01")
    assert h01.severity == "high" and "including 1 script(s) written in the console" in h01.title


def test_runner_pattern_is_action1_only():
    assert agent_runner("action1", lh.RUNNER) and agent_runner("action1", lh.PROBE)
    assert not agent_runner("action1", "powershell.exe -enc AAAA")
    assert not agent_runner("anydesk", lh.RUNNER)
