"""MeshCentral upgrades and PDQ Deploy (built from public sources: PDQ docs, CISA AA25-071A, MeshCentral docs; not
lab-tested yet), on the fictional MESH-WS05, PDQ-CON01 and PDQ-SRV02 hosts."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from roguermm import report
from roguermm.engine.analysis import analyze
from tests.builders import mesh_pdq_hosts as h
from tests.conftest import load_all


def tool(a, tid):
    return next(i for i in a.instances if i.tool.id == tid)


def mine(a, fid):
    return [f for f in a.findings if f.id == fid]


@pytest.fixture(scope="module")
def mesh(tmp_path_factory):
    root = tmp_path_factory.mktemp("mesh-ws05")
    h.build_mesh_host(root)
    ev = load_all(root)
    ev.events += h.mesh_events()
    ev.amcache += h.mesh_amcache()
    return ev, analyze(ev)


@pytest.fixture(scope="module")
def console(tmp_path_factory):
    root = tmp_path_factory.mktemp("pdq-con01")
    h.build_pdq_console(root)
    ev = load_all(root)
    return ev, analyze(ev)


@pytest.fixture(scope="module")
def target(tmp_path_factory):
    root = tmp_path_factory.mktemp("pdq-srv02")
    h.build_pdq_target(root)
    ev = load_all(root)
    ev.events += h.target_events()
    return ev, analyze(ev)


# --------------------------------------------------------------------------------------------- MeshCentral
def test_each_console_shell_is_a_session_with_its_account(mesh):
    """4698 UserId: S-1-5-18 = Admin Shell, a user SID = User Shell. TaskScheduler 106 comes first but names the
    machine account that registered the task (lab round 11): 4698 wins, and 4699 is not a second shell."""
    d = tool(mesh[1], "meshagent").detail
    got = [(s.start.strftime("%H:%M:%S"), s.auth) for s in d.sessions]
    assert got == [("04:40:00", "Admin Shell as SYSTEM (MeshUserTask, 4698)"),
                   ("04:42:00", f"User Shell as {h.MESH_USER} (MeshUserTask, 4698)")]
    assert d.settings["console_shells"] == f"Admin Shell as SYSTEM x1, User Shell as {h.MESH_USER} x1"
    assert not any("MESH-WS05$" in s.auth for s in d.sessions)
    (h06,) = mine(mesh[1], "RR-H06")
    assert "Admin Shell as SYSTEM" in h06.evidence[0][0]


def test_what_the_operator_typed_in_each_shell(mesh):
    """The shell's children are the session's commands; conhost, the shell itself and a later cmd.exe from Explorer
    are not."""
    d = tool(mesh[1], "meshagent").detail
    got = [(c.ts.strftime("%H:%M:%S"), c.text, c.via) for c in d.commands if c.kind == "operator"]
    assert got == [("04:40:07", "whoami", "MeshCentral console Admin Shell (child of the shell)"),
                   ("04:40:09", "hostname", "MeshCentral console Admin Shell (child of the shell)"),
                   ("04:42:05", "net user", "MeshCentral console User Shell (child of the shell)")]
    (h02,) = mine(mesh[1], "RR-H02")
    assert h02.severity == "high"


def test_shells_without_task_auditing(tmp_path):
    """No 4698 (Other Object Access auditing off): 106's UserContext is the machine account, so the shell process
    says who it ran as: the SYSTEM integrity label = Admin Shell, the user = User Shell."""
    h.build_mesh_host(tmp_path)
    ev = load_all(tmp_path)
    ev.events += [e for e in h.mesh_events() if e.event_id not in (4698, 4699)]
    d = tool(analyze(ev), "meshagent").detail
    assert [s.auth for s in d.sessions] == ["Admin Shell as SYSTEM (MeshUserTask, 106)",
                                            f"User Shell as {h.MESH_USER} (MeshUserTask, 106)"]


def test_shells_from_the_helper_alone(tmp_path):
    """No task events at all (TaskScheduler log off too): the -b64exec win-dispatcher helper still marks each shell.
    The idle-time poll (-b64exec win-deskutils) is never a shell."""
    h.build_mesh_host(tmp_path)
    ev = load_all(tmp_path)
    ev.events += [e for e in h.mesh_events() if e.event_id == 4688]
    d = tool(analyze(ev), "meshagent").detail
    assert [(s.start.strftime("%H:%M:%S"), s.auth) for s in d.sessions] == [
        ("04:40:00", "Admin Shell as SYSTEM (-b64exec helper, 4688)"),
        ("04:42:00", f"User Shell as {h.MESH_USER} (-b64exec helper, 4688)")]
    assert len([c for c in d.commands if c.kind == "operator"]) == 3


def test_b64exec_decoding():
    from roguermm.parsers.top10 import mesh_b64
    assert "win-dispatcher" in mesh_b64(f'"x.exe" {h._b64(h._shell_js("2735"))}')
    assert "win-deskutils" in mesh_b64(f"MeshAgent.exe {h._b64(h.IDLE_JS)}")
    assert mesh_b64("MeshAgent.exe -b64exec !!!notbase64") is None


def test_installed_by_and_firewall_rule(mesh):
    """The service command line names the installing account (--installedByUser), and -fullinstall opened an
    inbound UDP rule for the agent (RR-P07). The Remote Desktop rule (svchost) is not the agent's."""
    a = mesh[1]
    assert tool(a, "meshagent").detail.settings["installed_by"] == f"{h.MESH_USER} ({h.MESH_SID})"
    (p07,) = mine(a, "RR-P07")
    assert p07.title == "MeshAgent (MeshCentral) has 1 inbound firewall rule(s): Mesh Agent WebRTC Traffic"
    assert p07.techniques[0] == "T1686.003"
    assert p07.evidence[0][0] == ("rule Mesh Agent WebRTC Traffic: In Allow UDP Domain,Private,Public "
                                  "C:\\Program Files\\Mesh Agent\\MeshAgent.exe")
    assert "FirewallRules" in p07.evidence[0][1].locator


def test_firewall_rule_parser():
    from roguermm.artifacts.registry import parse_firewall_rule
    r = parse_firewall_rule(h.FW_RULE)
    assert (r["action"], r["dir"], r["protocol"], r["profile"]) == ("Allow", "In", "17", "Domain,Private,Public")
    assert r["app"] == "C:\\Program Files\\Mesh Agent\\MeshAgent.exe"


def test_fullinstall_from_a_staging_folder(mesh):
    d = tool(mesh[1], "meshagent").detail
    assert d.settings["installed_with"] == "C:\\Users\\Public\\meshagent64.exe -fullinstall at 2026-05-06 04:30:00 UTC"
    assert any("user-writable folder: C:\\Users\\Public\\meshagent64.exe" in n for n in d.notes)


def test_registry_server_url_backs_up_the_msh(mesh):
    """HKLM\\SOFTWARE\\Open Source\\Mesh Agent MeshServerUrl names the same server: one controller, no note."""
    d = tool(mesh[1], "meshagent").detail
    assert [(c.kind, c.value, c.port) for c in d.controllers] == [("server", h.MESH_SERVER, 443)]
    assert d.settings["node_id"] == "fakeNodeIdForTests0000"
    assert not any("MeshServerUrl names" in n for n in d.notes)


def test_renamed_copy_found_by_its_product_name(mesh):
    """Amcache Product 'MeshCentral Background Service Agent' survives the rename to svcupdate.exe."""
    inst = tool(mesh[1], "meshagent")
    assert any(h_.kind == "amcache" and "svcupdate.exe" in h_.summary and "Product" in h_.summary
               for h_ in inst.hits)


# --------------------------------------------------------------------------------------------- PDQ console
def test_console_deployments_from_the_database_in_utc(console):
    """Database.db times are the console's local time; the audit log's Created offset (-07:00) converts them."""
    d = tool(console[1], "pdq_deploy").detail
    got = [(x.package, x.operator, x.started.strftime("%Y-%m-%d %H:%M:%S"), len(x.targets)) for x in d.deployments]
    assert got == [("Chrome_Update_117", "CORP\\it.admin", "2026-04-20 17:00:00", 3),
                   ("Defender_Definition_Push", "CORP\\svc.deploy", "2026-05-06 04:58:00", 12)]
    assert d.deployments[1].command == h.BAD_CMD
    assert d.settings["console_utc_offset"] == "-07:00 (audit log)"
    assert d.settings["background_service_user"] == "CORP\\svc.deploy"
    assert tool(console[1], "pdq_deploy").last_seen == datetime(2026, 5, 6, 5, 18, tzinfo=timezone.utc)


def test_console_pushes_and_mass_deployment(console):
    a = console[1]
    (h09,) = mine(a, "RR-H09")
    assert h09.severity == "high" and h09.title == ("PDQ Deploy on this host pushed 2 package(s) to 15 host(s), "
                                                    "1 that download something")
    assert h.PAYLOAD_URL in h09.evidence[0][0]
    (h10,) = mine(a, "RR-H10")
    assert h10.title == "CORP\\svc.deploy pushed to 12 hosts within an hour through PDQ Deploy"
    assert h10.ts == datetime(2026, 5, 6, 4, 58, 0, 123456, tzinfo=timezone.utc)


def test_console_license_email_and_target_pivots(console):
    ev, a = console
    assert any(f.title == "PDQ Deploy is tied to a free-mail account pdq-admin@proton.me" for f in mine(a, "RR-C03"))
    rep = report.build(ev, a)
    hosts = {p["value"] for p in rep["pivots"] if p["kind"] == "host"}
    assert hosts == set(h.EVIL_TARGETS) | {"WS-31", "WS-32", "WS-33"}
    assert rep["rmm_instances"][0]["detail"]["deployments"][1]["targets"][0] == h.TARGET


def test_package_commands_on_the_console_are_not_operator_commands(console):
    """A console's packages are its normal work: listed under RR-H09, not RR-H02 'operator ran'."""
    assert mine(console[1], "RR-H02") == []


def test_audit_log_offset_beats_registry_bias(console, tmp_path):
    from roguermm.parsers import pdq
    assert pdq._bias(console[0]).total_seconds() == 7 * 3600


# --------------------------------------------------------------------------------------------- PDQ target
def test_target_push_is_a_session_from_the_console(target):
    d = tool(target[1], "pdq_deploy").detail
    (s,) = d.sessions
    assert (s.start, s.end, s.operator, s.remote) == (h.T0, h.T0 + timedelta(seconds=40), "CORP\\svc.deploy",
                                                      h.CONSOLE_IP)
    assert s.auth == f"pushed as service PDQDeployRunner-1 (5140 from {h.CONSOLE_IP})"
    assert [(c.kind, c.value) for c in d.controllers] == [("remote-ip", h.CONSOLE_IP)]


def test_target_runner_tree_is_the_package(target):
    """runner -> cmd script.cmd -> wrapper -> package -> payload; conhost and an unrelated later cmd are left out."""
    d = tool(target[1], "pdq_deploy").detail
    texts = [c.text for c in d.commands if c.kind == "operator"]
    assert len(texts) == 4 and texts[2] == h.BAD_CMD and texts[3] == "C:\\Windows\\Temp\\u.exe"
    assert not any("ipconfig" in t or "conhost" in t for t in texts)
    (h02,) = mine(target[1], "RR-H02")
    assert h02.severity == "high"


def test_target_detected_from_7045_with_windir_path(target):
    inst = tool(target[1], "pdq_deploy")
    assert any(x.kind == "service_install" and "PDQDeployRunner-1" in x.summary for x in inst.hits)
    assert any(f.title == "PDQ Deploy spawned cmd.exe" for f in mine(target[1], "RR-H01"))


def test_console_ip_is_a_pivot_on_the_target(target):
    ev, a = target
    rep = report.build(ev, a)
    assert {"kind": "ip", "value": h.CONSOLE_IP} in [{k: p[k] for k in ("kind", "value")} for p in rep["pivots"]]
    assert json.dumps(rep)
