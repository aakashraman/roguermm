"""Phase 4 parsers: SimpleHelp, NetSupport Manager, RustDesk, MeshAgent, Action1 on the fictional FIN-WS11 host."""

import pytest

from roguermm.engine.analysis import analyze
from tests.builders import top10_host as th
from tests.conftest import load_all


@pytest.fixture(scope="module")
def a(tmp_path_factory):
    root = tmp_path_factory.mktemp("fin-ws11")
    th.build_top10_host(root)
    ev = load_all(root)
    return analyze(ev)


def tool(a, tid):
    return next(i for i in a.instances if i.tool.id == tid)


def ids(a, fid):
    return [f for f in a.findings if f.id == fid]


def servers(inst):
    return {(c.value, c.port) for c in inst.detail.controllers if c.kind == "server"}


def test_all_five_tools_found_with_full_depth(a):
    assert {i.tool.id for i in a.instances} == {"simplehelp", "netsupport", "rustdesk", "meshagent", "action1"}
    assert all(i.tool.depth == "full" and i.detail is not None for i in a.instances)
    assert a.verdict["label"] == "ROGUE RMM"


def test_simplehelp_server_and_three_letter_exe(a):
    sh = tool(a, "simplehelp")
    assert servers(sh) == {(th.SH_SERVER, 80)}
    assert any("aaa.exe" in n for n in sh.detail.notes)
    assert any(f.title.endswith(f"{th.SH_SERVER}:80") for f in ids(a, "RR-C05"))


def test_netsupport_gateway_hidden_client_and_licence(a):
    ns = tool(a, "netsupport")
    d = ns.detail
    assert servers(ns) == {(th.NS_GATEWAY, 443)}
    assert d.settings["GSK"] == "FK;O...HE;F"                   # a key: only a fragment is kept
    assert {"hidden_ui:systray", "hidden_ui:showuionconnect", "hidden_ui:silent"} <= set(d.settings)
    assert d.settings["license_licensee"] == "EXAMPLE-LICENSEE"
    assert any("outside Program Files" in n for n in d.notes)
    (s06,) = ids(a, "RR-S06")
    assert s06.techniques == ["T1564.003"] and ("silent = 1", None) in s06.evidence
    assert any(f.title.startswith("NetSupport Manager starts at logon") for f in ids(a, "RR-P06"))


def test_rustdesk_self_hosted_server_is_one_controller(a):
    rd = tool(a, "rustdesk")
    assert servers(rd) == {(th.RD_SERVER, 21116), (th.RD_SERVER, 21117)}
    assert not ids(a, "RR-C04")                                 # rendezvous + relay on one host: not two controllers
    (c05,) = [f for f in ids(a, "RR-C05") if f.title.startswith("RustDesk")]
    assert c05.title.endswith(f"{th.RD_SERVER}:21116/21117") and "T1571" in c05.techniques
    assert rd.detail.settings["local_id"] == "123456789"
    assert "server_key" in rd.detail.settings and "0123456789==" not in rd.detail.settings["server_key"]


def test_rustdesk_permanent_password_and_peer(a):
    rd = tool(a, "rustdesk")
    assert rd.detail.settings["unattended_password"].startswith("permanent password set")
    assert any(f.title == "RustDesk has unattended access configured" for f in ids(a, "RR-P05"))
    (peer,) = rd.detail.sessions
    assert peer.remote == "987654321" and peer.direction == "outgoing"


def test_rustdesk_password_hash_never_reaches_any_output(a, tmp_path):
    import json
    from roguermm import report
    from roguermm.model import Evidence
    rep = report.build(Evidence(root="."), a)
    paths = report.write_all(rep, str(tmp_path / "out"))
    blob = json.dumps(rep) + "".join(open(p, encoding="utf-8-sig").read() for p in paths.values())
    assert "00wHhHgHgHgHg" not in blob and "AbCdEfGhIjKlMnOpQrStUvWxYz" not in blob


def test_renamed_meshagent_is_masquerading_service(a):
    mesh = tool(a, "meshagent")
    assert servers(mesh) == {(th.MESH_SERVER, 4443)}
    assert mesh.detail.settings["agent_service"].startswith("WinUpdateSvc")
    (s02,) = [f for f in ids(a, "RR-S02") if "MeshAgent" in f.title]
    assert s02.severity == "high" and s02.techniques == ["T1036.004", "T1543.003"]
    assert not any("MeshAgent" in f.title for f in ids(a, "RR-S07"))
    # the renamed service is tied to the instance, so the playbook stops it and removes its folder once
    assert "C:\\ProgramData\\WinUpdate\\winupdate.exe" in mesh.exe_paths and "service" in mesh.modes
    steps = [s["text"] for s in a.playbook["eradicate"] if "WinUpdate" in s["text"]]
    assert steps.count("Stop and delete service 'WinUpdateSvc'") == 1
    assert "Delete the folder C:\\ProgramData\\WinUpdate (after it is preserved)" in steps


def test_action1_tenant_and_deployed_script(a):
    a1 = tool(a, "action1")
    assert {(c.kind, c.value) for c in a1.detail.controllers} == {("tenant", th.ACTION1_ORG)}
    assert any("invitation.ClientSetup.msi" in (c.text or "") for c in a1.detail.commands)
    (h02,) = [f for f in ids(a, "RR-H02") if "Action1" in f.title]
    assert "T1059.001" in h02.techniques                        # the script is a .ps1


def test_netsupport_then_action1_is_a_possible_daisy_chain(a):
    assert any(f.title.startswith("Action1 appeared 30 min after NetSupport Manager") for f in ids(a, "RR-P03"))


def test_pivots_and_controller_column(a):
    from roguermm import report
    piv = {(p["kind"], p["value"]) for p in a.pivots}
    assert ("tenant", th.ACTION1_ORG) in piv
    assert {th.NS_GATEWAY, th.SH_SERVER, th.RD_SERVER, th.MESH_SERVER} <= {v.split(":")[0] for _, v in piv}
    rep_inst = {i.tool.id: report._instance(i, a.mined) for i in a.instances}
    assert report.controller_label(rep_inst["meshagent"]).startswith(f"{th.MESH_SERVER}:4443")
    assert report.controller_label(rep_inst["action1"]) == f"tenant {th.ACTION1_ORG}"


def test_allowlisted_server_silences_c05(tmp_path):
    from roguermm.config import load_allowlist
    th.build_top10_host(tmp_path / "h")
    allow = tmp_path / "a.yml"
    allow.write_text(f"tools:\n  - id: simplehelp\n    controllers: [{th.SH_SERVER}]\n", encoding="utf-8")
    a = analyze(load_all(tmp_path / "h"), load_allowlist(str(allow)))
    assert tool(a, "simplehelp").authorized is True and tool(a, "rustdesk").authorized is False
    assert not any(f.title.startswith("SimpleHelp") for f in ids(a, "RR-C05"))
