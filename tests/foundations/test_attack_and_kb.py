"""ATT&CK is pinned and validated; the knowledge base is schema-checked with current technique IDs only."""

import re

import pytest

from roguermm import attack, kb


def test_attack_version_and_tactic_order():
    assert attack.version() == "20.1"
    names = [t["name"] for t in attack.tactics()]
    assert names[:3] == ["Reconnaissance", "Resource Development", "Initial Access"]
    assert "Stealth" in names and "Defense Impairment" in names       # v20 tactics
    assert names.index("Command and Control") < names.index("Exfiltration") < names.index("Impact")


def test_current_technique_lookup():
    t = attack.technique("t1219.002")
    assert (t.id, t.name, t.tactics) == ("T1219.002", "Remote Desktop Software", ("TA0011",))
    assert t.url.startswith("https://attack.mitre.org/")


@pytest.mark.parametrize("old,new", [("T1562.001", "T1685"), ("T1070.001", "T1685.005"), ("T1562.004", "T1686")])
def test_revoked_ids_are_rejected_with_their_replacement(old, new):
    with pytest.raises(attack.AttackError, match=re.escape(f"use {new} ")):
        attack.technique(old)


def test_unknown_id_is_rejected():
    assert attack.validate(["T9999"]) == ["T9999 is not an ATT&CK Enterprise 20.1 technique"]


def test_bundled_knowledge_base_is_valid():
    entries = kb.load()
    assert {e.id for e in entries} >= {"screenconnect"}
    for _name, raw in kb.raw_entries():
        assert kb.validate_entry(raw, _name) == []


def test_every_kb_technique_is_current():
    ids = [c["technique"] for e in kb.load() for c in e.capabilities]
    assert ids and attack.validate(ids) == []


def test_screenconnect_patterns_match_real_and_rebranded_clients():
    sc = next(e for e in kb.load() if e.id == "screenconnect")
    (svc,) = sc.regexes("service_names")
    m = svc.search("ScreenConnect Client (de362a425905bcc4)")
    assert m and m.group(1) == "de362a425905bcc4"
    (img,) = sc.regexes("image_paths")
    rebranded = 'C:\\ProgramData\\Windows Update Agent (de362a425905bcc4)\\UpdateConnect.ClientService.exe "?e=Access"'
    assert img.search(rebranded).group(1) == "de362a425905bcc4"
    assert not img.search("C:\\Program Files\\Dell\\SupportAssist\\SupportAssistAgent.exe")


def _good():
    return {"id": "x_tool", "name": "X", "depth": "full", "detect": {"executables": ["x.exe"]},
            "artifacts": [{"id": "a", "kind": "file", "path": "C:\\x.log", "what": "log", "status": "verified"}],
            "capabilities": [{"technique": "T1219.002", "what": "remote", "look_for": ["x.log"]}],
            "remediation": {"contain": ["block x.exe"]}}


@pytest.mark.parametrize("mutate,expect", [
    (lambda e: e.pop("detect"), "missing 'detect'"),
    (lambda e: e.update(id="X Tool"), "id must be"),
    (lambda e: e.update(depth="deep"), "depth must be"),
    (lambda e: e["detect"].update(service_names=["(unclosed"]), "regex"),
    (lambda e: e["detect"].update(bogus=["x"]), "unknown detect key"),
    (lambda e: e.update(detect={"domains": ["x.com"]}), "at least one of"),
    (lambda e: e["artifacts"][0].update(status="maybe"), "status must be"),
    (lambda e: e["artifacts"].append(dict(e["artifacts"][0])), "duplicated"),
    (lambda e: e["capabilities"][0].update(technique="T1562.001"), "revoked"),
    (lambda e: e["capabilities"][0].pop("look_for"), "look_for"),
    (lambda e: e["remediation"].update(pray=["x"]), "remediation stage"),
])
def test_schema_catches_each_mistake(mutate, expect):
    e = _good()
    assert kb.validate_entry(e, "t") == []
    mutate(e)
    problems = kb.validate_entry(e, "t")
    assert problems and any(expect in p for p in problems), problems
