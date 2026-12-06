"""Event-driven detection and hunts, on hand-built EventRecords (parsers never judge, hunts never parse)."""

from datetime import datetime, timezone

from roguermm.engine.detect import detect
from roguermm.engine.hunts import run_hunts
from roguermm.model import EventRecord, Evidence, SourceRef

T0 = datetime(2026, 3, 4, 14, 0, tzinfo=timezone.utc)
SC = "ScreenConnect Client (a1b2c3d4e5f60718)"
SC_EXE = "C:\\Program Files (x86)\\ScreenConnect Client (a1b2c3d4e5f60718)\\ScreenConnect.ClientService.exe"
A1 = "C:\\Windows\\Action1\\action1_agent.exe"


def rec(provider, eid, minute, **data):
    return EventRecord(channel="", provider=provider, event_id=eid, ts=T0.replace(minute=minute), computer="WS",
                       record_id=minute, data=data, source=SourceRef("Security.evtx", f"record {minute}"))


def sec(eid, minute, **d):
    return rec("Microsoft-Windows-Security-Auditing", eid, minute, **d)


def evidence(*events):
    ev = Evidence(root=".")
    ev.events = list(events)
    return ev


def findings(ev):
    inst = detect(ev)
    return inst, run_hunts(ev, inst, allowlist_given=False)


def ids(fs):
    return {f.id for f in fs}


def test_7045_names_the_instance_from_the_service_and_imagepath():
    ev = evidence(rec("Service Control Manager", 7045, 2, ServiceName=SC, ImagePath=f'"{SC_EXE}" "?e=Access&h=x"'))
    (inst,) = detect(ev)
    assert inst.instance_id == "a1b2c3d4e5f60718" and inst.by_kind("service_install")


def test_confirmed_daisy_chain_action1_installs_screenconnect():
    ev = evidence(
        sec(4688, 1, NewProcessName=A1, ParentProcessName="C:\\Windows\\System32\\services.exe", CommandLine=A1),
        sec(4688, 2, NewProcessName="C:\\Windows\\System32\\msiexec.exe", ParentProcessName=A1,
            CommandLine='msiexec.exe /i "C:\\Windows\\Action1\\scripts\\invitation_cp.ClientSetup.msi" /qn'),
        rec("Service Control Manager", 7045, 3, ServiceName=SC, ImagePath=f'"{SC_EXE}"'))
    inst, fs = findings(ev)
    assert {i.tool.id for i in inst} == {"action1", "screenconnect"}
    chain = [f for f in fs if f.id == "RR-P03" and f.confidence == "confirmed"]
    assert chain and "Action1" in chain[0].title and "ScreenConnect" in chain[0].title
    assert {"T1219", "T1105", "T1072"} <= set(chain[0].techniques)


def test_rmm_spawning_a_shell_and_script_delivered_install():
    ev = evidence(
        rec("Service Control Manager", 7045, 1, ServiceName=SC, ImagePath=f'"{SC_EXE}"'),
        sec(4688, 5, NewProcessName="C:\\Windows\\System32\\cmd.exe", ParentProcessName=SC_EXE,
            CommandLine='cmd.exe /c "C:\\Windows\\TEMP\\ScreenConnect\\25.2.4\\0a1brun.cmd"'),
        sec(4688, 0, NewProcessName="C:\\Windows\\System32\\msiexec.exe",
            ParentProcessName="C:\\Windows\\System32\\wscript.exe",
            CommandLine=f'msiexec /i "C:\\Users\\bob\\AppData\\Local\\Temp\\x.ClientSetup.msi" /quiet'))
    _inst, fs = findings(ev)
    h01 = [f for f in fs if f.id == "RR-H01"]
    assert h01 and h01[0].techniques == ["T1059.003"] and h01[0].severity == "high"
    d03 = [f for f in fs if f.id == "RR-D03"]
    assert d03 and "T1059.005" in d03[0].techniques


def test_impairment_and_accounts_after_the_rmm_appeared():
    ev = evidence(
        rec("Service Control Manager", 7045, 1, ServiceName=SC, ImagePath=f'"{SC_EXE}"'),
        rec("Microsoft-Windows-Eventlog", 1102, 30, SubjectUserName="admin"),
        rec("Microsoft-Windows-Windows Defender", 5007, 20, NewValue="HKLM\\...\\Exclusions\\Paths\\C:\\Users = 0x0"),
        sec(4720, 25, TargetUserName="helpdesk2", SubjectUserName="SYSTEM"),
        sec(4732, 26, TargetUserName="Administrators", MemberName="CN=helpdesk2"))
    _inst, fs = findings(ev)
    assert {"RR-S04", "RR-S03", "RR-I01"} <= ids(fs)
    techniques = {t for f in fs for t in f.techniques}
    assert {"T1685.005", "T1685", "T1136.001", "T1098"} <= techniques


def test_one_clear_all_is_one_finding_and_defender_feature_flags_are_not_tampering():
    """Lab round 0: one clear-all wrote a 1102 and four 104s in a second (five RR-S04 before), and Microsoft's own
    5007 feature-flag push (Features\\EcsConfigs\\..._Exclusions) read as an exclusion being added."""
    clears = [rec("Microsoft-Windows-Eventlog", 1102, 30, SubjectUserName="admin")]
    for n, ch in enumerate(("System", "Application", "Windows PowerShell", "Setup"), 1):
        e = rec("Microsoft-Windows-Eventlog", 104, 30, SubjectUserName="admin", Channel=ch)
        e.ts = e.ts.replace(second=n)
        clears.append(e)
    later = rec("Microsoft-Windows-Eventlog", 104, 45, SubjectUserName="admin", Channel="System")
    flag = rec("Microsoft-Windows-Windows Defender", 5007, 20,
               NewValue="HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features\\EcsConfigs\\MpFC_RtpDisable_Exclusions"
                        " = 0x1")
    ev = evidence(rec("Service Control Manager", 7045, 1, ServiceName=SC, ImagePath=f'"{SC_EXE}"'), *clears, later,
                  flag)
    _inst, fs = findings(ev)
    s04 = sorted((f for f in fs if f.id == "RR-S04"), key=lambda f: f.ts)
    assert [f.title for f in s04] == ["5 event logs cleared", "Event log cleared"]
    assert "Security, System, Application" in s04[0].description and len(s04[0].evidence) == 5
    assert "RR-S03" not in ids(fs)


def test_events_before_the_rmm_are_not_blamed_on_it():
    ev = evidence(rec("Microsoft-Windows-Eventlog", 1102, 0, SubjectUserName="admin"),
                  rec("Service Control Manager", 7045, 50, ServiceName=SC, ImagePath=f'"{SC_EXE}"'))
    ev.events[0].ts = T0.replace(day=1)              # three days earlier
    _inst, fs = findings(ev)
    assert "RR-S04" not in ids(fs)


def test_msi_product_dns_and_sysmon_renamed_binary():
    ev = evidence(
        rec("MsiInstaller", 11707, 1, Data=[f"Product: {SC} -- Installation completed successfully.", "(NULL)"]),
        rec("Microsoft-Windows-Sysmon", 22, 3, QueryName="instance-k2m9p1-relay.screenconnect.com", Image=SC_EXE),
        rec("Microsoft-Windows-Sysmon", 1, 4, Image="C:\\Users\\bob\\Downloads\\helper.exe",
            OriginalFileName="AnyDesk.exe", ParentImage="C:\\Windows\\explorer.exe", CommandLine="helper.exe"))
    inst, fs = findings(ev)
    kinds = {(i.tool.id, h.kind) for i in inst for h in i.hits}
    assert ("screenconnect", "msi_install") in kinds and ("screenconnect", "dns") in kinds
    assert ("anydesk", "process") in kinds
    s02 = [f for f in fs if f.id == "RR-S02"]
    assert s02 and "helper.exe" in s02[0].title


def test_unrelated_processes_are_not_findings():
    ev = evidence(sec(4688, 1, NewProcessName="C:\\Windows\\System32\\cmd.exe",
                      ParentProcessName="C:\\Windows\\explorer.exe", CommandLine="cmd.exe"))
    inst, fs = findings(ev)
    assert inst == [] and fs == []


def test_a_tool_that_is_itself_the_rmm_is_not_also_attacker_tooling():
    """Real-PC lesson: MEGAsync is a LOLRMM tool; it must not be reported twice (as RMM and as RR-H04 tooling),
    and alone it is a REVIEW, not a ROGUE verdict."""
    from roguermm.engine.analysis import analyze
    from roguermm.model import BamEntry
    ev = evidence()
    ev.bam = [BamEntry(sid="S-1-5-21-1", user="bob",
                       path=r"\Device\HarddiskVolume3\Users\bob\AppData\Local\MEGAsync\MEGAsync.exe",
                       last_run=T0, source=SourceRef("SYSTEM", "bam"))]
    a = analyze(ev)
    assert [i.tool.id for i in a.instances] == ["megasync"]
    assert not [f for f in a.findings if f.id == "RR-H04"] and a.verdict["label"] == "REVIEW"
