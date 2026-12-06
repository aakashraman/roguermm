"""Phase 5: --ez-csv input, fleet hunt queries, the Key Summary, and the triage flags. Fictional FIN-WS11 host."""

import csv
import json

import pytest

from roguermm import report
from roguermm.artifacts import ezcsv
from roguermm.cli import main
from roguermm.engine import fleet
from roguermm.engine.analysis import analyze
from roguermm.loader import default_want
from tests.builders import top10_host as th
from tests.conftest import load_all

SC_SERVICE = "ScreenConnect Client (0123456789abcdef)"
SC_IMAGE = ('"C:\\Program Files (x86)\\ScreenConnect Client (0123456789abcdef)\\ScreenConnect.ClientService.exe" '
            '"?e=Access&y=Guest&h=relay.example.net&p=8041&s=11111111-2222-3333-4444-555555555555&k=BgIAAACkAABSU0Ex"')
NS_SHA1 = "1111111111111111111111111111111111111111"

EVTX_HEADER = ["RecordNumber", "EventRecordId", "TimeCreated", "EventId", "Level", "Provider", "Channel", "ProcessId",
               "ThreadId", "Computer", "ChunkNumber", "UserId", "MapDescription", "UserName", "RemoteHost",
               "PayloadData1", "PayloadData2", "PayloadData3", "PayloadData4", "PayloadData5", "PayloadData6",
               "ExecutableInfo", "HiddenRecord", "SourceFile", "Keywords", "ExtraDataOffset", "Payload"]
PECMD_HEADER = ["SourceFilename", "SourceCreated", "SourceModified", "SourceAccessed", "ExecutableName", "Hash", "Size",
                "Version", "RunCount", "LastRun"] + [f"PreviousRun{i}" for i in range(7)] + [
               "Volume0Name", "Volume0Serial", "Volume0Created", "Volume1Name", "Volume1Serial", "Volume1Created",
               "Directories", "FilesLoaded", "ParsingError"]
AMCACHE_HEADER = ["ApplicationName", "ProgramId", "FileKeyLastWriteTimestamp", "SHA1", "IsOsComponent", "FullPath",
                  "Name", "FileExtension", "LinkDate", "ProductName", "Size", "Version", "ProductVersion",
                  "LongPathHash", "BinaryType", "IsPeFile", "BinFileVersion", "BinProductVersion", "Usn", "Language",
                  "Description"]


def _write(path, header, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=header)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in header})


def _payload(**named):
    return json.dumps({"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in named.items()]}})


def write_ez(folder):
    _write(folder / "EvtxECmd" / "20260308_EvtxECmd_Output.csv", EVTX_HEADER, [{
        "RecordNumber": "41", "EventRecordId": "90041", "TimeCreated": "2026-03-07 07:55:12.1234567",
        "EventId": "7045", "Provider": "Service Control Manager", "Channel": "System", "Computer": th.HOST,
        "SourceFile": "C:\\Windows\\System32\\winevt\\Logs\\System.evtx",
        "Payload": _payload(ServiceName=SC_SERVICE, ImagePath=SC_IMAGE, ServiceType="user mode service",
                            StartType="auto start", AccountName="LocalSystem")}])
    _write(folder / "PECmd" / "20260308_PECmd_Output.csv", PECMD_HEADER, [{
        "SourceFilename": "C:\\Windows\\prefetch\\CLIENT32.EXE-1A2B3C4D.pf", "ExecutableName": "CLIENT32.EXE",
        "RunCount": "3", "LastRun": "2026-03-07 08:31:02", "PreviousRun0": "2026-03-07 08:30:10",
        "FilesLoaded": "\\VOLUME{01d00000000000a1-1a2b3c4d}\\WINDOWS\\SYSTEM32\\NTDLL.DLL, "
                       f"\\VOLUME{{01d00000000000a1-1a2b3c4d}}\\{th.NS_KIT.upper()}\\CLIENT32.EXE"}])
    _write(folder / "Amcache" / "20260308_Amcache_UnassociatedFileEntries.csv", AMCACHE_HEADER, [{
        "FileKeyLastWriteTimestamp": "2026-03-07 08:30:20", "SHA1": "0000" + NS_SHA1,
        "FullPath": f"c:\\{th.NS_KIT.lower()}\\client32.exe", "Name": "client32.exe", "ProductName": "NetSupport",
        "Size": "123456", "Version": "12.80"}])
    (folder / "notes.csv").write_text("a,b\n1,2\n", encoding="utf-8")           # unrelated CSVs are ignored


@pytest.fixture(scope="module")
def host(tmp_path_factory):
    root = tmp_path_factory.mktemp("fin-ws11-ez")
    th.build_top10_host(root / "h")
    write_ez(root / "ez")
    return root


@pytest.fixture(scope="module")
def a(host):
    ev = load_all(host / "h")
    ezcsv.load_ez_csv(ev, str(host / "ez"), want=default_want())
    return ev, analyze(ev)


# --------------------------------------------------------------------------- --ez-csv
def test_payload_named_unnamed_and_userdata():
    assert ezcsv.payload_data(_payload(ServiceName="x", AccountName=None)) == {"ServiceName": "x", "AccountName": None}
    assert ezcsv.payload_data(json.dumps({"EventData": {"Data": [{"@Name": "A"}]}})) == {"A": ""}
    assert ezcsv.payload_data(json.dumps({"EventData": {"Data": {"#text": "a classic line"}}})) == \
        {"Data": ["a classic line"]}
    ud = {"UserData": {"LogFileCleared": {"@xmlns": "x", "SubjectUserName": "bob"}}}
    assert ezcsv.payload_data(json.dumps(ud)) == {"SubjectUserName": "bob"}
    assert ezcsv.payload_data("not json") == {}


def test_ez_timestamps_are_utc_with_seven_digit_fractions():
    t = ezcsv._ts("2026-03-07 07:55:12.1234567")
    assert t.isoformat() == "2026-03-07T07:55:12.123456+00:00" and ezcsv._ts("") is None


def test_evtxecmd_csv_events_feed_detection(a):
    ev, an = a
    (e,) = [x for x in ev.events if x.event_id == 7045]
    assert e.record_id == 41 and e.data["ServiceName"] == SC_SERVICE and e.source.path.startswith("ez-csv\\")
    sc = next(i for i in an.instances if i.tool.id == "screenconnect")
    assert sc.instance_id == "0123456789abcdef" and any(h.kind == "service_install" for h in sc.hits)
    cov = {r["log"]: r for r in report.build(ev, an)["coverage"]["logs"]}
    assert cov["System"]["status"] == "present" and cov["System"]["records"] == 1


def test_pecmd_and_amcache_csv(a):
    ev, an = a
    (pf,) = [p for p in ev.prefetch if p.exe == "CLIENT32.EXE"]
    assert pf.path == f"C:\\{th.NS_KIT.upper()}\\CLIENT32.EXE" and pf.run_count == 3 and len(pf.last_runs) == 2
    (am,) = [x for x in ev.amcache if x.name == "client32.exe"]
    assert am.sha1 == NS_SHA1 and am.original_name is None                       # 0000 prefix dropped
    ns = next(i for i in an.instances if i.tool.id == "netsupport")
    assert {"prefetch", "amcache"} <= {h.kind for h in ns.hits} and NS_SHA1 in ns.sha1s


def test_raw_log_wins_over_csv(host):
    from roguermm.model import LogInventory
    ev = load_all(host / "h")
    ev.logs.append(LogInventory(path="System.evtx", channel="System", records=500, first=None, last=None))
    ezcsv.load_ez_csv(ev, str(host / "ez"), want=default_want())
    assert not [x for x in ev.events if x.event_id == 7045]


def test_empty_ez_folder_warns(tmp_path):
    from roguermm.model import Evidence
    ev = Evidence(root=".")
    assert ezcsv.load_ez_csv(ev, str(tmp_path)) == 0 and "no EvtxECmd" in ev.warnings[0]


# --------------------------------------------------------------------------- fleet hunts
def test_fleet_hunts_cover_controllers_tools_and_services(a):
    _ev, an = a
    by = {h["id"]: h for h in an.fleet}
    assert set(by) >= {"controller", "process", "service"}
    c = by["controller"]
    assert f'@"{th.MESH_SERVER}"' in c["kql"] and f'@"{th.RD_SERVER}"' in c["kql"] and "DeviceNetworkEvents" in c["kql"]
    assert '"relay.example.net"' in c["spl"] and "EventCode=22" in c["spl"]
    assert '@"winupdate.exe"' in by["process"]["kql"] and NS_SHA1 in by["process"]["kql"]
    assert '"*\\\\winupdate.exe"' in by["process"]["spl"]                       # SPL backslash escaped
    assert '@"WinUpdateSvc"' in by["service"]["kql"] and "EventCode=7045" in by["service"]["spl"]


def test_fleet_values_are_quoted_not_pasted():
    assert fleet._kq('a"b') == '@"a""b"' and fleet._sq('C:\\x "y"') == '"C:\\\\x \\"y\\""'


def test_allowlisted_tools_are_not_hunted(host):
    from roguermm.config import load_allowlist
    allow = host / "allow.yml"
    allow.write_text("tools:\n  - id: meshagent\n", encoding="utf-8")
    an = analyze(load_all(host / "h"), load_allowlist(str(allow)))
    blob = json.dumps(an.fleet)
    assert th.MESH_SERVER not in blob and th.RD_SERVER in blob


# --------------------------------------------------------------------------- key summary
def test_key_summary(a):
    ev, an = a
    rep = report.build(ev, an)
    s = rep["summary"]
    assert s["verdict"] == "ROGUE RMM" and s["counts"]["tools"] == 6
    assert s["top_findings"][0]["severity"] == "high" and len(s["top_findings"]) <= 5
    assert {f"{th.MESH_SERVER}:4443", f"{th.SH_SERVER}:80", f"{th.RD_SERVER}:21116/21117"} <= set(s["block"])
    assert sum(b.startswith(th.RD_SERVER) for b in s["block"]) == 1               # one entry per host
    assert any(h.startswith("tenant ") for h in s["hunt"]) and s["next_steps"]
    text = report.render_summary_text(rep)
    assert text.startswith(f"RogueRMM {rep['tool']['version']} key summary: {th.HOST}") and "Block" in text
    assert "## Key Summary" in report.render_markdown(rep) and "## Fleet Hunts" in report.render_markdown(rep)
    assert "Key Summary" in report.render_html(rep) and "Fleet Hunts" in report.render_html(rep)


# --------------------------------------------------------------------------- triage flags
def _run(host, tmp_path, capsys, *extra):
    rc = main(["triage", "--root", str(host / "h"), "--out", str(tmp_path / "o"), "-q", "--no-color", *extra])
    return rc, capsys.readouterr()


def test_formats_flag_writes_only_what_was_asked(host, tmp_path, capsys):
    rc, _ = _run(host, tmp_path, capsys, "--formats", "html,txt")
    assert rc == 0 and sorted(p.name for p in (tmp_path / "o").iterdir()) == ["report.html", "summary.txt"]
    rc, out = _run(host, tmp_path, capsys, "--formats", "html,pdf")
    assert rc == 2 and "unknown pdf" in out.err


def test_summary_flag_prints_only_the_summary(host, tmp_path, capsys):
    rc, out = _run(host, tmp_path, capsys, "--summary")
    assert rc == 0 and "Key Summary" in out.out and "Findings (" not in out.out and "\x1b[" not in out.out


def test_min_severity_and_max_findings(host, tmp_path, capsys):
    _rc, out = _run(host, tmp_path, capsys, "--min-severity", "high", "--max-findings", "0")
    findings = out.out.split("Findings (", 1)[1].split("MITRE ATT&CK Mapping", 1)[0]
    assert "high and above" in findings and "MED " not in findings and "HIGH" in findings
    assert "Report:" in out.out.split("Key Summary", 1)[1]                    # the summary is the last block


def test_every_shown_time_is_labelled_utc(a, host, tmp_path, capsys):
    ev, an = a
    rep = report.build(ev, an)
    seen = [s["text"] for s in rep["story"] if "first seen" in s["text"]]
    assert seen and all("first seen 20" in t and " UTC, last seen 20" in t for t in seen)
    p04 = next(f for f in rep["findings"] if f["id"] == "RR-P04")
    assert all(e["what"].endswith("Z") for e in p04["evidence"])               # ISO UTC, not +00:00
    _rc, out = _run(host, tmp_path, capsys)
    assert "Activity Summary (times UTC)" in out.out


def test_fail_on_and_ez_csv_flag(host, tmp_path, capsys):
    rc, out = _run(host, tmp_path, capsys, "--fail-on", "rogue", "--ez-csv", str(host / "ez"))
    assert rc == 3 and "ScreenConnect" in out.out
    rc, out = _run(host, tmp_path, capsys, "--ez-csv", str(host / "missing"))
    assert rc == 2 and "not a folder" in out.err


def test_demo_and_fixture_files_never_look_like_programs(tmp_path):
    """Defender quarantined a 12-byte 'MZ fictional' rustdesk.exe in the demo (Trojan:Win32/Bearfoos.A!ml), then
    plain-text ProgramData\\aaa.exe and Windows\\Action1\\action1_agent.exe (Bearfoos.B!ml, on name and place alone).
    So no builder and no demo writes an executable at all: they live in memory (tests/builders/virtual_files.py)."""
    from scripts.make_demo import main as make_demo
    from tests.builders import anydesk_lab_host, rich_host, tools_host, virtual_files
    builds = (th.build_top10_host, tools_host.build_tools_host, rich_host.build_rich_host,
              anydesk_lab_host.build_anydesk_lab_host, lambda root: make_demo([str(root)]))
    for n, build in enumerate(builds):
        root = tmp_path / f"b{n}"
        build(root)
        for p in root.rglob("*"):
            if p.is_file():
                assert not virtual_files.is_executable(p.name), p
                assert not p.read_bytes()[:2] == b"MZ", p
