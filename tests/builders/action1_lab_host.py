"""LAB-WS04: a fictional host whose Action1 files copy the exact formats the Action1 agent 6.1 wrote in lab round 4
(docs/LAB-VALIDATION.md, 2026-12-18). Every value is invented: the organisation, agent ID, server region, install
token and the agent's private key are fakes.

  HKLM\\SOFTWARE\\WOW6432Node\\Action1\\Agent   CustomerId (tenant), MSI, INSTALLDIR, PrivateKey, Certificate
  HKLM\\SOFTWARE\\WOW6432Node\\Action1          system.id, disk.serial, agent.guid
  C:\\Windows\\Action1\\logs\\action1_log_<date>_<time>~<pid>.log
        "yymmdd HH:MM:SS+0000[1,<thread>] <message>"; 'Starting CoreMain. Customer ID: ..., service ID: ...,
        computer name: ..., full version: ...'; 'Use address to server connection: server.<region>.action1.com:443';
        '[ATPRules] COMMAND_S: {json}' with data_sources[] {builtin: "yes", name, script_text} for the console's
        own inventory queries
  C:\\Windows\\Action1\\first_install   {"first_install_timestamp": "yyyy/mm/dd HH:MM:SS"} (UTC, no extension)
  C:\\Windows\\Action1\\previousUser.txt   HOST\\user
  4688  msiexec -> action1_agent.exe inst_token:<base64> (the install token, must be redacted); the agent's
        PowerShell runner 'powershell ... -Command -' (scripts arrive over stdin) and its start-up
        '$ExecutionContext.SessionState.LanguageMode' probe; that runner relaunching 'action1_agent.exe loggedonuser'

Story (UTC, 2026-05-05):
  10:00:00  Action1 Agent MSI run; 10:01:58 service A1Agent installed; agent starts with the install token
  10:02:00  start-up probe; 10:02:02 to 10:22:00 the built-in inventory queries run through the stdin runner
  10:02:06  the runner relaunches the agent in the user's session (loggedonuser)
  custom=True only: 10:30:00 the console pushes a script that is not built-in ("Collect Info": whoami /all and the
            local administrators) and the runner runs it at 10:30:01
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .hive_writer import Key, utc, write_empty_evtx, write_hive
from .virtual_files import record, write_or_record

HOST = "LAB-WS04"
USER = "lab.user"
ORG = "1a2b3c4d-0000-4000-8000-00000000a104"
AGENT_ID = "5e6f7a8b-0000-4000-8000-00000000b104"
SERVER = "server.eu-9.action1.com"
FAKE_KEY = "FAKE-TEST-PRIVATE-KEY-NOT-A-SECRET-4f2a"            # must never reach any output
FAKE_TOKEN = "eyJGQUtFIjoidGVzdC10b2tlbiJ9"                       # must never reach any output
COLLECTED = utc("2026-05-05T11:00:00Z")
A1 = "C:\\Windows\\Action1\\action1_agent.exe"
PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
RUNNER = '"C:\\Windows\\sysnative\\WindowsPowerShell\\v1.0\\powershell.exe" -NoLogo -NonInteractive -NoProfile  ' \
         '-ExecutionPolicy Bypass -Command -'
PROBE = 'C:\\Windows\\sysnative\\WindowsPowerShell\\v1.0\\powershell.exe -NoLogo -NonInteractive -NoProfile ' \
        '-ExecutionPolicy Bypass -Command "$ExecutionContext.SessionState.LanguageMode"'
BUILTIN = ["Installed Software", "Antivirus Status", "Windows Services", "Startup Programs"]
CUSTOM_SCRIPT = "whoami /all; net localgroup administrators"


def _line(t: str, msg: str, thread: str = "1,0000A104") -> str:
    return f"260505 {t}+0000[{thread}] {msg}\r\n"


def _command_s(t: str, n: int, name: str, builtin: str, script: str) -> str:
    body = {"agent_id": AGENT_ID, "command_id": str(2000 + n), "command_instance_id": str(9000 + n),
            "data_sources": [{"builtin": builtin, "description": "", "id": str(2000 + n), "language": "PowerShell",
                              "name": name, "platform": "Windows", "script_text": script}],
            "message_type": "COMMAND_S"}
    return _line(t, "[ATPRules] COMMAND_S: " + json.dumps(body))


def agent_log(custom: bool) -> bytes:
    rows = [
        _line("10:02:00", "Logging started for process ID 4104 at 2026/05/05 10:02: 0 UTC. TraceLevel=1"),
        _line("10:02:00", "Advanced settings JSON is empty"),
        _line("10:02:00", "Use address to server connection: " + SERVER + ":443"),
        _line("10:02:00", "TLS session established"),
        _line("10:02:01", f"Starting CoreMain. Customer ID: {ORG}, service ID: {AGENT_ID}, computer name: {HOST}, "
                          "full version: 6.1.728.1, installed packages: none"),
        _line("10:02:01", "Sending message to server: " + json.dumps(
            {"agent_id": AGENT_ID, "message_type": "DOWNLOAD_KEYCHAINS_S", "eTag": ""})),
        _line("10:02:01", "Loaded rule 1004. Rule config before checks: " + json.dumps(
            {"code_lang": "PowerShell", "eval_code": "# search for missing updates\n$DATA_SOURCE_ID = 1004;"})),
    ]
    for n, name in enumerate(BUILTIN):
        rows.append(_command_s(f"10:02:0{2 + n}", n, name, "yes", f"# {name}\nGet-Date | Out-Null"))
        rows.append(_line(f"10:02:0{2 + n}", f"Async query exec: {name} (DS/query id: {2000 + n})"))
        rows.append(_line(f"10:02:0{2 + n}", "Standard input. bytes written: 412"))
    if custom:
        rows.append(_command_s("10:30:00", 9, "Collect Info", "no", CUSTOM_SCRIPT))
        rows.append(_line("10:30:00", "Standard input. bytes written: 44"))
    return "".join(rows).encode()


def _proc(n: int, ts: str, exe: str, cmd: str, parent: str, pid: str, ppid: str):
    from roguermm.model import EventRecord, SourceRef
    return EventRecord(channel="Security", provider="Microsoft-Windows-Security-Auditing", event_id=4688,
                       ts=datetime.fromisoformat(ts).replace(tzinfo=timezone.utc), computer=HOST, record_id=n,
                       source=SourceRef("C\\Windows\\System32\\winevt\\Logs\\Security.evtx", f"record {n}"),
                       data={"NewProcessName": exe, "CommandLine": cmd, "SubjectUserName": "LAB-WS04$",
                             "ParentProcessName": parent, "NewProcessId": pid, "ProcessId": ppid})


def process_events(custom: bool) -> list:
    msi = "C:\\Windows\\System32\\msiexec.exe"
    ev = [_proc(801, "2026-05-05T10:01:58", A1, f'"{A1}" inst_token:{FAKE_TOKEN}', msi, "0x1000", "0x900"),
          _proc(802, "2026-05-05T10:02:00", A1, f"{A1} service", "C:\\Windows\\System32\\services.exe",
                "0x1100", "0x2a0"),
          _proc(803, "2026-05-05T10:02:00", PS, PROBE, A1, "0x1200", "0x1100")]
    for n in range(len(BUILTIN)):
        ev.append(_proc(804 + n, f"2026-05-05T10:02:0{2 + n}", PS, RUNNER, A1, f"0x13{n}0", "0x1100"))
    # the first runner relaunches the agent in the user's session: powershell -> action1_agent.exe loggedonuser
    ev.append(_proc(820, "2026-05-05T10:02:06", A1, f'"{A1}" loggedonuser', PS, "0x1400", "0x1300"))
    if custom:
        ev.append(_proc(821, "2026-05-05T10:30:01", PS, RUNNER, A1, "0x1500", "0x1100"))
    return ev


def _software() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Microsoft\\Windows NT\\CurrentVersion").sz("ProductName", "Windows 10 Enterprise") \
        .sz("CurrentBuild", "19045")
    a1 = root.key("WOW6432Node\\Action1", utc("2026-05-05T10:02:01Z"))
    a1.sz("system.id", "VMware-00 00 00 00 00 00 00 00-00 00 00 00 00 00 a1 04").sz("disk.serial", "none") \
        .sz("agent.guid", AGENT_ID)
    a1.key("Agent", utc("2026-05-05T10:01:57Z")).sz("MSI", "{00000000-0000-4000-8000-0000000000A1}") \
        .sz("INSTALLDIR", "C:\\Windows\\Action1\\").sz("PrivateKey", FAKE_KEY) \
        .sz("Certificate", "FAKE-TEST-CERTIFICATE").sz("CustomerId", ORG)
    return root


def _system() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Select").dword("Current", 1)
    cs = root.key("ControlSet001")
    cs.key("Control\\ComputerName\\ComputerName").sz("ComputerName", HOST)
    cs.key("Services\\A1Agent", utc("2026-05-05T10:01:58Z")) \
        .sz("ImagePath", f"{A1} service", expand=True).sz("DisplayName", "Action1 Agent") \
        .dword("Start", 2).dword("Type", 0x10).sz("ObjectName", "LocalSystem")
    return root


def build_action1_lab_host(dest: Path, custom: bool = False) -> Path:
    sysroot = Path(dest) / "C"
    cfg = sysroot / "Windows" / "System32" / "config"
    write_hive(_system(), cfg / "SYSTEM", "SYSTEM", COLLECTED)
    write_hive(_software(), cfg / "SOFTWARE", "SOFTWARE", COLLECTED)
    write_empty_evtx(sysroot / "Windows" / "System32" / "winevt" / "Logs" / "System.evtx")
    files = {
        "Windows\\Action1\\logs\\action1_log_2026-05-05_10-02-00~4104.log": ("2026-05-05T10:30:00Z", agent_log(custom)),
        "Windows\\Action1\\first_install": ("2026-05-05T10:02:01Z",
                                            b'{"first_install_timestamp": "2026/05/05 10:02:01"}'),
        "Windows\\Action1\\previousUser.txt": ("2026-05-05T10:02:06Z", f"{HOST}\\{USER}".encode()),
    }
    for rel, (when, data) in files.items():
        write_or_record(sysroot, rel, data, utc(when))
    # in memory only (virtual_files.py): the agent and its helper, stamped with the vendor's build time
    record(sysroot, "Windows\\Action1\\action1_agent.exe", utc("2026-04-20T21:00:48Z"), 9_974_920)
    record(sysroot, "Windows\\Action1\\action1_remote.exe", utc("2026-04-20T21:00:52Z"), 1_601_672)
    return sysroot
