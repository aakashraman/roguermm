"""LAB-WS01: a fictional host whose AnyDesk files copy the exact formats AnyDesk 9.8.5 wrote in lab round 1
(docs/LAB-VALIDATION.md, 2026-12-06). Every value is invented: IDs, the password, documentation IPs (RFC 5737).

  connection_trace.txt and file_transfer_trace.txt are UTF-16LE WITHOUT a BOM, as AnyDesk writes them.
  ad_svc.trace "External address" is this endpoint's own public IP. Two sessions come from that same IP (the
  operator on the same network, as in the lab), one from an outside IP.

Story (UTC, 2026-04-02):
  09:00:10  AnyDesk installed silently as a service; 09:01:02 the unattended password is set from the command line
            (echo <password> | "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe" --set-password, started by PowerShell)
  10:00:41  session 1 from ID 111222333, accepted on screen (User), closed 10:01:30, from the endpoint's own IP
  10:02:18  session 2 from ID 111222333 with the password (Passwd), closed 10:08:54, same IP
  10:20:09  session 3 from ID 444555666 with the password, from 203.0.113.45, closed 10:26:52
  10:24     tools.zip pushed in (download); 10:25 payroll.xlsx pulled out (upload); mail.pst upload started, not finished
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .hive_writer import Key, utc, write_empty_evtx, write_hive
from .virtual_files import write_or_record

HOST = "LAB-WS01"
USER = "lab.user"
OWN_IP = "192.0.2.10"           # the endpoint's public address (NAT): never a block target
OUTSIDE_IP = "203.0.113.45"     # the second operator's public address
PHONE_ID, KALI_ID, LOCAL_ID = "111222333", "444555666", "999888777"
PASSWORD = "Fict1onalPw"        # must never reach any output
COLLECTED = utc("2026-04-02T11:00:00Z")


def _u16(text: str) -> bytes:
    return text.encode("utf-16-le")                  # no BOM, as AnyDesk 9.8.5 writes it


def _trace(rows: list[tuple[str, str, str]]) -> bytes:
    pid = {"gsvc": "4321   1234", "back": "5555   6666"}
    return "".join(f"   {lvl} 2026-04-02 {t}       {proc}   {pid.get(proc, '7777   8888')}   12   x - {msg}\r\n"
                   for lvl, t, proc, msg in [(r[0], r[1], "gsvc", r[2]) for r in rows]).encode()


AD_SVC = _trace([
    ("info", "09:00:09.100", "* Version 9.8.5 (release/win_9.8.5 0000000)"),
    ("info", "09:00:11.580", f"External address: {OWN_IP}:61043."),
    ("info", "10:00:41.142", f"Accepting from {PHONE_ID}."),
    ("info", "10:00:41.329", f"Logged in from {OWN_IP}:56907 on relay bb94445c."),
    ("auth", "10:00:58.238", "3: Authenticated by local user."),
    ("info", "10:01:30.334", "Session closed locally: desk_rt_user_close."),
    ("info", "10:02:18.173", f"Accepting from {PHONE_ID}."),
    ("info", "10:02:18.312", f"Logged in from {OWN_IP}:56907 on relay bb94445c."),
    ("auth", "10:02:38.780", "3: Authenticated with correct passphrase of profile '_unattended_access'."),
    ("info", "10:08:54.405", "Session closed by remote side: desk_rt_ipc_error."),
    ("info", "10:20:09.255", f"Accepting from {KALI_ID}."),
    ("info", "10:20:09.400", f"Logged in from {OUTSIDE_IP}:40112 on relay 5f2c1a9e."),
    ("auth", "10:20:21.504", "3: Authenticated with correct passphrase of profile '_unattended_access'."),
    ("info", "10:26:52.148", "Session closed by remote side: desk_rt_ipc_error."),
])

AD_TRACE = (f"   info 2026-04-02 10:00:41.441       back   5555   6666   app.backend_session - Incoming session "
            f"request: - ({PHONE_ID})\r\n"
            "   info 2026-04-02 10:00:41.442       back   5555   6666   app.backend_session - Remote version: 8.3.0\r\n"
            f"   info 2026-04-02 10:20:10.191       back   5555   6666   app.backend_session - Incoming session "
            f"request: - ({KALI_ID})\r\n"
            "   info 2026-04-02 10:20:10.192       back   5555   6666   app.backend_session - Remote version: 8.1.1\r\n"
            "   info 2026-04-02 10:26:52.148       back   5555   6666   app.backend_session - The socket was closed "
            "remotely.\r\n").encode()

CONNECTION_TRACE = _u16(
    f"Incoming \t2026-04-02, 10:00 \tUser   \t{PHONE_ID} \t{PHONE_ID}\r\n"
    f"Incoming \t2026-04-02, 10:02 \tPasswd \t{PHONE_ID} \t{PHONE_ID}\r\n"
    f"Incoming \t2026-04-02, 10:20 \tPasswd \t{KALI_ID} \t{KALI_ID}\r\n")

FILE_TRANSFER_TRACE = _u16(
    "File Manager\t2026-04-02, 10:24\tstart \tdownload\t'tools.zip' (~0 B out of 569 B)\r\n"
    "File Manager\t2026-04-02, 10:24\tfinish\tdownload\t'tools.zip' (~569 B out of 569 B)\r\n"
    "File Manager\t2026-04-02, 10:25\tstart \tupload  \t'payroll.xlsx' (~0 B out of 19 B)\r\n"
    "File Manager\t2026-04-02, 10:25\tfinish\tupload  \t'payroll.xlsx' (~19 B out of 19 B)\r\n"
    "File Manager\t2026-04-02, 10:26\tstart \tupload  \t'mail.pst' (~0 B out of 2 GB)\r\n")

FILES = {
    "Program Files (x86)\\AnyDesk\\AnyDesk.exe": ("2026-04-02T09:00:05Z", b"RogueRMM test placeholder, not a program"),
    "ProgramData\\AnyDesk\\ad_svc.trace": ("2026-04-02T10:26:53Z", AD_SVC),
    "ProgramData\\AnyDesk\\connection_trace.txt": ("2026-04-02T10:20:21Z", CONNECTION_TRACE),
    "ProgramData\\AnyDesk\\file_transfer_trace.txt": ("2026-04-02T10:26:00Z", FILE_TRANSFER_TRACE),
    "ProgramData\\AnyDesk\\system.conf": ("2026-04-02T09:01:03Z",
                                          f"ad.anynet.id={LOCAL_ID}\nad.anynet.alias=\n"
                                          "ad.security.permission_profiles._unattended_access.pwd=0f1e2d3c4b5a6978\n"
                                          "ad.security.permission_profiles._unattended_access.salt=aabbccdd\n".encode()),
    f"Users\\{USER}\\AppData\\Roaming\\AnyDesk\\ad.trace": ("2026-04-02T10:26:52Z", AD_TRACE),
}


def set_password_events() -> list:
    """The 4688 the lab produced: cmd /c "echo <pw> | "<quoted path with spaces>" --set-password", parent PowerShell."""
    from roguermm.model import EventRecord, SourceRef
    cmd = (f'"C:\\Windows\\system32\\cmd.exe" /c "echo {PASSWORD} | "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe" '
           '--set-password"')
    child = '"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe"  --set-password'
    ts = datetime(2026, 4, 2, 9, 1, 2, tzinfo=timezone.utc)
    return [EventRecord(channel="Security", provider="Microsoft-Windows-Security-Auditing", event_id=4688, ts=ts,
                        computer=HOST, record_id=n, source=SourceRef("C\\Windows\\System32\\winevt\\Logs\\Security.evtx",
                                                                     f"record {n}"),
                        data={"NewProcessName": exe, "CommandLine": c, "SubjectUserName": USER,
                              "ParentProcessName": parent})
            for n, exe, c, parent in (
                (501, "C:\\Windows\\System32\\cmd.exe", cmd,
                 "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
                (502, "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe", child, "C:\\Windows\\System32\\cmd.exe"))]


def _system() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Select").dword("Current", 1)
    cs = root.key("ControlSet001")
    cs.key("Control\\ComputerName\\ComputerName").sz("ComputerName", HOST)
    cs.key("Services\\AnyDesk", utc("2026-04-02T09:00:10Z")) \
        .sz("ImagePath", '"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe" --service', expand=True) \
        .sz("DisplayName", "AnyDesk Service").dword("Start", 2).dword("Type", 0x10).sz("ObjectName", "LocalSystem")
    return root


def _software() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Microsoft\\Windows NT\\CurrentVersion").sz("ProductName", "Windows 10 Enterprise").sz("CurrentBuild",
                                                                                                    "19045")
    un = root.key("WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall")
    # an installer that shows one entry and hides its own MSI package (lab round 0: ZeroTier One)
    un.key("ZeroTier One 1.14.0", utc("2023-03-01T21:31:15Z")).sz("DisplayName", "ZeroTier One") \
        .sz("UninstallString", "msiexec.exe /x {EC58088A-0000-0000-0000-000000000000} AI_UNINSTALLER_CTP=1")
    un.key("{EC58088A-0000-0000-0000-000000000000}", utc("2023-03-01T21:31:15Z")).sz("DisplayName", "ZeroTier One") \
        .dword("SystemComponent", 1).dword("WindowsInstaller", 1)
    return root


def build_anydesk_lab_host(dest: Path) -> Path:
    sysroot = Path(dest) / "C"
    cfg = sysroot / "Windows" / "System32" / "config"
    write_hive(_system(), cfg / "SYSTEM", "SYSTEM", COLLECTED)
    write_hive(_software(), cfg / "SOFTWARE", "SOFTWARE", COLLECTED)
    write_empty_evtx(sysroot / "Windows" / "System32" / "winevt" / "Logs" / "System.evtx")
    for rel, (when, data) in FILES.items():
        write_or_record(sysroot, rel, data, utc(when))      # executables: in memory only (virtual_files.py)
    return sysroot
