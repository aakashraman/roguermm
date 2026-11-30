"""OPS-SRV02: a fictional host with AnyDesk, TeamViewer, LogMeIn, Atera and Splashtop artifacts (phase 3 parsers).

Nothing comes from a real machine. IPs are RFC 5737 documentation addresses; e-mail domains are the reserved
example.net / example.org (tests mark example.net as "free mail" to exercise that hunt).

Story (UTC, 2026-03-05):
  09:00  Atera agent installed for tenant 001Q3000006abcdEFG (helpdesk@example.net); 09:20 console runs
         net group "domain admins" /domain
  09:05  Atera pushes the Splashtop Streamer; team owner operator@example.org; 11:02 rclone.exe uploaded,
         11:20 C:\\Finance\\salaries.xlsx pulled, both from 203.0.113.90
  10:10  TeamViewer session from ID 1234567890 (OPS-LAPTOP) until 10:40; config.cmd downloaded, export.zip sent
  AnyDesk with an unattended password (service.conf pwd_hash); LogMeIn installed (events come from the tests)
"""

from __future__ import annotations

import os
from pathlib import Path

from .hive_writer import Key, utc, write_empty_evtx, write_hive

HOST = "OPS-SRV02"
ATERA_ACCOUNT = "001Q3000006abcdEFG"
ATERA_EMAIL = "helpdesk@example.net"
SPLASHTOP_OWNER = "operator@example.org"
SPLASHTOP_IP = "203.0.113.90"
TV_REMOTE_ID = "1234567890"
TV_ACCOUNT = "tv.operator@example.org"
T0 = utc("2026-03-05T09:00:00Z")
COLLECTED = utc("2026-03-06T08:00:00Z")

SERVICES = {   # name -> (ImagePath, install time)
    "LogMeIn": ('"C:\\Program Files (x86)\\LogMeIn\\x64\\LogMeIn.exe"', "2026-02-10T07:00:00Z"),   # IT's, long ago
    "AnyDesk": ('"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe" --service', "2026-03-05T08:55:00Z"),
    "AteraAgent": ('"C:\\Program Files\\ATERA Networks\\AteraAgent\\AteraAgent.exe"', "2026-03-05T09:00:05Z"),
    "SplashtopRemoteService": ('"C:\\Program Files (x86)\\Splashtop\\Splashtop Remote\\Server\\SRService.exe"',
                               "2026-03-05T09:05:00Z"),
    "TeamViewer": ('"C:\\Program Files\\TeamViewer\\TeamViewer_Service.exe"', "2026-03-05T10:00:00Z"),
}

FILES = {
    "Program Files (x86)\\AnyDesk\\AnyDesk.exe": ("2026-03-05T08:55:00Z", b"RogueRMM test placeholder, not a program"),
    "ProgramData\\AnyDesk\\service.conf": ("2026-03-05T08:55:10Z",
                                          b"ad.anynet.id=987654321\nad.anynet.pwd_hash=0f1e2d3c4b5a69788796a5b4c3d2e1f0\n"
                                          b"ad.anynet.pwd_salt=aabbccddeeff\n"),
    "Program Files\\TeamViewer\\TeamViewer_Service.exe": ("2026-03-05T10:00:00Z", b"RogueRMM test placeholder, not a program"),
    "Program Files\\TeamViewer\\Connections_incoming.txt": (
        "2026-03-05T10:40:12Z",
        f"{TV_REMOTE_ID}\tOPS-LAPTOP\t05-03-2026 10:10:01\t05-03-2026 10:40:12\tAdministrator\tRemoteControl\t"
        "{0a1b2c3d-1111-2222-3333-444455556666}\r\n".encode()),
    "Program Files\\TeamViewer\\TeamViewer15_Logfile.log": (
        "2026-03-05T10:41:00Z",
        b"2026/03/05 10:09:58.010  2140  3312 S0   TeamViewer 15.51.5 started\r\n"
        b"2026/03/05 10:10:01.120  2140  3312 S0   LoginService: account " + TV_ACCOUNT.encode() + b" authenticated\r\n"
        b"2026/03/05 10:10:02.300  2140  3312 S0   punch received a=198.51.100.44:5938\r\n"
        b'2026/03/05 10:14:02.500  2140  3312 S0   Download from "C:\\Transfer\\config.cmd" to '
        b'"C:\\Users\\Administrator\\config.cmd" (1.2 KB)\r\n'
        b"2026/03/05 10:30:44.900  2140  3312 S0   Send file C:\\Transfer\\export.zip (8.4 MB)\r\n"),
    "Program Files (x86)\\LogMeIn\\x64\\LogMeIn.exe": ("2026-02-10T07:00:00Z", b"RogueRMM test placeholder, not a program"),
    "Program Files\\ATERA Networks\\AteraAgent\\AteraAgent.exe": ("2026-03-05T09:00:05Z", b"RogueRMM test placeholder, not a program"),
    "Windows\\Temp\\AteraSetupLog.txt": (
        "2026-03-05T09:00:20Z",
        f"2026-03-05 09:00:01 Setup started\r\n2026-03-05 09:00:02 AccountId: {ATERA_ACCOUNT} IntegratorLogin: "
        f"{ATERA_EMAIL}\r\n2026-03-05 09:00:19 Installation completed successfully\r\n".encode()),
    "Program Files\\ATERA Networks\\AteraAgent\\Packages\\AgentPackageRunCommandInteractive\\log.txt": (
        "2026-03-05T09:20:15Z",
        b'2026-03-05 09:20:11 Command: net group "domain admins" /domain\r\n'
        b"2026-03-05 09:20:12 Output: Administrator  svc_backup\r\n"),
    "Program Files (x86)\\Splashtop\\Splashtop Remote\\Server\\SRService.exe": ("2026-03-05T09:05:00Z", b"RogueRMM test placeholder, not a program"),
    "ProgramData\\Splashtop\\Temp\\log\\FTCLog.txt": (
        "2026-03-05T11:20:41Z",
        f"2026-03-05 11:02:13 | upload | C:\\Users\\Public\\rclone.exe | success | {SPLASHTOP_IP}\r\n"
        f"2026-03-05 11:20:40 | download | C:\\Finance\\salaries.xlsx | success | {SPLASHTOP_IP}\r\n".encode()),
    "Program Files (x86)\\Splashtop\\Splashtop Remote\\Server\\log\\SPLog.txt": (
        "2026-03-05T11:30:00Z",
        f"[2026-03-05 11:00:02] Session connected: account {SPLASHTOP_OWNER} from OPS-LAPTOP via relay "
        "relay-us-1.splashtop.com\r\n".encode()),
}


def _system() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Select").dword("Current", 1)
    cs = root.key("ControlSet001")
    cs.key("Control\\ComputerName\\ComputerName").sz("ComputerName", HOST)
    for name, (image, when) in SERVICES.items():
        cs.key(f"Services\\{name}", utc(when)).sz("ImagePath", image, expand=True).dword("Start", 2) \
            .dword("Type", 0x10).sz("ObjectName", "LocalSystem")
    return root


def _software() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Microsoft\\Windows NT\\CurrentVersion").sz("ProductName", "Windows Server 2022 Standard") \
        .sz("CurrentBuild", "20348")
    un = root.key("Microsoft\\Windows\\CurrentVersion\\Uninstall")
    un.key("TeamViewer", utc("2026-03-05T10:00:02Z")).sz("DisplayName", "TeamViewer").sz("DisplayVersion", "15.51.5")
    un.key("{AABBCCDD-0000-1111-2222-333344445555}", utc("2026-03-05T09:00:06Z")).sz("DisplayName", "AteraAgent") \
        .sz("UninstallString", "MsiExec.exe /X{AABBCCDD-0000-1111-2222-333344445555}")
    root.key("WOW6432Node\\TeamViewer", T0).dword("ClientID", 445566778).sz("Version", "15.51.5")
    root.key("ATERA Networks\\AlphaAgent", T0).sz("AccountId", ATERA_ACCOUNT).sz("IntegratorLogin", ATERA_EMAIL) \
        .sz("AgentId", "agent-0f0e0d0c")
    root.key("WOW6432Node\\Splashtop Inc.\\Splashtop Remote Server\\ClientInfo", utc("2026-03-05T11:00:02Z")) \
        .sz("PublicIP", SPLASHTOP_IP).sz("Account", SPLASHTOP_OWNER).sz("HostName", "OPS-LAPTOP")
    return root


def build_tools_host(dest: Path) -> Path:
    sysroot = Path(dest) / "C"
    cfg = sysroot / "Windows" / "System32" / "config"
    write_hive(_system(), cfg / "SYSTEM", "SYSTEM", COLLECTED)
    write_hive(_software(), cfg / "SOFTWARE", "SOFTWARE", COLLECTED)
    write_empty_evtx(sysroot / "Windows" / "System32" / "winevt" / "Logs" / "System.evtx")
    for rel, (when, data) in FILES.items():
        p = sysroot.joinpath(*rel.split("\\"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        t = utc(when).timestamp()
        os.utime(p, (t, t))
    return sysroot
