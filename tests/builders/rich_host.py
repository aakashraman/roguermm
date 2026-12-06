"""Phase 1 additions to the fictional CTL-FIN-WS07 host: program folders, vendor logs, a lure installer, attacker
tooling, Amcache (with a renamed AnyDesk), Prefetch and a hidden scheduled task. All fictional; IP addresses are
from the documentation ranges (RFC 5737), never real infrastructure.

Story (UTC, 2026-03-04), on top of hosts.py:
  13:49:55  j.rivera downloads AnyDesk.exe; 13:50 runs it; 13:51 it becomes a service
  13:58:30  a copy renamed support_tool.exe sits in Downloads (Amcache OriginalFileName AnyDesk.exe)
  14:01:30  invitation_cp.ClientSetup.msi lands in Downloads (lure); 14:02:11 ScreenConnect service, hidden
  14:01:50  RustDesk portable in AppData\\Roaming\\rd, started by a hidden scheduled task and a Run value
  14:31     AnyDesk incoming session with an unattended password from 203.0.113.77
  14:40     WebBrowserPassView.exe pushed to Documents\\ConnectWiseControl\\Files
  14:45     output.txt in the ScreenConnect Temp folder (fake PIN prompt)
"""

from __future__ import annotations

import os
import struct
from datetime import datetime
from pathlib import Path

from .hive_writer import Key, filetime, utc, write_hive
from .hosts import COLLECTED, SC_ID, USER, build_host
from .virtual_files import write_or_record

PF_TIMES = [utc("2026-03-04T14:02:30Z"), utc("2026-03-04T16:10:05Z"), utc("2026-03-05T08:15:40Z")]
WBPV_SHA1 = "1111111111111111111111111111111111111111"
RENAMED_SHA1 = "2222222222222222222222222222222222222222"
RELAY_IP = "203.0.113.77"               # the AnyDesk operator's public IP ("Logged in from")
ENDPOINT_IP = "192.0.2.10"              # this host's own public IP (AnyDesk "External address"): never a block target
SC_RELAY_IP = "198.51.100.23"           # ScreenConnect relay address cached in user.config (RFC 5737)

FILES = {   # path under the system root -> (modified time, content)
    f"Program Files (x86)\\ScreenConnect Client ({SC_ID})\\ScreenConnect.ClientService.exe":
        ("2026-03-04T14:02:09Z", b"RogueRMM test placeholder, not a program"),
    f"Program Files (x86)\\ScreenConnect Client ({SC_ID})\\system.config":
        ("2026-03-04T14:02:10Z", b'<configuration><ScreenConnect.SystemSettings><setting name="ClientLaunchParameters'
                                 b'Constraint" serializeAs="String"><value>?h=instance-k2m9p1-relay.screenconnect.com'
                                 b'&amp;p=443&amp;k=BgIAAACkAABSU0Ex</value></setting></ScreenConnect.SystemSettings>'
                                 b'</configuration>'),
    f"Program Files (x86)\\ScreenConnect Client ({SC_ID})\\app.config":
        ("2026-03-04T14:02:10Z", b'<configuration><ScreenConnect.ApplicationSettings>'
                                 b'<setting name="AccessShowSystemTrayIcon" serializeAs="String"><value>false</value>'
                                 b'</setting><setting name="AccessShowBalloonOnConnect" serializeAs="String"><value>'
                                 b'false</value></setting><setting name="AccessShowUnderControlBanner" serializeAs='
                                 b'"String"><value>true</value></setting></ScreenConnect.ApplicationSettings>'
                                 b'</configuration>'),
    f"ProgramData\\ScreenConnect Client ({SC_ID})\\user.config":
        ("2026-03-04T14:53:00Z", b'<configuration><userSettings><ScreenConnect.UserInterfaceSettings>'
                                 b'<setting name="HostToAddressMap" serializeAs="String"><value>instance-k2m9p1-relay.'
                                 b'screenconnect.com=' + SC_RELAY_IP.encode() + b'-638765442000000000</value></setting>'
                                 b'<setting name="SendFilesDirectory" serializeAs="String"><value>C:\\Users\\j.rivera'
                                 b'\\Documents\\Finance</value></setting></ScreenConnect.UserInterfaceSettings>'
                                 b'</userSettings></configuration>'),
    "Windows\\Temp\\ScreenConnect\\25.2.4.9229\\0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4drun.cmd":
        ("2026-03-04T14:06:12Z", b'whoami /all\r\nnet group "domain admins" /domain\r\nnltest /domain_trusts\r\n'),
    "Windows\\Temp\\ScreenConnect\\25.2.4.9229\\5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8brun.ps1":
        ("2026-03-04T14:09:40Z", b"Get-Process | Sort-Object CPU -Descending | Select-Object -First 20\r\n"),
    "ProgramData\\AnyDesk\\connection_trace.txt":
        ("2026-03-04T14:31:05Z", b"Incoming    2026-03-04, 14:31    Passwd    547911884    547911884\r\n"),
    "ProgramData\\AnyDesk\\ad_svc.trace":       # line layout as AnyDesk 9.8.5 writes it (lab round 1)
        ("2026-03-04T14:52:00Z",
         b"   info 2026-03-04 13:51:41.000       gsvc   4628   3528                   main - * Version 9.0.4 "
         b"(release/win_9.0.4 0000000)\r\n"
         b"   info 2026-03-04 13:51:43.101       gsvc   4628   3528    3      anynet.relay_conn - External address: "
         + ENDPOINT_IP.encode() + b":61043.\r\n"
         b"   info 2026-03-04 14:31:02.900       gsvc   4628   3528    3      anynet.any_socket - Accepting from "
         b"547911884.\r\n"
         b"   info 2026-03-04 14:31:03.220       gsvc   4628   3528    3      anynet.any_socket - Logged in from "
         + RELAY_IP.encode() + b":46798 on relay 5f2c1a9e.\r\n"
         b"   auth 2026-03-04 14:31:04.500       gsvc   4628   3528    3      app.session - 3: Authenticated with "
         b"correct passphrase of profile '_unattended_access'.\r\n"
         b"   info 2026-03-04 14:52:00.000       gsvc   4628   3528    3      app.session - Session closed by remote "
         b"side: desk_rt_ipc_error.\r\n"),
    f"Users\\{USER}\\Downloads\\AnyDesk.exe": ("2026-03-04T13:49:55Z", b"RogueRMM test placeholder, not a program"),
    f"Users\\{USER}\\Downloads\\support_tool.exe": ("2026-03-04T13:58:30Z", b"RogueRMM test placeholder, not a program"),
    f"Users\\{USER}\\Downloads\\invitation_cp.ClientSetup.msi": ("2026-03-04T14:01:30Z", b"fictional msi"),
    f"Users\\{USER}\\AppData\\Roaming\\rd\\rustdesk.exe": ("2026-03-04T14:01:50Z", b"RogueRMM test placeholder, not a program"),
    f"Users\\{USER}\\Documents\\ConnectWiseControl\\Files\\WebBrowserPassView.exe":
        ("2026-03-04T14:40:00Z", b"RogueRMM test placeholder, not a program"),
    "Windows\\Temp\\ScreenConnect\\25.2.4.9229\\Temp\\output.txt": ("2026-03-04T14:45:00Z", b"PIN: 0000\r\n"),
    f"Users\\{USER}\\Downloads\\setup.exe": ("2026-02-01T10:00:00Z", b"RogueRMM test placeholder (unrelated installer), not a program"),
}

TASK_XML = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Date>2026-03-04T09:01:55</Date><Author>CORP\\{USER}</Author></RegistrationInfo>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId></Principal></Principals>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions Context="Author"><Exec><Command>C:\\Users\\{USER}\\AppData\\Roaming\\rd\\rustdesk.exe</Command>
    <Arguments>--service</Arguments></Exec></Actions>
</Task>
"""


def _amcache() -> Key:
    root = Key("ROOT", COLLECTED)
    inv = root.key("Root\\InventoryApplicationFile")
    entries = [
        ("support_tool.exe|1a2b3c4d", f"c:\\users\\{USER}\\downloads\\support_tool.exe", "support_tool.exe",
         "AnyDesk.exe", "AnyDesk", "AnyDesk Software GmbH", RENAMED_SHA1, "2026-03-04T13:58:31Z"),
        ("webbrowserpassview.exe|5e6f7a8b",
         f"c:\\users\\{USER}\\documents\\connectwisecontrol\\files\\webbrowserpassview.exe", "WebBrowserPassView.exe",
         "WebBrowserPassView.exe", "WebBrowserPassView", "NirSoft", WBPV_SHA1, "2026-03-04T14:40:12Z"),
    ]
    for key, path, name, orig, product, publisher, sha1, when in entries:
        inv.key(key, utc(when)).sz("LowerCaseLongPath", path).sz("Name", name).sz("OriginalFileName", orig) \
            .sz("ProductName", product).sz("Publisher", publisher).sz("Version", "1.0.0.0") \
            .sz("FileId", "0000" + sha1).qword("Size", 4096)
    return root


def prefetch_v30(exe: str, full_path: str, runs: list[datetime], run_count: int) -> bytes:
    """An uncompressed Windows 10 (v30, 212-byte file information variant) prefetch file."""
    names = (full_path + "\0" + "\\VOLUME{01d0}\\WINDOWS\\SYSTEM32\\NTDLL.DLL\0").encode("utf-16le")
    names_off = 296
    head = bytearray(names_off)
    struct.pack_into("<I4sII", head, 0, 30, b"SCCA", 0x11, names_off + len(names))
    head[16:16 + 60] = exe.encode("utf-16le").ljust(60, b"\0")
    struct.pack_into("<IIIIIIIII", head, 84, 0x128, 0, names_off, 0, names_off, len(names), 0, 0, 0)
    times = sorted(runs, reverse=True) + [None] * (8 - len(runs))
    struct.pack_into("<8Q", head, 128, *[filetime(t) if t else 0 for t in times])
    struct.pack_into("<I", head, 200, run_count)
    return bytes(head) + names


def _write(path: Path, data: bytes, mtime: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    t = utc(mtime).timestamp()
    os.utime(path, (t, t))


def build_rich_host(dest: Path, layout: str = "kape") -> Path:
    sysroot = build_host(dest, layout=layout)
    for rel, (when, data) in FILES.items():
        write_or_record(sysroot, rel, data, utc(when))      # executables: in memory only (virtual_files.py)
    write_hive(_amcache(), sysroot / "Windows" / "AppCompat" / "Programs" / "Amcache.hve",
               "\\??\\C:\\Windows\\AppCompat\\Programs\\Amcache.hve", COLLECTED)
    pf = sysroot / "Windows" / "Prefetch" / "RUSTDESK.EXE-1A2B3C4D.pf"
    _write(pf, prefetch_v30("RUSTDESK.EXE", f"\\VOLUME{{01d0}}\\USERS\\{USER.upper()}\\APPDATA\\ROAMING\\RD\\RUSTDESK.EXE",
                            PF_TIMES, 3), "2026-03-05T08:15:41Z")
    task = sysroot / "Windows" / "System32" / "Tasks" / "Microsoft" / "Windows" / "UpdateCheck"
    _write(task, b"\xff\xfe" + TASK_XML.encode("utf-16le"), "2026-03-04T14:01:55Z")
    return sysroot
