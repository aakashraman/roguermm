"""LAB-WS03: a fictional host whose RustDesk files copy the exact formats RustDesk 1.5.3 wrote in lab round 3
(docs/LAB-VALIDATION.md, 2026-12-06). Every value is invented: documentation IPs (RFC 5737) for public addresses, a
private range for the LAN, a fake encrypted password.

  log\\server   "#N Connection opened from <ip>:<port>." / "#N Connection closed: <why>", "Handle intranet from <ip>"
               (the operator is behind this endpoint's own public IP), "create_relay requested from <ip>, relay_server"
  log\\cm       "new write File: <path>" (into the endpoint) / "new read File: <path>" (out of it)
  RustDesk2.toml  rendezvous_server, [options] direct-server = 'Y', direct-access-port, verification-method
  RustDesk.toml   enc_id '00...', password '01...' (encrypted), salt
  Program Files\\RustDesk\\usbmmidd_v2  stamped by the installer with the vendor's 2021 time (created == modified)
  4688          RustDesk ending its own helper (cmd /c taskkill /IM RuntimeBroker_rustdesk.exe), and one real cmd
  Amcache       the versioned download rustdesk-1.5.3-x86_64.exe, and a renamed copy svchelper.exe

Story (UTC, 2026-04-04):
  08:41:26  rustdesk-1.5.3-x86_64.exe downloaded and run portable; 08:44 installed as a service
  09:08:47  session #11 from 192.168.60.23 on the LAN (came through the rendezvous server behind 192.0.2.10, this
            endpoint's own public IP) until 09:37:52; 09:11:26 session #12, same address, until 09:37:20
  09:13:15  whoami.exe runs; 09:18:13 linpeas.sh and 09:19:26 Desktop\\linpeas.sh sent in;
            09:36:07 Desktop\\Admin Command Prompt.lnk pulled out
  09:50:00  session #13 relayed for 203.0.113.77, an outside address, until 09:52:00
  09:52:10  the responder's collection starts (reg.exe): 10 s after the last session, not linked to it
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .hive_writer import Key, utc, write_empty_evtx, write_hive
from .virtual_files import record, write_or_record

HOST = "LAB-WS03"
USER = "lab.user"
OWN_PUBLIC_IP, OPERATOR_IP, OUTSIDE_IP, ENDPOINT_IP = "192.0.2.10", "192.168.60.23", "203.0.113.77", "192.168.60.10"
FAKE_PW = "01ZmFrZUVuY3J5cHRlZFBhc3N3b3JkRm9yVGVzdHM="        # must never reach any output
DOWNLOADED = datetime(2026, 4, 4, 8, 41, 26, 604086, tzinfo=timezone.utc)
VENDOR_STAMP = utc("2021-09-09T08:08:38Z")
COLLECTED = utc("2026-04-04T09:55:00Z")
RD_SVC = "Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk"
RD_USR = f"Users\\{USER}\\AppData\\Roaming\\RustDesk"


def _log(rows: list[tuple[str, str, str]]) -> bytes:
    return "".join(f"[2026-04-04 {t} +00:00] {lvl} [{src}] {msg}\r\n" for t, lvl, msg, src in
                   [(r[0], r[1], r[2], "src\\server\\connection.rs:1507") for r in rows]).encode()


SERVER_LOG = _log([
    ("09:08:46.564018", "DEBUG", f"Handle intranet from {OWN_PUBLIC_IP}:55190"),
    ("09:08:46.666325", "INFO", f"Server listening on: {ENDPOINT_IP}:53499"),
    ("09:08:46.780779", "INFO", f"create_relay requested from {OWN_PUBLIC_IP}:55189, relay_server: "
                                "ovh-east2.rustdesk.com, uuid: 00000000-0000-0000-0000-000000000001, secure: true"),
    ("09:08:47.808468", "DEBUG", f"#11 Connection opened from {OPERATOR_IP}:41795."),
    ("09:08:48.205149", "INFO", "Connection secured"),
    ("09:11:26.306613", "DEBUG", f"Handle intranet from {OWN_PUBLIC_IP}:57922"),
    ("09:11:26.524602", "DEBUG", f"#12 Connection opened from {OPERATOR_IP}:43811."),
    ("09:37:20.638846", "INFO", "#12 Connection closed: Peer close"),
    ("09:37:52.808041", "INFO", "#11 Connection closed: An existing connection was forcibly closed by the remote host. "
                                "(os error 10054)"),
    ("09:49:59.100000", "INFO", f"create_relay requested from {OUTSIDE_IP}:40001, relay_server: ovh-east2.rustdesk.com, "
                                "uuid: 00000000-0000-0000-0000-000000000002, secure: true"),
    ("09:50:00.000000", "DEBUG", f"#13 Connection opened from {OUTSIDE_IP}:40002."),
    ("09:52:00.000000", "INFO", "#13 Connection closed: Peer close"),
])

CM_LOG = (
    "[2026-04-04 09:08:48.151353 +00:00] DEBUG [src\\ui_cm_interface.rs:862] Got new connection\r\n"
    f"[2026-04-04 09:18:13.475481 +00:00] INFO [libs\\base\\src\\fs.rs:624] new write File: C:\\Users\\{USER}\\linpeas.sh\r\n"
    f"[2026-04-04 09:19:26.184261 +00:00] INFO [libs\\base\\src\\fs.rs:624] new write File: C:\\Users\\{USER}\\Desktop\\"
    "linpeas.sh\r\n"
    f"[2026-04-04 09:36:07.465147 +00:00] INFO [libs\\base\\src\\fs.rs:660] new read File: C:\\Users\\{USER}\\Desktop\\"
    "Admin Command Prompt.lnk\r\n"
    "[2026-04-04 09:36:07.469919 +00:00] INFO [libs\\base\\src\\fs.rs:1157] id: 3, file_confirmed: true\r\n").encode()

RUSTDESK2 = ("rendezvous_server = 'rs-ny.rustdesk.com:21116'\nnat_type = 2\nserial = 0\nunlock_pin = ''\n\n[options]\n"
             "direct-access-port = '21118'\ndirect-server = 'Y'\nverification-method = 'use-permanent-password'\n"
             f"local-ip-addr = '{ENDPOINT_IP}'\n").encode()
RUSTDESK = f"enc_id = '00ZmFrZUlk'\npassword = '{FAKE_PW}'\nsalt = 'abcdefabcdefabcdefabcdefabcdefab'\n".encode()

FILES = {
    f"{RD_SVC}\\config\\RustDesk2.toml": ("2026-04-04T08:48:31Z", RUSTDESK2),
    f"{RD_SVC}\\config\\RustDesk.toml": ("2026-04-04T08:48:31Z", RUSTDESK),
    f"{RD_SVC}\\log\\server\\RustDesk_rCURRENT.log": ("2026-04-04T09:52:00Z", SERVER_LOG),
    f"{RD_USR}\\log\\cm\\RustDesk_rCURRENT.log": ("2026-04-04T09:37:53Z", CM_LOG),
}


def _proc(n, ts, exe, cmd, parent):
    from roguermm.model import EventRecord, SourceRef
    return EventRecord(channel="Security", provider="Microsoft-Windows-Security-Auditing", event_id=4688,
                       ts=datetime.fromisoformat(ts).replace(tzinfo=timezone.utc), computer=HOST, record_id=n,
                       source=SourceRef("C\\Windows\\System32\\winevt\\Logs\\Security.evtx", f"record {n}"),
                       data={"NewProcessName": exe, "CommandLine": cmd, "SubjectUserName": USER,
                             "ParentProcessName": parent})


def process_events() -> list:
    rd = "C:\\Program Files\\RustDesk\\RustDesk.exe"
    cmd = "C:\\Windows\\System32\\cmd.exe"
    return [_proc(701, "2026-04-04T08:44:11", cmd, '"cmd" /c "taskkill /F /IM RuntimeBroker_rustdesk.exe"', rd),
            _proc(702, "2026-04-04T09:12:40", cmd, '"cmd.exe" /c whoami /all', rd)]       # a real operator shell


def amcache() -> list:
    from roguermm.model import AmcacheEntry, SourceRef

    def a(path, name, n):
        return AmcacheEntry(path=path, name=name, original_name="rustdesk.exe", product="RustDesk",
                            publisher="Purslane Ltd", version="1.5.3", sha1="0" * 40, size=25_000_000,
                            link_date=None, last_write=DOWNLOADED.replace(second=29),
                            source=SourceRef("C\\Windows\\AppCompat\\Programs\\Amcache.hve", f"entry {n}"))
    return [a(f"c:\\users\\{USER}\\downloads\\rustdesk-1.5.3-x86_64.exe", "rustdesk-1.5.3-x86_64.exe", 1),
            a("c:\\programdata\\svchelper\\svchelper.exe", "svchelper.exe", 2)]


def prefetch() -> list:
    from roguermm.model import PrefetchEntry, SourceRef

    def pf(exe, run, count):
        return PrefetchEntry(exe=exe, path=f"\\VOLUME{{01}}\\WINDOWS\\SYSTEM32\\{exe}", run_count=count,
                             last_runs=[datetime.fromisoformat(run).replace(tzinfo=timezone.utc)], files_loaded=10,
                             source=SourceRef(f"C\\Windows\\Prefetch\\{exe}-0000BBBB.pf"))
    return [pf("WHOAMI.EXE", "2026-04-04T09:13:15", 1), pf("REG.EXE", "2026-04-04T09:52:10", 5)]


def _system() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Select").dword("Current", 1)
    cs = root.key("ControlSet001")
    cs.key("Control\\ComputerName\\ComputerName").sz("ComputerName", HOST)
    cs.key("Services\\RustDesk", utc("2026-04-04T08:44:10Z")) \
        .sz("ImagePath", '"C:\\Program Files\\RustDesk\\rustdesk.exe" --service', expand=True) \
        .sz("DisplayName", "RustDesk Service").dword("Start", 2).dword("Type", 0x10).sz("ObjectName", "LocalSystem")
    return root


def build_rustdesk_lab_host(dest: Path) -> Path:
    sysroot = Path(dest) / "C"
    cfg = sysroot / "Windows" / "System32" / "config"
    write_hive(_system(), cfg / "SYSTEM", "SYSTEM", COLLECTED)
    root = Key("ROOT", COLLECTED)
    root.key("Microsoft\\Windows NT\\CurrentVersion").sz("ProductName", "Windows 10 Enterprise").sz("CurrentBuild",
                                                                                                    "19045")
    write_hive(root, cfg / "SOFTWARE", "SOFTWARE", COLLECTED)
    write_empty_evtx(sysroot / "Windows" / "System32" / "winevt" / "Logs" / "System.evtx")
    for rel, (when, data) in FILES.items():
        write_or_record(sysroot, rel, data, utc(when))
    # in memory only (virtual_files.py): the installed program, the download, and an installer-stamped driver
    record(sysroot, "Program Files\\RustDesk\\rustdesk.exe", utc("2026-04-04T08:44:05.250000Z"), 25_000_000,
           created=utc("2026-04-04T08:44:05.125000Z"))
    record(sysroot, f"Users\\{USER}\\Downloads\\rustdesk-1.5.3-x86_64.exe", DOWNLOADED, 25_000_000)
    record(sysroot, "Program Files\\RustDesk\\usbmmidd_v2\\x64\\usbmmIdd.dll", VENDOR_STAMP, 40_000)
    return sysroot
