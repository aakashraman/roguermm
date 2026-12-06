"""LAB-WS02: a fictional host whose TeamViewer files copy the exact formats TeamViewer 15.84.6 wrote in lab round 2
(docs/LAB-VALIDATION.md, 2026-12-06). Every value is invented: IDs, the operator name, documentation IPs (RFC 5737)
for TeamViewer's servers, a private range for the LAN.

  TeamViewer15_Logfile.log  15.x transfer lines (Receiving file / LogReceiveFileFinished, Send file n (name) /
                            LogSendFileFinished), TeamViewer's routers and keepalive servers on 5938, the operator's
                            own address in "UDPv4: punch received a=", this endpoint's IP in the header.
  TeamViewer.exe            modified at the vendor's build time (four days before), created at the install.
  Prefetch                  whoami.exe ran inside the session; svchost too (background), cmd before it, ipconfig after.

Story (UTC, 2026-04-03):
  08:40:00  TeamViewer 15.84.6 installed as a service (files built 2026-03-30 09:14)
  09:11:43  session from ID 555666777 ("Lab Operator") until 09:15:25, direct from 192.168.50.23 on the LAN
  09:13:15  whoami.exe runs; 09:14:23 access_enum.txt sent in; 09:15:07 secret2.txt pulled out;
            tools.7z sent in, started, never finished
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .hive_writer import Key, utc, write_empty_evtx, write_hive
from .virtual_files import record, write_or_record

HOST = "LAB-WS02"
USER = "lab.user"
REMOTE_ID, LOCAL_ID, OPERATOR = "555666777", "888777666", "Lab Operator"
OPERATOR_IP, OWN_IP = "192.168.50.23", "192.168.50.10"
SERVERS = ["198.51.100.73", "198.51.100.135", "203.0.113.145"]
BUILT, INSTALLED = utc("2026-03-30T09:14:27Z"), utc("2026-04-03T08:40:00Z")
COLLECTED = utc("2026-04-03T09:30:00Z")
TV = "Program Files\\TeamViewer"


def _log(rows: list[tuple[str, str, str]]) -> bytes:
    return "".join(f"2026/04/03 {t}  {pid}       4688 {lvl}   {msg}\r\n" for t, pid, lvl, msg in
                   [(r[0], "3632" if r[1] == "S0" else "324", r[1], r[2]) for r in rows]).encode()


LOG = (b"Start:              2026/04/03 08:40:01.000 (UTC+0:00)\r\nVersion:            15.84.6 (64-bit)\r\n"
       + f"IP:                 {OWN_IP}\r\n".encode() + _log([
           ("08:41:41.910", "S0", f"TcpConnectorv4[1]::ConnectEndpoint(): Connecting to endpoint {SERVERS[0]}:5938"),
           ("08:41:41.971", "S0", "KeepAliveSession::KeepAliveChannelInitialized(): KeepAlive-Connection initialized "
                                  f"with ID 0 (IP: {SERVERS[0]}), SendQueue 0 (0 Bytes), SendIndex 0"),
           ("08:41:43.791", "S0", f"CKeepAliveClientClient::OnKeepAliveSucceeded(): Protocol 8 proxy -- IP {SERVERS[0]}"),
           ("08:46:34.356", "S0", f"TcpConnectorv4[5]::ConnectEndpoint(): Connecting to endpoint {SERVERS[1]}:5938"),
           ("09:11:43.552", "S0", "Net: RoutingSessions: New session, SLID=2. Router: ID=1022495690, "
                                  f'IP-address="{SERVERS[2]}".'),
           ("09:11:43.630", "S0", f"TcpConnectorv4[11]::ConnectEndpoint(): Connecting to endpoint {SERVERS[2]}:5938"),
           ("09:12:21.562", "S0", f"UDPv4: punch received a={OPERATOR_IP}:58948: (*)"),
           ("09:12:32.176", "S0", f"TraceRoute to {OPERATOR_IP}:"),
           ("09:13:37.760", "G1", "DataTransceiver: DataTransceiver => DataTransceiverInstanceClassicalFileTransferBase"
                                  f"::LogSummary: From: {LOCAL_ID}"),
           ("09:14:23.975", "G1", "DataTransceiver: CFT_Operation_Incoming => CopyFilesOperationIncoming::"
                                  'HandleIncomingTransferNewFile: Receiving file "C:\\lab-data\\access_enum.txt"'),
           ("09:14:23.997", "G1", "tvclassicalfiletransfer::ClassicalFileTransferStatusHandler::LogWriteFileStarted: "
                                  'filePath: "C:\\lab-data\\access_enum.txt", transferType: 2'),
           ("09:14:24.020", "G1", "tvclassicalfiletransfer::ClassicalFileTransferStatusHandler::"
                                  'LogReceiveFileFinished: sourcePath: "access_enum.txt", targetPath: '
                                  '"C:\\lab-data\\access_enum.txt", transferType: 2'),
           ("09:14:40.100", "G1", "DataTransceiver: CFT_Operation_Incoming => CopyFilesOperationIncoming::"
                                  'HandleIncomingTransferNewFile: Receiving file "C:\\lab-data\\tools.7z"'),
           ("09:15:07.898", "G1", "DataTransceiver: Core_OutgoingTransfer => SendFilesToParticipant::Send: "
                                  "Send file 0 (secret2.txt)"),
           ("09:15:07.905", "G1", "tvclassicalfiletransfer::ClassicalFileTransferStatusHandler::LogSendFileFinished: "
                                  'sourcePath: "C:\\lab-data\\secret2.txt", transferType: 3'),
           ("09:15:25.201", "G1", "tvbasesession::BaseSessionEndpoint::SetSessionTerminateReason: Session terminated. "
                                  "Reason: 6"),
       ]))

INCOMING = (f"{REMOTE_ID}\t{OPERATOR}\t03-04-2026 09:11:43\t03-04-2026 09:15:25\t{USER}\tRemoteControl\t"
            "{00000000-1111-2222-3333-444455556666}\t\r\n").encode()

FILES = {
    f"{TV}\\Connections_incoming.txt": ("2026-04-03T09:15:25Z", INCOMING),
    f"{TV}\\TeamViewer15_Logfile.log": ("2026-04-03T09:15:26Z", LOG),
}


def prefetch() -> list:
    """Prefetch entries as the parser makes them: whoami inside the session, the rest background or outside it."""
    from roguermm.model import PrefetchEntry, SourceRef

    def pf(exe, runs, count):
        return PrefetchEntry(exe=exe, path=f"\\VOLUME{{01}}\\WINDOWS\\SYSTEM32\\{exe}", run_count=count,
                             last_runs=[datetime.fromisoformat(r).replace(tzinfo=timezone.utc) for r in runs],
                             files_loaded=10, source=SourceRef(f"C\\Windows\\Prefetch\\{exe}-0000AAAA.pf"))
    return [pf("WHOAMI.EXE", ["2026-04-03T09:13:15"], 1),
            pf("SVCHOST.EXE", ["2026-04-03T09:12:17"], 44),               # background: never linked
            pf("CMD.EXE", ["2026-04-03T08:00:05"], 12),                   # before the session
            pf("IPCONFIG.EXE", ["2026-04-03T09:20:00"], 3)]               # after the session (and its slack)


def _system() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Select").dword("Current", 1)
    cs = root.key("ControlSet001")
    cs.key("Control\\ComputerName\\ComputerName").sz("ComputerName", HOST)
    cs.key("Services\\TeamViewer", utc("2026-04-03T08:40:05Z")) \
        .sz("ImagePath", f'"C:\\{TV}\\TeamViewer_Service.exe"', expand=True) \
        .sz("DisplayName", "TeamViewer").dword("Start", 2).dword("Type", 0x10).sz("ObjectName", "LocalSystem")
    return root


def _software() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Microsoft\\Windows NT\\CurrentVersion").sz("ProductName", "Windows 10 Enterprise").sz("CurrentBuild",
                                                                                                    "19045")
    root.key("TeamViewer", INSTALLED).dword("ClientID", int(LOCAL_ID)).sz("Version", "15.84.6")
    return root


def build_teamviewer_lab_host(dest: Path) -> Path:
    sysroot = Path(dest) / "C"
    cfg = sysroot / "Windows" / "System32" / "config"
    write_hive(_system(), cfg / "SYSTEM", "SYSTEM", COLLECTED)
    write_hive(_software(), cfg / "SOFTWARE", "SOFTWARE", COLLECTED)
    write_empty_evtx(sysroot / "Windows" / "System32" / "winevt" / "Logs" / "System.evtx")
    for rel, (when, data) in FILES.items():
        write_or_record(sysroot, rel, data, utc(when))
    for exe in ("TeamViewer.exe", "TeamViewer_Service.exe"):          # in memory only (virtual_files.py)
        record(sysroot, f"{TV}\\{exe}", BUILT, 1024, created=INSTALLED)
    return sysroot
