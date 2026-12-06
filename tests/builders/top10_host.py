"""FIN-WS11: a fictional workstation with SimpleHelp, a NetSupport RAT kit, RustDesk on a self-hosted server, a renamed
MeshAgent and Action1 (phase 4 parsers). Nothing comes from a real machine; IPs are RFC 5737 documentation addresses
and host names use the reserved .example / .test domains.

Story (UTC, 2026-03-07):
  08:30  NetSupport RAT kit dropped in k.lee's AppData\\Roaming\\WinStore (client32.ini gateway gw.example.org:443,
         silent client), started at logon by an HKCU Run value
  09:00  Action1 agent (organisation 7f1c2a3b-0d4e-4f5a-8b6c-1d2e3f4a5b6c) deploys a script that runs msiexec on
         invitation.ClientSetup.msi
  09:40  SimpleHelp agent registered to 192.0.2.25:80; a three-letter aaa.exe appears in ProgramData
  10:15  RustDesk service on a self-hosted server 203.0.113.120 (ports 21116 / 21117), permanent password set
  11:00  MeshAgent installed as service "WinUpdateSvc" from C:\\ProgramData\\WinUpdate (winupdate.msh ->
         wss://mesh.example.test:4443/agent.ashx)
"""

from __future__ import annotations

from pathlib import Path

from .hive_writer import Key, utc, write_empty_evtx, write_hive
from .virtual_files import write_or_record

HOST = "FIN-WS11"
USER = "k.lee"
SID = "S-1-5-21-7777777777-8888888888-9999999999-1201"
NS_KIT = f"Users\\{USER}\\AppData\\Roaming\\WinStore"
ACTION1_ORG = "7f1c2a3b-0d4e-4f5a-8b6c-1d2e3f4a5b6c"
SH_SERVER = "192.0.2.25"
RD_SERVER = "203.0.113.120"
MESH_SERVER = "mesh.example.test"
NS_GATEWAY = "gw.example.org"
COLLECTED = utc("2026-03-08T08:00:00Z")

SERVICES = {   # name -> (ImagePath, install time)
    "A1Agent": ('"C:\\Windows\\Action1\\action1_agent.exe" service', "2026-03-07T09:00:00Z"),
    "Remote Access Service": ('"C:\\ProgramData\\JWrapper-Remote Access\\JWrapper-Remote Access-00001\\'
                              'simpleservice.exe"', "2026-03-07T09:40:00Z"),
    "RustDesk": ('"C:\\Program Files\\RustDesk\\rustdesk.exe" --service', "2026-03-07T10:15:00Z"),
    "WinUpdateSvc": ('"C:\\ProgramData\\WinUpdate\\winupdate.exe"', "2026-03-07T11:00:00Z"),
}

FILES = {   # executables are recorded in memory, never written (virtual_files.py)
    "ProgramData\\aaa.exe": ("2026-03-07T09:52:00Z", b"RogueRMM test placeholder, not a program"),
    f"{NS_KIT}\\client32.exe": ("2026-03-07T08:30:00Z", b"RogueRMM test placeholder, not a program"),
    f"{NS_KIT}\\client32.ini": ("2026-03-07T08:30:00Z",
                                f"0xA1B2C3D4\r\n[Client]\r\nSysTray=0\r\nShowUIOnConnect=0\r\nsilent=1\r\n"
                                f"[HTTP]\r\nGatewayAddress={NS_GATEWAY}:443\r\nSecondaryGateway=\r\n"
                                "GSK=FK;OBDFAEDFIA@DHE;F\r\nPort=443\r\n".encode()),
    f"{NS_KIT}\\NSM.LIC": ("2026-03-07T08:30:00Z", b"[[Enforce]]\r\n[_License]\r\nlicensee=EXAMPLE-LICENSEE\r\n"
                                                   b"serial_no=NSM000000001\r\n"),
    f"{NS_KIT}\\PCICL32.DLL": ("2026-03-07T08:30:00Z", b"RogueRMM test placeholder, not a program"),
    "Windows\\Action1\\action1_agent.exe": ("2026-03-07T09:00:00Z", b"RogueRMM test placeholder, not a program"),
    "Windows\\Action1\\scripts\\deploy_42.ps1": ("2026-03-07T09:02:00Z",
                                                 b'Start-Process msiexec.exe -ArgumentList "/i '
                                                 b'C:\\Windows\\Action1\\scripts\\invitation.ClientSetup.msi /qn"\r\n'),
    "Windows\\Action1\\logs\\action1_log_2026-03-07.log": (
        "2026-03-07T09:03:00Z",
        f"2026-03-07 09:01:58 Agent started customer_id: {ACTION1_ORG}\r\n"
        "2026-03-07 09:02:11 Deploying package invitation.ClientSetup.msi (job 42)\r\n".encode()),
    "ProgramData\\JWrapper-Remote Access\\JWAppsSharedConfig\\serviceconfig.xml": (
        "2026-03-07T09:40:05Z", f"<ServiceConfig><ConnectTo>{SH_SERVER}:80</ConnectTo></ServiceConfig>".encode()),
    "ProgramData\\JWrapper-Remote Access\\JWrapper-Remote Access-00001\\simpleservice.exe": ("2026-03-07T09:40:00Z",
                                                                                          b"RogueRMM test placeholder, not a program"),
    "Program Files\\RustDesk\\rustdesk.exe": ("2026-03-07T10:15:00Z", b"RogueRMM test placeholder, not a program"),
    "Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk\\config\\RustDesk2.toml": (
        "2026-03-07T10:15:30Z",
        f"rendezvous_server = '{RD_SERVER}:21116'\nnat_type = 1\n\n[options]\ncustom-rendezvous-server = "
        f"'{RD_SERVER}:21116'\nrelay-server = '{RD_SERVER}:21117'\nkey = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789=='\n"
        .encode()),
    "Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk\\config\\RustDesk.toml": (
        "2026-03-07T10:15:30Z", b"id = '123456789'\npassword = '00wHhHgHgHgHg'\nsalt = 'x7y8z9'\n"),
    f"Users\\{USER}\\AppData\\Roaming\\RustDesk\\config\\peers\\987654321.toml": ("2026-03-07T10:40:00Z",
                                                                                  b"password = []\n"),
    "ProgramData\\WinUpdate\\winupdate.exe": ("2026-03-07T11:00:00Z", b"RogueRMM test placeholder, not a program"),
    "ProgramData\\WinUpdate\\winupdate.msh": (
        "2026-03-07T11:00:00Z",
        f"MeshName=Office\r\nMeshType=2\r\nMeshID=0xA1B2C3D4E5F60718293A4B5C6D7E8F90\r\nServerID=1A2B3C4D5E6F7A8B\r\n"
        f"MeshServer=wss://{MESH_SERVER}:4443/agent.ashx\r\n".encode()),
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
    root.key("Microsoft\\Windows NT\\CurrentVersion").sz("ProductName", "Windows 10 Pro").sz("CurrentBuild", "19045")
    root.key(f"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{SID}").sz("ProfileImagePath", f"C:\\Users\\{USER}")
    root.key("Action1\\Agent", utc("2026-03-07T09:00:01Z")).sz("CustomerId", ACTION1_ORG)
    return root


def _ntuser() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Software\\Microsoft\\Windows\\CurrentVersion\\Run", utc("2026-03-07T08:30:05Z")) \
        .sz("WinStore", f"C:\\{NS_KIT}\\client32.exe")
    return root


def build_top10_host(dest: Path) -> Path:
    sysroot = Path(dest) / "C"
    cfg = sysroot / "Windows" / "System32" / "config"
    write_hive(_system(), cfg / "SYSTEM", "SYSTEM", COLLECTED)
    write_hive(_software(), cfg / "SOFTWARE", "SOFTWARE", COLLECTED)
    write_hive(_ntuser(), sysroot / "Users" / USER / "NTUSER.DAT", "NTUSER.DAT", COLLECTED)
    write_empty_evtx(sysroot / "Windows" / "System32" / "winevt" / "Logs" / "System.evtx")
    for rel, (when, data) in FILES.items():
        write_or_record(sysroot, rel, data, utc(when))      # executables: in memory only (virtual_files.py)
    return sysroot
