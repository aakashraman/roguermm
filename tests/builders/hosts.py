"""Fictional test hosts written as real Windows artifacts. Nothing here comes from a real machine.

CTL-FIN-WS07 (domain corp.contoso.test, user j.rivera): a finance workstation where, on 2026-03-04,
  * a ScreenConnect client joined to a cloud instance (relay instance-k2m9p1-relay.screenconnect.com) was installed
    as a service and hidden from Programs and Features (SystemComponent=1);
  * AnyDesk is installed as a service (could be IT's, could be the attacker's: phase 1 decides with the allowlist);
  * a portable RustDesk starts from j.rivera's AppData through an HKCU Run value;
  * BAM shows AnyDesk run from Downloads and msiexec;
  * Security.evtx and System.evtx exist but are empty, Application.evtx is missing (coverage section).
Phase 0 only checks that all of this is parsed faithfully; phase 1 hunts on it.
"""

from __future__ import annotations

import struct
from pathlib import Path

from .hive_writer import Key, filetime, utc, write_empty_evtx, write_hive

HOST = "CTL-FIN-WS07"
DOMAIN = "corp.contoso.test"
USER = "j.rivera"
SID = "S-1-5-21-4444444444-5555555555-6666666666-1107"
SC_ID = "b4c1d2e3f4a5b6c7"
SC_SERVICE = f"ScreenConnect Client ({SC_ID})"
SC_RELAY = "instance-k2m9p1-relay.screenconnect.com"
SC_EXE = f"C:\\Program Files (x86)\\ScreenConnect Client ({SC_ID})\\ScreenConnect.ClientService.exe"
SC_IMAGEPATH = (f'"{SC_EXE}" "?e=Access&y=Guest&h={SC_RELAY}&p=443&s=0f6c2a9e-71d4-4c1b-9a3e-5d2f8b7c6a10'
                '&k=BgIAAACkAABSU0ExAAgAAAEAAQ&t=&c=Contoso&c=&c=&c=&c=&c=&c=&c="')
ANYDESK_IMAGEPATH = '"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe" --service'
RUSTDESK_RUN = f"C:\\Users\\{USER}\\AppData\\Roaming\\rd\\rustdesk.exe --tray"

OS_INSTALL = utc("2025-06-10T08:00:00Z")
SC_INSTALL = utc("2026-03-04T14:02:11Z")
ANYDESK_INSTALL = utc("2026-03-04T13:51:40Z")
ANYDESK_RUN = utc("2026-03-04T13:50:02Z")
MSIEXEC_RUN = utc("2026-03-04T14:02:02Z")
COLLECTED = utc("2026-03-05T09:30:00Z")


def _system() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Select").dword("Current", 1).dword("Default", 1).dword("Failed", 0).dword("LastKnownGood", 1)
    cs = root.key("ControlSet001")
    cs.key("Control\\ComputerName\\ComputerName").sz("ComputerName", HOST)
    cs.key("Control\\TimeZoneInformation").sz("TimeZoneKeyName", "Eastern Standard Time").dword("ActiveTimeBias", 300)
    cs.key("Services\\Tcpip\\Parameters").sz("Domain", DOMAIN).sz("Hostname", HOST)

    svc = cs.key("Services")
    svc.key(SC_SERVICE, SC_INSTALL).sz("ImagePath", SC_IMAGEPATH, expand=True).sz("DisplayName", SC_SERVICE) \
        .dword("Start", 2).dword("Type", 0x10).dword("ErrorControl", 1).sz("ObjectName", "LocalSystem")
    svc.key("AnyDesk", ANYDESK_INSTALL).sz("ImagePath", ANYDESK_IMAGEPATH, expand=True) \
        .sz("DisplayName", "AnyDesk Service").dword("Start", 2).dword("Type", 0x10).sz("ObjectName", "LocalSystem")
    svc.key("Dnscache", OS_INSTALL).sz("ImagePath", "%SystemRoot%\\system32\\svchost.exe -k NetworkService -p",
                                       expand=True).sz("DisplayName", "@%SystemRoot%\\System32\\dnsapi.dll,-101") \
        .dword("Start", 2).dword("Type", 0x20).sz("ObjectName", "NT AUTHORITY\\NetworkService")
    svc.key("disk", OS_INSTALL).sz("ImagePath", "System32\\drivers\\disk.sys", expand=True).dword("Start", 0) \
        .dword("Type", 1)
    # ScreenConnect keeps running in Safe Mode with Networking; Windows' own entries sit next to it
    cs.key(f"Control\\SafeBoot\\Network\\{SC_SERVICE}", SC_INSTALL).sz("", "Service")
    cs.key("Control\\SafeBoot\\Network\\Dnscache", OS_INSTALL).sz("", "Service")
    cs.key("Control\\SafeBoot\\Minimal\\disk", OS_INSTALL).sz("", "Driver")
    cs.key("Control\\Lsa", OS_INSTALL).multi_sz("Authentication Packages", ["msv1_0"])

    bam = cs.key(f"Services\\bam\\State\\UserSettings\\{SID}", MSIEXEC_RUN)
    bam.dword("Version", 1).dword("SequenceNumber", 12)
    for exe, when in ((f"\\Device\\HarddiskVolume3\\Users\\{USER}\\Downloads\\AnyDesk.exe", ANYDESK_RUN),
                      ("\\Device\\HarddiskVolume3\\Windows\\System32\\msiexec.exe", MSIEXEC_RUN)):
        bam.binary(exe, struct.pack("<Q", filetime(when)) + bytes(16))
    return root


def _software() -> Key:
    root = Key("ROOT", COLLECTED)
    cv = root.key("Microsoft\\Windows NT\\CurrentVersion")
    cv.sz("ProductName", "Windows 10 Pro").sz("CurrentBuild", "22631").dword("UBR", 4890).sz("DisplayVersion", "23H2")
    cv.qword("InstallTime", filetime(OS_INSTALL)).dword("InstallDate", int(OS_INSTALL.timestamp()))
    cv.key(f"ProfileList\\{SID}").sz("ProfileImagePath", f"C:\\Users\\{USER}", expand=True)
    cv.key("ProfileList\\S-1-5-18").sz("ProfileImagePath", "%systemroot%\\system32\\config\\systemprofile", expand=True)

    wow = root.key("WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall")
    wow.key("{6A1C1B7E-9F3D-4B21-8E55-3C0F1D2A7B90}", SC_INSTALL).sz("DisplayName", SC_SERVICE) \
        .sz("DisplayVersion", "25.2.4.9229").sz("Publisher", "ScreenConnect Software").sz("InstallDate", "20260304") \
        .sz("UninstallString", "MsiExec.exe /X{6A1C1B7E-9F3D-4B21-8E55-3C0F1D2A7B90}").dword("SystemComponent", 1)
    wow.key("AnyDesk", ANYDESK_INSTALL).sz("DisplayName", "AnyDesk").sz("DisplayVersion", "ad 9.0.4") \
        .sz("Publisher", "AnyDesk Software GmbH").sz("InstallLocation", "C:\\Program Files (x86)\\AnyDesk") \
        .sz("UninstallString", '"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe" --uninstall')
    root.key("Microsoft\\Windows\\CurrentVersion\\Uninstall\\7-Zip", OS_INSTALL).sz("DisplayName", "7-Zip 24.08 (x64)") \
        .sz("Publisher", "Igor Pavlov").sz("InstallLocation", "C:\\Program Files\\7-Zip\\")
    root.key("Microsoft\\Windows\\CurrentVersion\\Run", OS_INSTALL) \
        .sz("SecurityHealth", "%windir%\\system32\\SecurityHealthSystray.exe", expand=True)
    cp = root.key("Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers")
    cp.key("{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}", OS_INSTALL).sz("", "PasswordProvider")
    # ScreenConnect's credential provider CLSID under a misleading name (LOLRMM: renamed providers are suspicious)
    cp.key("{6FF59A85-BC37-4CD4-C175-070CC4814204}", SC_INSTALL).sz("", "SC FeedbackTool Credential Provider")
    return root


def _ntuser() -> Key:
    root = Key("ROOT", COLLECTED)
    root.key("Software\\Microsoft\\Windows\\CurrentVersion\\Run", SC_INSTALL).sz("Support", RUSTDESK_RUN)
    return root


def build_host(dest: Path, *, layout: str = "kape") -> Path:
    """Write CTL-FIN-WS07 under dest. layout: 'kape' (dest/C/Windows...), 'image' (dest/Windows...) or
    'velociraptor' (dest/uploads/auto/C%3A/Windows...). Returns the system root."""
    dest = Path(dest)
    sysroot = {"kape": dest / "C", "image": dest,
               "velociraptor": dest / "uploads" / "auto" / "C%3A"}[layout]
    cfg = sysroot / "Windows" / "System32" / "config"
    write_hive(_system(), cfg / "SYSTEM", "\\SystemRoot\\System32\\Config\\SYSTEM", COLLECTED)
    write_hive(_software(), cfg / "SOFTWARE", "\\SystemRoot\\System32\\Config\\SOFTWARE", COLLECTED)
    write_hive(_ntuser(), sysroot / "Users" / USER / "NTUSER.DAT", f"\\??\\C:\\Users\\{USER}\\ntuser.dat", COLLECTED)
    logs = sysroot / "Windows" / "System32" / "winevt" / "Logs"
    write_empty_evtx(logs / "Security.evtx")
    write_empty_evtx(logs / "System.evtx")
    return sysroot
