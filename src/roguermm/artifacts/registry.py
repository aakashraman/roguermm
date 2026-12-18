"""Generic registry artifacts every RMM analysis needs (any tool, any depth).

SOFTWARE   OS version, ProfileList (SID -> user), Uninstall (64- and 32-bit views), HKLM Run / RunOnce
SYSTEM     ComputerName, TimeZone, every Service (ImagePath = the RMM's command line), BAM (last run per user)
NTUSER     per-user Uninstall (portable or per-user installs), HKCU Run / RunOnce

Tool-specific keys (TeamViewer ClientID, Atera AlphaAgent, Splashtop ClientInfo...) are read by the tool parsers
in later phases through the same helpers.
"""

from __future__ import annotations

import atexit
import logging
import os
import tempfile

from regipy.registry import NKRecord, RegistryHive, VKRecord

from ..model import BamEntry, Evidence, RunEntry, ServiceEntry, SourceRef, UninstallEntry
from ..util import as_bytes, as_int, clean_reg_string, exe_from_command, filetime_to_dt, to_utc, unix_to_dt

log = logging.getLogger(__name__)

HEX_TYPES = {"REG_BINARY", "REG_NONE", "REG_RESOURCE_LIST", "REG_RESOURCE_REQUIREMENTS_LIST",
             "REG_FULL_RESOURCE_DESCRIPTOR"}
UNINSTALL_VIEWS = (("Microsoft\\Windows\\CurrentVersion\\Uninstall", "HKLM"),
                   ("WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "HKLM (WOW64)"))
RUN_VIEWS = (("Microsoft\\Windows\\CurrentVersion", "HKLM"),
             ("WOW6432Node\\Microsoft\\Windows\\CurrentVersion", "HKLM (WOW64)"))

# --------------------------------------------------------------------------- regipy fix: resident values
# A value of 4 bytes or less is stored inside the vk record (data_size has bit 31 set, data_offset holds the bytes).
# regipy 6.5's NKRecord.read_value still calls stream.read(data_size), i.e. read(0x8000000N): a copy of the whole
# rest of the hive for every DWORD. On a real 100 MB SOFTWARE hive that cost 95 s of a 134 s run. The values
# themselves were right (iter_values reads resident data from data_offset), so returning the resident bytes here
# changes speed, not results. Remove when regipy fixes read_value.
_RESIDENT = 0x80000000
_regipy_read_value = NKRecord.read_value


def _read_value_resident_aware(vk, stream):
    if vk.data_size >= _RESIDENT:
        size = min(vk.data_size - _RESIDENT, 4)
        return VKRecord(value_type=vk.data_type, value_type_str=str(vk.data_type),
                        value=int(vk.data_offset).to_bytes(4, "little")[:size], size=vk.data_size)
    return _regipy_read_value(vk, stream)


NKRecord.read_value = staticmethod(_read_value_resident_aware)


# --------------------------------------------------------------------------- helpers (shared with tool parsers)
_REPLAYED: dict[str, str] = {}          # evidence hive -> temporary copy with its transaction logs applied


def open_hive(path: str, label: str, ev: Evidence) -> RegistryHive | None:
    try:
        hive = RegistryHive(path)
    except Exception as exc:
        ev.warnings.append(f"{label} hive {path}: cannot be opened ({type(exc).__name__}: {exc})")
        return None
    seq = _dirty(hive)
    if seq is None:
        return hive
    replayed = _replay(path, label, ev)
    if replayed:
        try:
            return RegistryHive(replayed)
        except Exception as exc:
            ev.warnings.append(f"{label} hive {path}: the replayed copy cannot be opened ({type(exc).__name__}); "
                               "using the hive as collected")
    _note_dirty(seq, path, label, ev)
    return hive


def readable_path(path: str) -> str:
    """The file to read for an evidence hive: its replayed copy when open_hive made one."""
    return _REPLAYED.get(path, path)


def _dirty(hive) -> tuple[int, int] | None:
    try:
        a, b = hive.header.primary_sequence_num, hive.header.secondary_sequence_num
    except Exception:
        return None
    return None if a == b else (a, b)


def _replay(path: str, label: str, ev: Evidence) -> str | None:
    """Apply .LOG1/.LOG2 to a temporary copy (the evidence is never written). Lab round 1: Amcache.hve was dirty
    when collected, and a freshly installed RMM can be recorded only in the logs."""
    if path in _REPLAYED:
        return _REPLAYED[path]
    logs = [path + x for x in (".LOG1", ".LOG2") if os.path.exists(path + x)]
    if not logs:
        return None
    fd, out = tempfile.mkstemp(prefix="roguermm-replayed-", suffix="-" + os.path.basename(path))
    os.close(fd)
    try:
        from regipy.recovery import apply_transaction_logs
        restored, pages = apply_transaction_logs(path, logs[0], logs[1] if len(logs) > 1 else None,
                                                 restored_hive_path=out)
    except Exception as exc:
        _remove(out)
        ev.warnings.append(f"{label} hive {path}: replaying {', '.join(os.path.basename(x) for x in logs)} failed "
                           f"({type(exc).__name__}: {exc}); recent changes may be missing")
        return None
    atexit.register(_remove, restored)
    _REPLAYED[path] = restored
    ev.warnings.append(f"{label} hive {path} was dirty: applied {pages} page(s) from "
                       f"{' and '.join(os.path.basename(x) for x in logs)} to a temporary copy and read that (the "
                       "evidence file is not changed).")
    return restored


def _remove(p: str) -> None:
    try:
        os.remove(p)
    except OSError:
        pass


def _note_dirty(seq: tuple[int, int], path: str, label: str, ev: Evidence) -> None:
    """A hive copied from a running system keeps its newest changes in .LOG1/.LOG2 until Windows writes them back
    (the header's two sequence numbers differ). A service or Uninstall key created just before collection, often the
    RMM itself, can be missing. Lab lesson from USBHawk: a KAPE hive looked wiped for exactly this reason."""
    a, b = seq
    ev.warnings.append(
        f"{label} hive {path} is dirty (sequence numbers {a} and {b}) (no .LOG1/.LOG2 next to it): recent changes "
        "still in its transaction logs are not applied, so a recently installed RMM service or Uninstall entry may be "
        "missing. Collect the hive with its .LOG1/.LOG2 (RogueRMM replays them), or replay them with Eric Zimmerman's "
        "rla.exe and rerun on the clean hive.")


def key(hive: RegistryHive, path: str):
    try:
        return hive.get_key(path)
    except Exception:            # RegistryKeyNotFoundException and friends
        return None


def subkeys(hive: RegistryHive, path: str) -> list:
    k = key(hive, path)
    if k is None:
        return []
    try:
        return list(k.iter_subkeys())
    except Exception as exc:
        log.debug("subkeys of %s failed: %s", path, exc)
        return []


def values(k) -> dict:
    """All values of a key, untrimmed (regipy trims to 128 bytes by default: a lab-found USBHawk bug).
    Binary values come back as hex strings."""
    out: dict = {}
    if k is None:
        return out
    try:
        for v in k.iter_values(trim_values=False):
            value = v.value
            if isinstance(value, (bytes, bytearray)) and v.value_type in HEX_TYPES:
                value = bytes(value).hex()
            out[v.name] = value
    except Exception as exc:     # a corrupted cell must not kill the run
        log.debug("value read failed: %s", exc)
    return out


def ci_get(vals: dict, name: str):
    """Value lookup that ignores the case of the value name (Windows does)."""
    if name in vals:
        return vals[name]
    low = name.lower()
    return next((v for k, v in vals.items() if k.lower() == low), None)


def last_write(k):
    try:
        return filetime_to_dt(k.header.last_modified)
    except Exception:
        return None


def control_set(hive: RegistryHive) -> str:
    sel = values(key(hive, "\\Select"))
    num = as_int(sel.get("Current")) or 1
    return f"ControlSet{num:03d}"


# --------------------------------------------------------------------------- SOFTWARE
def parse_software(path: str, ev: Evidence, rel: str) -> int:
    hive = open_hive(path, "SOFTWARE", ev)
    if hive is None:
        return 0
    cv = values(key(hive, "\\Microsoft\\Windows NT\\CurrentVersion"))
    h = ev.host
    h.os_product = clean_reg_string(cv.get("ProductName"))
    build = clean_reg_string(cv.get("CurrentBuild")) or clean_reg_string(cv.get("CurrentBuildNumber"))
    ubr = as_int(cv.get("UBR"))
    h.os_build = f"{build}.{ubr}" if build and ubr is not None else build
    h.os_display_version = clean_reg_string(cv.get("DisplayVersion")) or clean_reg_string(cv.get("ReleaseId"))
    h.os_install_time = to_utc(cv.get("InstallTime")) or _unix(cv.get("InstallDate"))
    if h.os_build and h.os_build.split(".")[0].isdigit() and int(h.os_build.split(".")[0]) >= 22000 \
            and h.os_product and "Windows 10" in h.os_product:
        h.os_product = h.os_product.replace("Windows 10", "Windows 11")   # Windows 11 still says 10 here

    # SID -> profile path (names BAM entries and per-user hives)
    for sk in subkeys(hive, "\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList"):
        prof = clean_reg_string(values(sk).get("ProfileImagePath"))
        if prof:
            ev.sid_profiles[sk.name] = prof

    n = 0
    for base, scope in UNINSTALL_VIEWS:
        n += _uninstall(hive, "\\" + base, scope, ev, rel)
    for base, scope in RUN_VIEWS:
        n += _run_keys(hive, "\\" + base, scope, ev, rel)
    cp = "\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers"
    for sk in subkeys(hive, cp):
        name = clean_reg_string(values(sk).get("(default)"))
        ev.credential_providers.append((sk.name, name or "", SourceRef(rel, f"{cp.strip(chr(92))}\\{sk.name}")))
    return n


def _unix(value):
    return unix_to_dt(value)


def _uninstall(hive, base: str, scope: str, ev: Evidence, rel: str) -> int:
    n = 0
    for sk in subkeys(hive, base):
        v = values(sk)
        ev.uninstall.append(UninstallEntry(
            key_name=sk.name,
            display_name=clean_reg_string(ci_get(v, "DisplayName")),
            display_version=clean_reg_string(ci_get(v, "DisplayVersion")),
            publisher=clean_reg_string(ci_get(v, "Publisher")),
            install_date=clean_reg_string(ci_get(v, "InstallDate")),
            install_location=clean_reg_string(ci_get(v, "InstallLocation")),
            uninstall_string=clean_reg_string(ci_get(v, "UninstallString")),
            system_component=as_int(ci_get(v, "SystemComponent")) == 1,
            scope=scope,
            last_write=last_write(sk),
            source=SourceRef(rel, f"{base.strip(chr(92))}\\{sk.name}"),
        ))
        n += 1
    return n


def _run_keys(hive, base: str, scope: str, ev: Evidence, rel: str) -> int:
    n = 0
    for name in ("Run", "RunOnce"):
        k = key(hive, f"{base}\\{name}")
        if k is None:
            continue
        lw = last_write(k)
        for vname, data in values(k).items():
            cmd = clean_reg_string(data)
            ev.run_keys.append(RunEntry(scope=scope, key=name, name=vname, command=cmd, exe=exe_from_command(cmd),
                                        last_write=lw, source=SourceRef(rel, f"{base.strip(chr(92))}\\{name}")))
            n += 1
    return n


# --------------------------------------------------------------------------- SYSTEM
def parse_system(path: str, ev: Evidence, rel: str) -> int:
    hive = open_hive(path, "SYSTEM", ev)
    if hive is None:
        return 0
    cs = control_set(hive)
    h = ev.host
    h.control_set = cs
    h.hostname = clean_reg_string(values(key(hive, f"\\{cs}\\Control\\ComputerName\\ComputerName"))
                                  .get("ComputerName")) or h.hostname
    tcpip = values(key(hive, f"\\{cs}\\Services\\Tcpip\\Parameters"))
    h.domain = clean_reg_string(tcpip.get("Domain")) or clean_reg_string(tcpip.get("NV Domain")) or h.domain
    tz = values(key(hive, f"\\{cs}\\Control\\TimeZoneInformation"))
    h.timezone_key = clean_reg_string(tz.get("TimeZoneKeyName")) or clean_reg_string(tz.get("StandardName"))
    n = _services(hive, cs, ev, rel)
    n += _bam(hive, cs, ev, rel)
    # Services allowed in Safe Mode: an RMM listed under Network keeps working in Safe Mode with Networking
    # (ScreenConnect's client adds itself there; ransomware operators reboot into Safe Mode to dodge EDR).
    for mode in ("Minimal", "Network"):
        for sk in subkeys(hive, f"\\{cs}\\Control\\SafeBoot\\{mode}"):
            ev.safeboot.append((mode, sk.name, SourceRef(rel, f"{cs}\\Control\\SafeBoot\\{mode}\\{sk.name}")))
    # Windows Firewall rules that name a program: an RMM installer that opens an inbound port for its agent (lab
    # round 11: MeshAgent -fullinstall adds 'Mesh Agent WebRTC Traffic', inbound UDP, all profiles).
    fw = f"{cs}\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
    for name, raw in values(key(hive, "\\" + fw)).items():
        rule = parse_firewall_rule(clean_reg_string(raw) or "")
        if rule.get("app"):
            ev.firewall_rules.append((rule, SourceRef(rel, f"{fw} [{name}]")))
    lsa = values(key(hive, f"\\{cs}\\Control\\Lsa"))
    for name in ("Authentication Packages", "Notification Packages", "Security Packages"):
        for pkg in _multi(ci_get(lsa, name)):
            ev.lsa_packages.append((pkg, SourceRef(rel, f"{cs}\\Control\\Lsa [{name}]")))
    return n


def parse_firewall_rule(raw: str) -> dict:
    """'v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Public|App=C:\\x.exe|Name=...|' -> a dict with
    lower-case keys; repeated keys (Profile, LPort) are joined with ','."""
    out: dict = {}
    for part in raw.split("|")[1:]:
        k, sep, v = part.partition("=")
        if sep and k:
            k = k.lower()
            out[k] = f"{out[k]},{v}" if k in out else v
    return out


def _multi(value) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v and str(v).strip()]
    s = clean_reg_string(value)
    return [x for x in (s or "").replace("\x00", " ").split() if x]


def _services(hive, cs: str, ev: Evidence, rel: str) -> int:
    base = f"\\{cs}\\Services"
    n = 0
    for sk in subkeys(hive, base):
        v = values(sk)
        image = clean_reg_string(ci_get(v, "ImagePath"))
        ev.services.append(ServiceEntry(
            name=sk.name,
            display_name=clean_reg_string(ci_get(v, "DisplayName")),
            image_path=image,
            exe=exe_from_command(image),
            start=as_int(ci_get(v, "Start")),
            service_type=as_int(ci_get(v, "Type")),
            account=clean_reg_string(ci_get(v, "ObjectName")),
            description=clean_reg_string(ci_get(v, "Description")),
            last_write=last_write(sk),
            source=SourceRef(rel, f"{cs}\\Services\\{sk.name}"),
        ))
        n += 1
    return n


def _bam(hive, cs: str, ev: Evidence, rel: str) -> int:
    """Background Activity Moderator: last execution time per program per user SID (Windows 10 1709+).
    Survives most cleanups, and shows portable RMMs that never installed a service."""
    n = 0
    for base in (f"\\{cs}\\Services\\bam\\State\\UserSettings", f"\\{cs}\\Services\\bam\\UserSettings"):
        for sid_key in subkeys(hive, base):
            for p, data in values(sid_key).items():
                raw = as_bytes(data)
                if not p.startswith("\\") or raw is None or len(raw) < 8:
                    continue                 # Version / SequenceNumber and non-path values
                ts = filetime_to_dt(raw[:8])
                ev.bam.append(BamEntry(sid=sid_key.name, user=None, path=p, last_run=ts,
                                       source=SourceRef(rel, f"{base.strip(chr(92))}\\{sid_key.name}")))
                n += 1
    return n


# --------------------------------------------------------------------------- NTUSER.DAT
def parse_ntuser(path: str, ev: Evidence, rel: str, user: str) -> int:
    hive = open_hive(path, f"NTUSER.DAT ({user})", ev)
    if hive is None:
        return 0
    scope = f"HKCU\\{user}"
    n = _uninstall(hive, "\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", scope, ev, rel)
    n += _run_keys(hive, "\\Software\\Microsoft\\Windows\\CurrentVersion", scope, ev, rel)
    return n


def name_bam_users(ev: Evidence) -> None:
    """Fill BamEntry.user from ProfileList (needs SOFTWARE); falls back to nothing (the SID stays)."""
    profiles = ev.sid_profiles
    for b in ev.bam:
        prof = profiles.get(b.sid)
        if prof:
            b.user = prof.rstrip("\\").rsplit("\\", 1)[-1]
