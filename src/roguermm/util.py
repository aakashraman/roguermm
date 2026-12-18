"""Low-level helpers: timestamps (FILETIME, evtx, ISO), registry value clean-up, Windows path handling.

The timestamp and registry helpers come from USBHawk (same author, MIT), where they were lab-tested on real
KAPE collections: every timestamp in RogueRMM is an aware UTC datetime.
"""

from __future__ import annotations

import re
import struct
from datetime import datetime, timedelta, timezone

FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_FILETIME_HEX_RE = re.compile(r"^[0-9a-fA-F]{16}$")   # 8-byte little-endian FILETIME as hex
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+$")


def filetime_to_dt(value: int | bytes | None) -> datetime | None:
    """Convert a Windows FILETIME (int or 8 little-endian bytes) to an aware UTC datetime."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        if len(value) < 8:
            return None
        value = struct.unpack("<Q", bytes(value[:8]))[0]
    if not value:
        return None
    try:
        return FILETIME_EPOCH + timedelta(microseconds=value / 10)
    except OverflowError:
        return None


def unix_to_dt(value) -> datetime | None:
    """Seconds since 1970 (Uninstall InstallDate is sometimes this, InstallTime is a FILETIME)."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return None
    try:
        return datetime.fromtimestamp(n, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def to_utc(value) -> datetime | None:
    """Coerce regipy/evtx/ISO timestamp representations to aware UTC datetimes."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, bytes, bytearray)):
        return filetime_to_dt(value)
    if isinstance(value, str) and _FILETIME_HEX_RE.match(value.strip()):
        return filetime_to_dt(bytes.fromhex(value.strip()))   # REG_BINARY FILETIME as hex (regipy)
    text = str(value).strip().replace(" UTC", "")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)               # evtx emits 7 fractional digits
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if dt else None


def as_bytes(data) -> bytes | None:
    """regipy returns REG_BINARY either as bytes or as a hex string; normalise to bytes."""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if isinstance(data, str) and _HEX_RE.match(data):
        return bytes.fromhex(data)
    return None


def clean_reg_string(value) -> str | None:
    """REG_SZ values sometimes come back as raw UTF-16 bytes with trailing garbage."""
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-16le", errors="ignore")
    if isinstance(value, list):                       # REG_MULTI_SZ
        value = " ".join(str(v) for v in value if v)
    return str(value).split("\x00", 1)[0].strip() or None


def as_int(value) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip(), 0)
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- Windows paths
# BAM: \Device\HarddiskVolume3\...   Prefetch: \VOLUME{01d0...-8f2a}\...   -> C:\ (a guess: the system volume)
_DEVICE_VOLUME_RE = re.compile(r"^\\(?:Device\\HarddiskVolume\d+|VOLUME\{[^}]*\})", re.I)
_QUOTED_RE = re.compile(r'^\s*"([^"]+)"')


def exe_from_command(command: str | None) -> str | None:
    """The executable of a service ImagePath or Run value: '"C:\\a b\\x.exe" --service' -> 'C:\\a b\\x.exe'.

    Unquoted paths with spaces are resolved by taking everything up to the first '.exe' (what Windows would try
    last-to-first is irrelevant here: we only need a stable name for matching).
    """
    if not command:
        return None
    text = command.strip()
    m = _QUOTED_RE.match(text)
    if m:
        return m.group(1)
    low = text.lower()
    i = low.find(".exe")
    if i != -1:
        return text[: i + 4]
    return text.split(" ", 1)[0]


def normalise_win_path(path: str | None) -> str | None:
    """Comparable form of a Windows path: no \\??\\ or \\Device\\HarddiskVolumeN prefix, forward slashes removed."""
    if not path:
        return None
    p = path.strip().strip('"')
    if p.startswith("\\??\\"):
        p = p[4:]
    p = _DEVICE_VOLUME_RE.sub("C:", p)          # BAM paths; the volume number is not the drive letter, C: is a guess
    if p.lower().startswith("\\systemroot\\"):
        p = "C:\\Windows\\" + p[12:]
    if p.lower().startswith("system32\\"):
        p = "C:\\Windows\\" + p
    return p.replace("/", "\\")


_SECRET_ARG_RE = re.compile(
    r"((?:--set-password|--password|--passwd|--pass|--token|--api-?key|--key|--secret|/password|/pass|/token|"
    r"/apikey|-password|-pass|-pwd|-token|-apikey|"
    r"inst_token)(?:\s*[:=]\s*|\s+))(\"[^\"]*\"|'[^']*'|\S+)", re.I)   # Action1 'action1_agent.exe inst_token:<b64>'
# echo <secret> | "C:\Program Files (x86)\AnyDesk\AnyDesk.exe" --set-password  (lab: the path has spaces and quotes)
_ECHO_PIPE_RE = re.compile(r"(echo\s+)([^|\r\n]+?)(\s*\|[^|\r\n]*?(?:anydesk|--set-password|password))", re.I)


def redact_secrets(command: str | None) -> str | None:
    """Command lines carry secrets (AnyDesk --set-password, installer tokens): mask the value, keep the switch.
    Every command line RogueRMM prints goes through here."""
    if not command:
        return command
    out = _SECRET_ARG_RE.sub(lambda m: m.group(1) + "<redacted>", command)
    return _ECHO_PIPE_RE.sub(lambda m: m.group(1) + "<redacted>" + m.group(3), out)


def basename(path: str | None) -> str | None:
    if not path:
        return None
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1] or None


USER_WRITABLE_MARKERS = ("\\users\\", "\\programdata\\", "\\windows\\temp\\", "\\temp\\", "\\$recycle.bin\\",
                         "\\perflogs\\")
STANDARD_INSTALL_MARKERS = ("\\program files\\", "\\program files (x86)\\", "\\windows\\system32\\",
                            "\\windows\\syswow64\\")


def is_user_writable(path: str | None) -> bool:
    """True for folders a normal user can write to (Downloads, AppData, Temp, ProgramData...)."""
    if not path:
        return False
    p = "\\" + normalise_win_path(path).lower().lstrip("\\")
    if any(m in p for m in STANDARD_INSTALL_MARKERS):
        return False
    return any(m in p for m in USER_WRITABLE_MARKERS)
