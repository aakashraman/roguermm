"""A bounded index of files where RMM tools and their installers live.

Walked folders (depth-limited, so a full image stays fast): Program Files (both), ProgramData, Windows\\Temp,
Windows\\SystemTemp, top-level C:\\Windows vendor folders (Action1 installs there), and per user Downloads, Desktop,
Documents, AppData\\Local, AppData\\Roaming, AppData\\Local\\Temp. KAPE collections usually hold only a subset; a
mounted image holds everything. Paths are recorded as they would be on the host (C:\\...).

Zone.Identifier: read from the alternate data stream when the evidence is on NTFS (live system, Arsenal mount):
the URL an installer was downloaded from.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone

from ..model import Evidence, FileEntry, SourceRef

INTERESTING_EXT = {".exe", ".msi", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".log", ".txt", ".trace",
                   ".conf", ".config", ".toml", ".ini", ".xml", ".json", ".db", ".html", ".msh", ".lnk", ".zip",
                   ".rar", ".7z", ".pf", ".lic"}
INTERESTING_NAMES = {"first_install"}          # Action1: {"first_install_timestamp": "yyyy/mm/dd HH:MM:SS"} (UTC)
MAX_FILES = 200_000
# (folder under the system root, depth below it)
SYSTEM_FOLDERS = [("Program Files", 4), ("Program Files (x86)", 4), ("ProgramData", 4), ("Windows\\Temp", 4),
                  ("Windows\\SystemTemp", 4),
                  ("Windows\\AdminArsenal", 5),     # PDQ Deploy runner on a target (deleted after each push)
                  # agents running as services keep their config in the service accounts' profiles:
                  # RustDesk (LocalService), AnyDesk / ScreenConnect user.config (SYSTEM profile)
                  ("Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming", 4),
                  ("Windows\\ServiceProfiles\\NetworkService\\AppData\\Roaming", 3),
                  ("Windows\\System32\\config\\systemprofile\\AppData", 4),
                  ("Windows\\SysWOW64\\config\\systemprofile\\AppData", 4)]
USER_FOLDERS = [("Downloads", 2), ("Desktop", 2), ("Documents", 3), ("AppData\\Roaming", 4), ("AppData\\Local", 3),
                ("AppData\\Local\\Temp", 4), ("AppData\\Local\\Apps\\2.0", 6)]
WINDOWS_SKIP = {"system32", "syswow64", "winsxs", "servicing", "assembly", "microsoft.net", "installer", "inf",
                "softwaredistribution", "logs", "temp", "systemtemp", "prefetch", "fonts", "systemapps", "immersivecontrolpanel",
                "web", "help", "globalization", "ime", "l2schemas", "panther", "boot", "cursors", "media", "diagnostics",
                "containers", "winstore", "speech", "speech_onecore", "shellexperiences", "schemas", "resources",
                "rescache", "policydefinitions", "appreadiness", "apppatch", "bitlockerdiscoveryvolumecontents",
                "branding", "csc", "debug", "diagtrack", "downloaded program files", "elambkup", "en-us", "lib",
                "livekernelreports", "minidump", "modemlogs", "ocr", "offline web pages", "performance", "pla", "provisioning",
                "registration", "remotepackages", "security", "serviceprofiles", "servicestate", "setup", "skb", "tasks",
                "tracing", "twain_32", "vss", "waas", "wanarp", "wbem", "wcncsvc", "printdialog", "dpi", "appcompat",
                "addins", "cbstemp", "systemresources", "uus", "migration", "lastgood", "tmp"}


def _ts(st, birth: bool) -> datetime | None:
    try:
        v = getattr(st, "st_birthtime", None) if birth else st.st_mtime
        if v is None and birth and sys.platform == "win32":
            v = st.st_ctime                         # creation time on Windows before Python 3.12
        return datetime.fromtimestamp(v, tz=timezone.utc) if v else None
    except (OSError, OverflowError, ValueError):
        return None


def _zone(path: str) -> str | None:
    try:
        with open(path + ":Zone.Identifier", encoding="utf-8", errors="ignore") as fh:
            text = fh.read(4096)
    except OSError:
        return None
    for key in ("HostUrl=", "ReferrerUrl="):
        for line in text.splitlines():
            if line.startswith(key):
                return line[len(key):].strip() or None
    return None


def _walk(base: str, depth: int, win_prefix: str, rel_of, out: list, budget: list):
    stack = [(base, 0, win_prefix)]
    while stack and budget[0] > 0:
        folder, d, wp = stack.pop()
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    if d < depth:
                        stack.append((e.path, d + 1, wp + "\\" + e.name))
                    continue
                if os.path.splitext(e.name)[1].lower() not in INTERESTING_EXT and e.name.lower() not in INTERESTING_NAMES:
                    continue
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            ext = os.path.splitext(e.name)[1].lower()
            out.append(FileEntry(path=wp + "\\" + e.name, size=st.st_size, created=_ts(st, True),
                                 modified=_ts(st, False),
                                 zone_url=_zone(e.path) if ext in (".exe", ".msi", ".zip", ".scr") else None,
                                 source=SourceRef(rel_of(e.path))))
            budget[0] -= 1


def index_files(ev: Evidence, paths, rel_of) -> int:
    """Fill ev.files from the evidence's system root. Returns the number of files indexed."""
    from ..resolver import ci_join
    sysroot = paths.system_root
    if not sysroot:
        return 0
    budget = [MAX_FILES]
    for folder, depth in SYSTEM_FOLDERS:
        p = ci_join(sysroot, *folder.split("\\"))
        if p and os.path.isdir(p):
            _walk(p, depth, "C:\\" + folder, rel_of, ev.files, budget)
    win = ci_join(sysroot, "Windows")
    if win:                                          # vendor folders directly under C:\Windows (C:\Windows\Action1)
        try:
            for e in os.scandir(win):
                if e.is_dir(follow_symlinks=False) and e.name.lower() not in WINDOWS_SKIP:
                    _walk(e.path, 2, "C:\\Windows\\" + e.name, rel_of, ev.files, budget)
        except OSError:
            pass
    for u in paths.users:
        for folder, depth in USER_FOLDERS:
            p = ci_join(u.profile_dir, *folder.split("\\"))
            if p and os.path.isdir(p):
                _walk(p, depth, f"C:\\Users\\{u.name}\\{folder}", rel_of, ev.files, budget)
    if budget[0] <= 0:
        ev.warnings.append(f"file index stopped at {MAX_FILES} files: point --root at a narrower collection or "
                           "expect some files to be missing from the analysis")
    return MAX_FILES - budget[0]
