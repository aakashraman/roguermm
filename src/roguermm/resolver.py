"""Find the evidence inside whatever --root points at.

Supported layouts (all detected automatically):

* mounted image or a live drive:         E:\\Windows\\System32\\config\\SYSTEM
* KAPE target output:                    D:\\kape\\HOST01\\C\\Windows\\...
* Velociraptor collection:               ...\\uploads\\auto\\C%3A\\Windows\\...  (or ntfs\\%5C%5C.%5CC%3A)
* USBHawk / RogueRMM collect folder:     ...\\HOST01\\C\\Windows\\...
* flat folder of loose files:            SYSTEM, SOFTWARE, NTUSER.DAT, *.evtx side by side (tests, ad-hoc copies)

A "system root" is the folder that holds Windows\\System32\\config\\SYSTEM (the C: drive of the evidence).
Windows.old (the previous installation) and RegBack copies are never chosen; they are listed as skipped.
Name matching is case-insensitive on every OS, so a Linux-mounted image works too.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

MAX_DEPTH = 6                 # how deep below --root to look for a Windows folder (Velociraptor nests ~4 levels)


class EvidenceError(Exception):
    """--root does not contain usable Windows evidence, or contains more than one host."""


def _entries(path: str) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def ci_join(base: str | None, *parts: str) -> str | None:
    """Join path parts, matching each part case-insensitively against what exists. None if any part is missing."""
    if base is None:
        return None
    cur = base
    for part in parts:
        if not part:
            continue
        direct = os.path.join(cur, part)
        if os.path.exists(direct):
            cur = direct
            continue
        low = part.lower()
        match = next((e for e in _entries(cur) if e.lower() == low), None)
        if match is None:
            return None
        cur = os.path.join(cur, match)
    return cur


def _is_file(path: str | None) -> bool:
    try:
        return bool(path) and os.path.isfile(path) and os.path.getsize(path) > 0
    except OSError:
        return False


@dataclass
class UserDir:
    name: str
    profile_dir: str
    ntuser: str | None
    usrclass: str | None


@dataclass
class EvidencePaths:
    root: str
    mode: str                                   # "windows-tree" or "flat"
    system_root: str | None = None              # the evidence's C:\ (windows-tree mode)
    system_hive: str | None = None
    software_hive: str | None = None
    amcache: str | None = None
    evtx: list[str] = field(default_factory=list)
    users: list[UserDir] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    def under_system(self, *parts: str) -> str | None:
        """A path under the evidence's C:\\ (case-insensitive); None in flat mode or if it does not exist."""
        return ci_join(self.system_root, *parts) if self.system_root else None

    def rel(self, path: str | None) -> str:
        """Path relative to --root, for display and SourceRefs (stable across machines)."""
        if not path:
            return ""
        try:
            r = os.path.relpath(path, self.root)
        except ValueError:                       # different drive on Windows
            return path
        return path if r.startswith("..") else r


def _system_root_candidates(root: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Folders under root (depth-limited) that contain Windows\\System32\\config\\SYSTEM."""
    found: list[str] = []
    skipped: list[tuple[str, str]] = []
    stack = [(root, 0)]
    while stack:
        path, depth = stack.pop()
        hive = ci_join(path, "Windows", "System32", "config", "SYSTEM")
        if _is_file(hive):
            if os.path.basename(path.rstrip("\\/")).lower() == "windows.old":
                skipped.append((path, "Windows.old (a previous Windows installation)"))
            else:
                found.append(path)
            continue                              # don't descend into a system root (Windows.old is inside it)
        if depth >= MAX_DEPTH:
            continue
        for e in reversed(_entries(path)):
            full = os.path.join(path, e)
            low = e.lower()
            if low in ("$recycle.bin", "system volume information", "windows", "program files",
                       "program files (x86)", "programdata"):
                continue                          # never hold another system root; skipping keeps big images fast
            if os.path.isdir(full) and not os.path.islink(full):
                stack.append((full, depth + 1))
    # a Windows.old inside a found system root
    for sr in list(found):
        old = ci_join(sr, "Windows.old")
        if old and _is_file(ci_join(old, "Windows", "System32", "config", "SYSTEM")):
            skipped.append((old, "Windows.old (a previous Windows installation)"))
    return sorted(set(found)), skipped


def _users_in_tree(system_root: str) -> list[UserDir]:
    users_dir = ci_join(system_root, "Users")
    out = []
    for name in _entries(users_dir) if users_dir else []:
        prof = os.path.join(users_dir, name)
        if not os.path.isdir(prof):
            continue
        ntuser = ci_join(prof, "NTUSER.DAT")
        usrclass = ci_join(prof, "AppData", "Local", "Microsoft", "Windows", "UsrClass.dat")
        out.append(UserDir(name=name, profile_dir=prof,
                           ntuser=ntuser if _is_file(ntuser) else None,
                           usrclass=usrclass if _is_file(usrclass) else None))
    return out


def _resolve_tree(root: str, system_root: str, skipped) -> EvidencePaths:
    ep = EvidencePaths(root=root, mode="windows-tree", system_root=system_root, skipped=skipped)
    cfg = ci_join(system_root, "Windows", "System32", "config")
    ep.system_hive = ci_join(cfg, "SYSTEM")
    sw = ci_join(cfg, "SOFTWARE")
    ep.software_hive = sw if _is_file(sw) else None
    am = ci_join(system_root, "Windows", "AppCompat", "Programs", "Amcache.hve")
    ep.amcache = am if _is_file(am) else None
    logs = ci_join(system_root, "Windows", "System32", "winevt", "Logs")
    if logs:
        ep.evtx = [os.path.join(logs, e) for e in _entries(logs) if e.lower().endswith(".evtx")]
    ep.users = _users_in_tree(system_root)
    regback = ci_join(cfg, "RegBack")
    if regback:
        for e in _entries(regback):
            ep.skipped.append((os.path.join(regback, e), "RegBack backup copy (older than the live hive)"))
    return ep


def _resolve_flat(root: str) -> EvidencePaths | None:
    """Loose files anywhere under root (depth-limited): first SYSTEM / SOFTWARE / Amcache wins, all NTUSER and evtx."""
    ep = EvidencePaths(root=root, mode="flat")
    for dirpath, dirs, files in os.walk(root):
        dirs.sort()
        if dirpath[len(root):].count(os.sep) >= MAX_DEPTH:
            dirs[:] = []
        for f in sorted(files):
            p = os.path.join(dirpath, f)
            lf = f.lower()
            if lf == "system" and _is_file(p):
                if ep.system_hive is None:
                    ep.system_hive = p
                else:
                    ep.skipped.append((p, f"another SYSTEM hive; using {ep.system_hive}"))
            elif lf == "software" and _is_file(p):
                if ep.software_hive is None:
                    ep.software_hive = p
                else:
                    ep.skipped.append((p, f"another SOFTWARE hive; using {ep.software_hive}"))
            elif lf == "amcache.hve" and _is_file(p) and ep.amcache is None:
                ep.amcache = p
            elif lf == "ntuser.dat" and _is_file(p):
                name = os.path.basename(dirpath) if os.path.abspath(dirpath) != os.path.abspath(root) else "unknown"
                ep.users.append(UserDir(name=name, profile_dir=dirpath, ntuser=p, usrclass=None))
            elif lf.endswith(".evtx"):
                ep.evtx.append(p)
    if not (ep.system_hive or ep.software_hive or ep.evtx or ep.users):
        return None
    return ep


def resolve(root: str) -> EvidencePaths:
    """Locate the evidence under root. Raises EvidenceError when there is none, or more than one host."""
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise EvidenceError(f"--root {root!r} is not a folder or drive")
    candidates, skipped = _system_root_candidates(root)
    if len(candidates) > 1:
        listing = "\n  ".join(candidates)
        raise EvidenceError("--root holds more than one Windows system (one host per run). Point --root at one "
                            f"of:\n  {listing}")
    if candidates:
        return _resolve_tree(root, candidates[0], skipped)
    flat = _resolve_flat(root)
    if flat is None:
        raise EvidenceError(f"no Windows evidence under {root!r}: expected a Windows\\System32\\config\\SYSTEM "
                            "hive (mounted image, KAPE or Velociraptor collection) or loose hives / .evtx files")
    flat.skipped.extend(skipped)
    return flat
