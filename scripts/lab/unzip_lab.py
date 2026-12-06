"""Unzip a lab collection on the host and put the real file times back.

    python scripts\\lab\\unzip_lab.py C:\\lab\\roguermm\\round-anydesk.zip C:\\lab\\roguermm

A zip keeps a file's modified time as wall-clock time with no time zone, and no created time at all. Unzipped with
Expand-Archive on a host in another time zone, every modified time moves by the zone difference and every created
time becomes "now" (lab round 1: +5 hours). collect_lab.ps1 records each file's real UTC times in file-times.csv;
this script restores them. For an older collection without that file it reads the zip times as UTC (the lab VM runs
on UTC) and sets created = modified, and says so in UNZIP-NOTE.txt.

Windows only (SetFileTime). Never extracts outside the destination folder.
"""

from __future__ import annotations

import csv
import ctypes
import os
import sys
import zipfile
from ctypes import wintypes
from datetime import datetime, timezone


def _filetime(dt: datetime) -> wintypes.FILETIME:
    n = int(dt.timestamp() * 10_000_000) + 116444736000000000
    return wintypes.FILETIME(n & 0xFFFFFFFF, n >> 32)


def set_times(path: str, created: datetime, modified: datetime, is_dir: bool = False) -> None:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    flags = 0x02000000 if is_dir else 0                          # FILE_FLAG_BACKUP_SEMANTICS opens folders
    h = k32.CreateFileW(path, 0x100, 7, None, 3, flags, None)    # FILE_WRITE_ATTRIBUTES, share all, OPEN_EXISTING
    if h == wintypes.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), "cannot open", path)
    try:
        c, m = _filetime(created), _filetime(modified)
        if not k32.SetFileTime(h, ctypes.byref(c), None, ctypes.byref(m)):
            raise OSError(ctypes.get_last_error(), "SetFileTime failed", path)
    finally:
        k32.CloseHandle(h)


def _utc(text: str) -> datetime:
    dt = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def unzip(zip_path: str, dest: str) -> tuple[str, int, str]:
    dest = os.path.abspath(dest)
    with zipfile.ZipFile(zip_path) as z:
        entries = z.infolist()
        tops = {e.filename.replace("\\", "/").split("/", 1)[0] for e in entries}
        if len(tops) != 1:
            raise SystemExit(f"{zip_path}: expected one top folder, found {sorted(tops)[:5]}")
        root = os.path.join(dest, tops.pop())
        if os.path.exists(root) and os.listdir(root):
            raise SystemExit(f"{root} exists and is not empty: move it away first")
        zip_times = {}
        for e in entries:
            target = os.path.abspath(os.path.join(dest, *e.filename.replace("\\", "/").split("/")))
            if os.path.commonpath([target, dest]) != dest:
                raise SystemExit(f"{zip_path}: entry {e.filename!r} would land outside {dest}")
            if e.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(e) as r, open(target, "wb") as w:
                while chunk := r.read(1 << 20):
                    w.write(chunk)
            zip_times[target] = datetime(*e.date_time, tzinfo=timezone.utc)   # the VM clock is UTC

    manifest = os.path.join(root, "file-times.csv")
    restored = 0
    if os.path.exists(manifest):
        with open(manifest, encoding="utf-8-sig", newline="") as fh:
            for row in csv.DictReader(fh):
                p = os.path.abspath(os.path.join(root, *row["Path"].split("\\")))     # Path: C\Windows\...
                if os.path.commonpath([p, root]) == root and os.path.isfile(p):
                    set_times(p, _utc(row["CreatedUtc"]), _utc(row["ModifiedUtc"]))
                    zip_times.pop(p, None)
                    restored += 1
        how = f"restored created and modified times of {restored} file(s) from file-times.csv"
        for p, t in zip_times.items():                       # files the manifest does not list (collection.txt...)
            set_times(p, t, t)
    else:
        for p, t in zip_times.items():
            set_times(p, t, t)
        how = ("no file-times.csv: modified times read from the zip as UTC (exact to 2 seconds, right only because "
               "the lab VM clock is UTC); created times are NOT original, each is set to the modified time")
    with open(os.path.join(root, "UNZIP-NOTE.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"Unzipped {os.path.basename(zip_path)} with scripts/lab/unzip_lab.py: {how}.\n")
    return root, len(entries), how


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    folder, n, how = unzip(sys.argv[1], sys.argv[2])
    print(f"{folder}: {n} entries; {how}")
