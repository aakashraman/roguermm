"""Executable placeholders live in memory only, never on disk.

Microsoft Defender's ML quarantines plain-text files on their name and folder alone (Trojan:Win32/Bearfoos.A!ml and
B!ml: a demo rustdesk.exe on 2026-11-29, ProgramData\\aaa.exe and Windows\\Action1\\action1_agent.exe on 2026-12-06).
So the builders write no .exe/.dll/.scr/.msi file. They record one here instead, and tests/conftest.py adds the
entries to the file index when the evidence is loaded, through load_all() or the CLI alike, as if they were on disk.
"""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

EXECUTABLE = (".exe", ".dll", ".scr", ".msi", ".com")

_BY_SYSROOT: dict[str, list[tuple]] = {}     # resolved system root -> (rel path, modified, size, created)


def is_executable(rel: str) -> bool:
    return rel.lower().endswith(EXECUTABLE)


def _key(sysroot) -> str:
    return os.path.normcase(str(Path(sysroot).resolve()))


def record(sysroot: Path, rel: str, when: datetime, size: int, created: datetime | None = None) -> None:
    """Remember rel (a path under the system root, backslashes) as a file of that size, changed at when and created
    at created (default: when). An installed file is created at install time but keeps the vendor's build time."""
    _BY_SYSROOT.setdefault(_key(sysroot), []).append((rel, when, size, created or when))


def entries(sysroot, rel_of) -> list:
    """The FileEntry records for one system root, as artifacts.files.index_files would make them."""
    from roguermm.model import FileEntry, SourceRef
    if not sysroot:
        return []
    out = []
    for rel, when, size, created in _BY_SYSROOT.get(_key(sysroot), []):
        out.append(FileEntry(path="C:\\" + rel, size=size, created=created, modified=when, zone_url=None,
                             source=SourceRef(rel_of(os.path.join(str(sysroot), *rel.split("\\"))))))
    return out


def write_or_record(sysroot: Path, rel: str, data: bytes, when: datetime) -> None:
    """Write a fixture file with its modified time, or record it in memory if it is an executable."""
    if is_executable(rel):
        record(sysroot, rel, when, len(data))
        return
    p = Path(sysroot).joinpath(*rel.split("\\"))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    t = when.timestamp()
    os.utime(p, (t, t))
