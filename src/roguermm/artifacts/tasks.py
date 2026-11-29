"""Scheduled tasks: the XML files under Windows\\System32\\Tasks (one per task, folders = task folders).

RMMs use tasks for re-install and watchdogs (Level Watchdog, PulsewayServiceCheck), attackers for persistence of
portable tools. RegistrationInfo/Date is local time without a zone: it is kept as written, never guessed.
"""

from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from ..model import Evidence, SourceRef, TaskEntry
from ..util import exe_from_command

NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"


def _text(root, path):
    el = root.find(path)
    return el.text.strip() if el is not None and el.text else None


def _read_xml(path: str) -> ET.Element:
    with open(path, "rb") as fh:
        data = fh.read()
    for enc in ("utf-16", "utf-8-sig", "utf-8"):
        try:
            text = data.decode(enc)
            if "<Task" in text:
                return ET.fromstring(text.replace('encoding="UTF-16"', "").replace("encoding='UTF-16'", ""))
        except (UnicodeDecodeError, ET.ParseError):
            continue
    raise ET.ParseError("not a task XML")


def parse_tasks_dir(folder: str, ev: Evidence, rel_of) -> int:
    n, bad = 0, 0
    for dirpath, dirs, files in os.walk(folder):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(dirpath, f)
            try:
                root = _read_xml(p)
            except (OSError, ET.ParseError):
                bad += 1
                continue
            task = "\\" + os.path.relpath(p, folder).replace("/", "\\")
            for ex in root.iter(f"{NS}Exec"):
                cmd = _text(ex, f"{NS}Command")
                args = _text(ex, f"{NS}Arguments")
                try:
                    mtime = datetime.fromtimestamp(os.path.getmtime(p), tz=timezone.utc)
                except OSError:
                    mtime = None
                ev.tasks.append(TaskEntry(
                    name=task, command=cmd, arguments=args,
                    exe=exe_from_command(f'"{cmd}"' if cmd and " " in cmd and not cmd.startswith('"') else cmd),
                    author=_text(root, f"{NS}RegistrationInfo/{NS}Author"),
                    run_as=_text(root, f"{NS}Principals/{NS}Principal/{NS}UserId"),
                    hidden=(_text(root, f"{NS}Settings/{NS}Hidden") or "").lower() == "true",
                    registered=_text(root, f"{NS}RegistrationInfo/{NS}Date"),
                    file_modified=mtime, source=SourceRef(rel_of(p))))
                n += 1
    if bad:
        ev.warnings.append(f"Scheduled tasks: {bad} file(s) under {rel_of(folder)} are not task XML")
    return n
