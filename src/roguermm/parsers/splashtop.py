"""Splashtop Streamer. Sources: docs/RMM-ARTIFACTS.md#splashtop-streamer.

  Status/Operational 200       the Streamer joined a team: team owner account (the controller)
  Remote Session/Operational   1000 session start, 1001 end (operator account / device), 1100 / 1101 file transfer
  SPLog.txt                    sessions, relay, account, operator host
  FTCLog.txt                   file transfers: time, path, direction, status, remote IP
  ClientInfo (registry)        the last remote client: public IP, account, operator host
Splashtop's event provider names vary by version: matched on "Splashtop" plus the event ID.
"""

from __future__ import annotations

import re

from . import Controller, Session, ToolDetail, Transfer
from .common import emails, event_text, events, files, first_value, ips, read_text, utc

TS_RE = re.compile(r"(\d{4})[-/](\d{2})[-/](\d{2})[ T](\d{2}):(\d{2}):(\d{2})")
PATH_RE = re.compile(r"([A-Za-z]:\\[^\r\n\t|\"]+?\.[A-Za-z0-9]{1,6})")


def parse(ev, inst) -> ToolDetail:
    d = ToolDetail()
    accounts: dict[str, str] = {}
    remote_ips: list[str] = []
    for e in events(ev, r"splashtop"):
        text = event_text(e)
        who = (emails(text) or [None])[0]
        if e.event_id == 200 and who:
            accounts.setdefault(who, "team owner (Status/Operational 200)")
        elif e.event_id == 1000:
            d.sessions.append(Session(start=e.ts, end=None, operator=who, source=e.source))
        elif e.event_id == 1001:
            s = next((x for x in reversed(d.sessions) if x.end is None and (x.operator == who or not who)), None)
            if s:
                s.end = e.ts
            else:
                d.sessions.append(Session(start=None, end=e.ts, operator=who, source=e.source))
        elif e.event_id in (1100, 1101):
            p = PATH_RE.findall(text)
            d.transfers.append(Transfer(ts=e.ts, action=f"event {e.event_id}", files=p or [text[:120]],
                                        direction="unknown", source=e.source))
        if who and e.event_id in (1000, 1001):
            accounts.setdefault(who, "operator account (Remote Session)")
        for ip in ips(text):
            if ip not in remote_ips:
                remote_ips.append(ip)
    for f in files(ev, r"\\splashtop\\temp\\log\\ftclog\.txt$"):
        for line in read_text(ev, f).splitlines():
            p = PATH_RE.findall(line)
            if not p:
                continue
            t = TS_RE.search(line)
            low = line.lower()
            direction = "to_endpoint" if re.search(r"upload|receiv|to streamer", low) else \
                "from_endpoint" if re.search(r"download|send|from streamer", low) else "unknown"
            d.transfers.append(Transfer(ts=utc(*t.groups()) if t else None, action="file transfer (FTCLog)",
                                        files=p, direction=direction, source=f.source))
            for ip in ips(line):
                if ip not in remote_ips:
                    remote_ips.append(ip)
    for f in files(ev, r"\\splashtop remote\\server\\log\\splog\.txt$"):
        text = read_text(ev, f)
        for a in emails(text):
            accounts.setdefault(a, "account in SPLog.txt")
        for ip in ips(text):
            if ip not in remote_ips:
                remote_ips.append(ip)
    path, vals = first_value(ev, "SOFTWARE", ["Wow6432Node\\Splashtop Inc.\\Splashtop Remote Server\\ClientInfo",
                                              "Splashtop Inc.\\Splashtop Remote Server\\ClientInfo"])
    if vals:
        for k, v in vals.items():
            if v not in (None, ""):
                d.settings[f"ClientInfo.{k}"] = str(v)[:200]
                for a in emails(str(v)):
                    accounts.setdefault(a, "last client account (ClientInfo)")
                for ip in ips(str(v)):
                    if ip not in remote_ips:
                        remote_ips.insert(0, ip)
    for a, why in accounts.items():
        d.controllers.append(Controller(kind="account", value=a, extra={"what": why}))
    for ip in remote_ips[:20]:
        d.controllers.append(Controller(kind="remote-ip", value=ip))
    d.sessions.sort(key=lambda s: (s.start is None, s.start))
    return d
