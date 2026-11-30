"""LogMeIn (Pro / Central host). Sources: docs/RMM-ARTIFACTS.md#logmein--goto-resolve--rescue.

  Application log, provider LogMeIn: 102 logon / 105 logoff (IP, user), 104 failed logon (IP),
                                     202 remote session start / 205 end (IP, user)
  LogMeInIgnition.log               the client's account e-mail
  LogMeIn.log, LMI*.log             IPs seen by the host
The event message layout is matched loosely (IP and e-mail / user anywhere in the text).
"""

from __future__ import annotations

import re

from . import Controller, Session, ToolDetail
from .common import emails, event_text, events, files, ips, read_text

USER_RE = re.compile(r"(?:user(?:name)?|account|login)\s*[:=]?\s*['\"]?([^\s'\",;]+)", re.I)


def _who(text: str) -> str | None:
    e = emails(text)
    if e:
        return e[0]
    m = USER_RE.search(text)
    return m.group(1) if m else None


def parse(ev, inst) -> ToolDetail:
    d = ToolDetail()
    failed: dict[str, int] = {}
    open_by: dict[str, Session] = {}
    seen_ips: list[str] = []
    for e in events(ev, r"^LogMeIn"):
        text = event_text(e)
        who, addr = _who(text), (ips(text) or [None])[0]
        if addr and addr not in seen_ips:
            seen_ips.append(addr)
        if e.event_id in (102, 202):
            s = Session(start=e.ts, end=None, operator=who, remote=addr, source=e.source,
                        auth="logon" if e.event_id == 102 else "remote control")
            d.sessions.append(s)
            open_by[f"{e.event_id}:{who}:{addr}"] = s
        elif e.event_id in (105, 205):
            key = f"{102 if e.event_id == 105 else 202}:{who}:{addr}"
            s = open_by.pop(key, None) or next((x for x in reversed(d.sessions) if x.end is None and
                                                (x.auth == ("logon" if e.event_id == 105 else "remote control"))), None)
            if s:
                s.end = e.ts
        elif e.event_id == 104:
            failed[addr or "?"] = failed.get(addr or "?", 0) + 1
    for f in files(ev, r"\\logmeinignition\\logmeinignition\.log$"):
        for a in emails(read_text(ev, f)):
            d.controllers.append(Controller(kind="account", value=a, extra={"what": "LogMeIn Ignition account"},
                                            source=f.source))
    for f in files(ev, r"\\programdata\\logmein\\(logmein|lmi\d{8})\.log$"):
        for ip in ips(read_text(ev, f)):
            if ip not in seen_ips:
                seen_ips.append(ip)
    for ip in seen_ips[:20]:
        d.controllers.append(Controller(kind="remote-ip", value=ip))
    if failed:
        d.notes.append("Failed LogMeIn logons (104): " + ", ".join(f"{k} x{v}" for k, v in failed.items()))
        d.settings["failed_logons"] = str(sum(failed.values()))
    d.sessions.sort(key=lambda s: (s.start is None, s.start))
    return d
