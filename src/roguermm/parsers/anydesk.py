"""AnyDesk. Sources: docs/RMM-ARTIFACTS.md#anydesk.

  connection_trace.txt   incoming sessions: time, auth (User = accepted on screen, Passwd = unattended password,
                         Token = saved login), remote AnyDesk ID, alias. ProgramData = service, AppData = portable
  ad_svc.trace/ad.trace  remote participant IP ("External address", "Logged in from"), relay, version, session lines
  file_transfer_trace    upload = from the endpoint, download = to the endpoint (format unverified)
  *.conf                 ad.anynet.id (local ID), ad.anynet.pwd_hash (unattended password configured)
  4688 / Sysmon 1        AnyDesk.exe --set-password (unattended password set from the command line)
Times in AnyDesk logs are read as UTC (lab-test pending).
"""

from __future__ import annotations

import re

from . import Command, Controller, Session, ToolDetail, Transfer
from .common import files, first_time, read_text, utc

CONN_RE = re.compile(r"^\s*(Incoming|Outgoing)\s+(\d{4})-(\d{2})-(\d{2}),\s*(\d{2}):(\d{2})\s+(\w+)\s+(\S+)(?:\s+(\S+))?",
                     re.I | re.M)
TRACE_TS = re.compile(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})")
EXTERNAL_RE = re.compile(r"External address:\s*((?:\d{1,3}\.){3}\d{1,3})", re.I)
LOGGED_RE = re.compile(r"Logged in from\s*((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?(?:\s+on relay\s+(\S+?))?\.?$", re.I)
REQUEST_RE = re.compile(r"Incoming session request:\s*(.+?)(?:\s*\((\w+)\))?\s*$", re.I)
CLOSED_RE = re.compile(r"session (closed|ended|terminated)", re.I)
VERSION_RE = re.compile(r"AnyDesk (?:Windows )?(\d+\.\d+\.\d+)", re.I)
XFER_RE = re.compile(r"\b(upload|download)\b.*?([A-Za-z]:\\[^\r\n'\"]+)", re.I)
CONF_RE = re.compile(r"^\s*(ad\.anynet\.(?:id|alias|pwd_hash|pwd_salt))\s*=\s*(.*)$", re.I | re.M)


def parse(ev, inst) -> ToolDetail:
    d = ToolDetail()
    portable = not inst.services
    remote_ips: dict[str, object] = {}
    for f in files(ev, r"\\anydesk\\connection_trace\.txt$"):
        for m in CONN_RE.finditer(read_text(ev, f)):
            direction, y, mo, da, h, mi, auth, rid, alias = m.groups()
            d.sessions.append(Session(start=utc(y, mo, da, h, mi), end=None, operator=alias if alias != rid else None,
                                      remote=rid, auth=auth, direction=direction.lower(), source=f.source))
    for f in files(ev, r"\\anydesk\\(ad_svc|ad)\.trace(\.old)?$"):
        for line in read_text(ev, f).splitlines():
            t = TRACE_TS.search(line)
            ts = utc(*t.groups()) if t else None
            for rx in (EXTERNAL_RE, LOGGED_RE):
                m = rx.search(line)
                if not m:
                    continue
                relay = m.group(2) if rx is LOGGED_RE else None
                if m.group(1) not in remote_ips:
                    remote_ips[m.group(1)] = Controller(kind="remote-ip", value=m.group(1),
                                                        extra={"first_seen": str(ts)}, source=f.source)
                if relay:
                    remote_ips[m.group(1)].extra["relay"] = relay
            v = VERSION_RE.search(line)
            if v and v.group(1) not in d.versions:
                d.versions.append(v.group(1))
            if CLOSED_RE.search(line):
                open_s = [s for s in d.sessions if s.end is None and s.start and ts and s.start <= ts]
                if open_s:
                    open_s[-1].end = ts
    d.controllers.extend(remote_ips.values())
    for rid in sorted({s.remote for s in d.sessions if s.remote}):
        d.controllers.append(Controller(kind="remote-id", value=rid, extra={"what": "AnyDesk ID that connected"}))
    for f in files(ev, r"\\anydesk\\file_transfer_trace\.txt$"):
        for line in read_text(ev, f).splitlines():
            m = XFER_RE.search(line)
            if m:
                t = TRACE_TS.search(line)
                d.transfers.append(Transfer(ts=utc(*t.groups()) if t else first_time(f), action=m.group(1).lower(),
                                            files=[m.group(2).strip()],
                                            direction="from_endpoint" if m.group(1).lower() == "upload" else "to_endpoint",
                                            source=f.source))
    for f in files(ev, r"\\anydesk\\(service|system|user)\.conf$"):
        conf = {k.lower(): v.strip() for k, v in CONF_RE.findall(read_text(ev, f))}
        if conf.get("ad.anynet.pwd_hash"):
            d.settings["unattended_password"] = f"configured ({f.path})"
        for k, label in (("ad.anynet.id", "local_id"), ("ad.anynet.alias", "local_alias")):
            if conf.get(k):
                d.settings.setdefault(label, conf[k])
    for e in ev.events:
        if e.event_id in (4688, 1):
            cmd = str(e.data.get("CommandLine") or "")
            if "anydesk" in cmd.lower() and "--set-password" in cmd.lower():
                # the password is on the command line: never copy it into a report
                safe = re.sub(r"(--set-password).*", r"\1 <redacted>", cmd, flags=re.I)[:300]
                d.settings["unattended_password_set_by_command"] = safe
                d.commands.append(Command(ts=e.ts, text=safe, via=f"event {e.event_id}", source=e.source))
    if portable:
        d.notes.append("No AnyDesk service: portable use (artifacts under the user's AppData).")
    d.sessions.sort(key=lambda s: (s.start is None, s.start))
    return d
