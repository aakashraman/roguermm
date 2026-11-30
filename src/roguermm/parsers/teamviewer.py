"""TeamViewer. Sources: docs/RMM-ARTIFACTS.md#teamviewer.

  Connections_incoming.txt   tab-separated: remote ID, remote name, start, end (dd-MM-yyyy HH:mm:ss), local user,
                             type, GUID. Connections.txt (AppData) = outgoing sessions from this host
  TeamViewer*_Logfile*.log   account e-mails (LoginService), IPs, file transfers ("Download from" = to the endpoint,
                             "Send file" = from the endpoint)
  HKLM\\SOFTWARE\\(WOW6432Node\\)TeamViewer   ClientID (this host's TeamViewer ID), Version
Session times are read as UTC; older builds wrote local time (lab-test pending).
"""

from __future__ import annotations

import re

from . import Controller, Session, ToolDetail, Transfer
from .common import emails, files, first_value, ips, read_text, utc

TV_DATE = re.compile(r"(\d{2})-(\d{2})-(\d{4}) (\d{2}):(\d{2}):(\d{2})")
LOG_TS = re.compile(r"^(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})")
XFER_RE = re.compile(r"(Download from|Send file|Write file|Received file|Sending file)\b[^A-Za-z\r\n]*"
                     r"\"?([A-Za-z]:\\[^\"\r\n]+?)\"?(?:\s+to\s+\"?([A-Za-z]:\\[^\"\r\n]+?)\"?)?\s*(?:\(|$)", re.I | re.M)


def _ts(text):
    m = TV_DATE.search(text or "")
    if not m:
        return None
    dd, mm, yy, h, mi, s = m.groups()
    return utc(yy, mm, dd, h, mi, s)


def parse(ev, inst) -> ToolDetail:
    d = ToolDetail()
    for f in files(ev, r"\\teamviewer\\connections(_incoming)?\.txt$"):
        outgoing = not f.path.lower().endswith("_incoming.txt")
        for line in read_text(ev, f).splitlines():
            cols = [c.strip() for c in line.split("\t")]
            if len(cols) < 3 or not cols[0]:
                continue
            d.sessions.append(Session(start=_ts(cols[2]), end=_ts(cols[3]) if len(cols) > 3 else None,
                                      operator=cols[1] or None, remote=cols[0],
                                      direction="outgoing" if outgoing else "incoming", source=f.source,
                                      auth=cols[5] if len(cols) > 5 else None))
    accounts, remote_ips = set(), []
    for f in files(ev, r"\\teamviewer\\teamviewer\d*_logfile(_old)?\.log$"):
        text = read_text(ev, f)
        accounts.update(emails(text))
        for ip in ips(text):
            if ip not in remote_ips and not ip.startswith(("10.", "192.168.", "172.")):
                remote_ips.append(ip)
        for m in XFER_RE.finditer(text):
            line_start = text.rfind("\n", 0, m.start()) + 1
            t = LOG_TS.search(text[line_start:line_start + 30])
            action = m.group(1)
            d.transfers.append(Transfer(ts=utc(*t.groups()) if t else None, action=action,
                                        files=[x for x in (m.group(2), m.group(3)) if x],
                                        direction="to_endpoint" if action.lower().startswith(("download", "write",
                                                                                               "received"))
                                        else "from_endpoint", source=f.source))
        for v in re.findall(r"TeamViewer\s+(\d+\.\d+\.\d+)", text):
            if v not in d.versions:
                d.versions.append(v)
    for a in sorted(accounts):
        d.controllers.append(Controller(kind="account", value=a, extra={"what": "TeamViewer account in the log"}))
    for ip in remote_ips[:20]:
        d.controllers.append(Controller(kind="remote-ip", value=ip))
    for rid in sorted({s.remote for s in d.sessions if s.remote and s.direction == "incoming"}):
        d.controllers.append(Controller(kind="remote-id", value=rid, extra={"what": "TeamViewer ID that connected"}))
    path, vals = first_value(ev, "SOFTWARE", ["Wow6432Node\\TeamViewer", "TeamViewer"])
    if vals:
        if vals.get("ClientID"):
            d.settings["local_id"] = str(vals["ClientID"])
        if vals.get("Version"):
            d.versions.append(str(vals["Version"]))
    if d.sessions:
        d.notes.append("Connections_incoming.txt times read as UTC; older TeamViewer builds wrote local time.")
    d.sessions.sort(key=lambda s: (s.start is None, s.start))
    return d
