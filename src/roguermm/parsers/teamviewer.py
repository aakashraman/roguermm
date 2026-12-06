"""TeamViewer. Sources: docs/RMM-ARTIFACTS.md#teamviewer (lab-confirmed on 15.84.6, round 2).

  Connections_incoming.txt   tab-separated: remote ID, remote name, start, end (dd-MM-yyyy HH:mm:ss), local user,
                             type, GUID. Connections.txt (AppData) = outgoing sessions from this host
  TeamViewer*_Logfile*.log   account e-mails (LoginService), the operator's address when the session is direct
                             ("UDPv4: punch received a=<ip>:<port>"), TeamViewer's own servers (port 5938 routers and
                             keepalive: vendor infrastructure, never the operator), file transfers:
                               15.x  "HandleIncomingTransferNewFile: Receiving file "<path>""      into the endpoint
                                     "LogReceiveFileFinished: sourcePath: "<name>", targetPath: "<path>""
                                     "SendFilesToParticipant::Send: Send file <n> (<name>)"       out of the endpoint
                                     "LogSendFileFinished: sourcePath: "<path>""
                               older "Download from" = to the endpoint, "Send file <path>" = from the endpoint
  HKLM\\SOFTWARE\\(WOW6432Node\\)TeamViewer   ClientID (this host's TeamViewer ID), Version
Session times are UTC in 15.84 (lab round 2, VM in UTC); older builds wrote local time.
"""

from __future__ import annotations

import ipaddress
import ntpath
import re
from datetime import timedelta

from . import Controller, Session, ToolDetail, Transfer
from .common import emails, files, first_value, read_text, utc

TV_DATE = re.compile(r"(\d{2})-(\d{2})-(\d{4}) (\d{2}):(\d{2}):(\d{2})")
LOG_TS = re.compile(r"^(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})")
IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
XFER_RE = re.compile(r"(Download from|Send file|Write file|Received file|Sending file)\b[^A-Za-z\r\n]*"
                     r"\"?([A-Za-z]:\\[^\"\r\n]+?)\"?(?:\s+to\s+\"?([A-Za-z]:\\[^\"\r\n]+?)\"?)?\s*(?:\(|$)", re.I | re.M)
# 15.x classical file transfer (lab round 2, 15.84.6)
IN_START = re.compile(r"HandleIncomingTransferNewFile: Receiving file \"([^\"]+)\"")
IN_DONE = re.compile(r"LogReceiveFileFinished: sourcePath: \"([^\"]*)\", targetPath: \"([^\"]+)\"")
OUT_START = re.compile(r"SendFilesToParticipant::Send: Send file \d+ \(([^)\r\n]+)\)")
OUT_DONE = re.compile(r"LogSendFileFinished: sourcePath: \"([^\"]+)\"")
# the operator's own address: a direct (hole-punched) UDP session. Relayed sessions show only TeamViewer's router.
PUNCH = re.compile(r"punch received a=" + IP + r":(\d+)")
# TeamViewer's servers: routers and keepalive / master servers on 5938
SERVER_RES = [re.compile(r"Connecting to endpoint " + IP + r":(\d+)"),
              re.compile(r"KeepAlive-Connection initialized with ID \d+ \(IP: " + IP + r"\)"),
              re.compile(r"proxy -- IP " + IP),
              re.compile(r"Router: ID=\d+, IP-address=\"" + IP + r"\"")]
OWN_IP = re.compile(r"^IP:\s+" + IP + r"\s*$", re.M)          # the log header's network section: this endpoint


def _ts(text):
    m = TV_DATE.search(text or "")
    if not m:
        return None
    dd, mm, yy, h, mi, s = m.groups()
    return utc(yy, mm, dd, h, mi, s)


def _line_ts(text, pos):
    start = text.rfind("\n", 0, pos) + 1
    t = LOG_TS.search(text[start:start + 30])
    return utc(*t.groups()) if t else None


def _private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _transfers_15(text, source) -> list[Transfer]:
    """One transfer per file: started lines paired with finished lines (into the endpoint by target path, out of it by
    file name)."""
    got: dict[tuple[str, str], dict] = {}

    def note(direction, key, path, ts, done):
        x = got.setdefault((direction, key.lower()), {"path": path, "ts": ts, "done": False})
        if ":\\" in path:
            x["path"] = path
        if done:
            x["done"], x["ts"] = True, ts or x["ts"]

    for m in IN_START.finditer(text):
        note("to_endpoint", m.group(1), m.group(1), _line_ts(text, m.start()), False)
    for m in IN_DONE.finditer(text):
        note("to_endpoint", m.group(2), m.group(2), _line_ts(text, m.start()), True)
    for m in OUT_START.finditer(text):
        note("from_endpoint", m.group(1).strip(), m.group(1).strip(), _line_ts(text, m.start()), False)
    for m in OUT_DONE.finditer(text):
        note("from_endpoint", ntpath.basename(m.group(1)), m.group(1), _line_ts(text, m.start()), True)
    out = []
    for (direction, _k), x in got.items():
        verb = "received" if direction == "to_endpoint" else "sent"
        out.append(Transfer(ts=x["ts"], action=f"{verb} " + ("finished" if x["done"] else "started, not finished"),
                            files=[x["path"]], direction=direction, source=source))
    return out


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
    accounts, servers, own, punches = set(), [], set(), []
    for f in files(ev, r"\\teamviewer\\teamviewer\d*_logfile(_old)?\.log$"):
        text = read_text(ev, f)
        accounts.update(emails(text))
        own.update(OWN_IP.findall(text))
        for rx in SERVER_RES:
            for m in rx.finditer(text):
                if m.group(1) not in servers:
                    servers.append(m.group(1))
        for m in PUNCH.finditer(text):
            punches.append((m.group(1), int(m.group(2)), _line_ts(text, m.start()), f.source))
        seen = set()
        for t in _transfers_15(text, f.source):
            seen.add((t.direction, ntpath.basename(t.files[0]).lower()))
            d.transfers.append(t)
        for m in XFER_RE.finditer(text):
            action = m.group(1)
            paths = [x for x in (m.group(2), m.group(3)) if x]
            direction = "to_endpoint" if action.lower().startswith(("download", "write", "received")) \
                else "from_endpoint"
            if (direction, ntpath.basename(paths[0]).lower()) in seen:
                continue
            d.transfers.append(Transfer(ts=_line_ts(text, m.start()), action=action, files=paths,
                                        direction=direction, source=f.source))
        for v in re.findall(r"TeamViewer\s+(\d+\.\d+\.\d+)", text):
            if v not in d.versions:
                d.versions.append(v)
    for a in sorted(accounts):
        d.controllers.append(Controller(kind="account", value=a, extra={"what": "TeamViewer account in the log"}))
    incoming = [s for s in d.sessions if s.direction == "incoming"]
    by_ip: dict[str, Controller] = {}
    for ip, port, ts, src in punches:
        if ip in own or ip in servers:
            continue
        ids = [s.remote for s in incoming if ts and s.start and s.start - timedelta(minutes=2) <= ts
               and (s.end is None or ts <= s.end)]
        c = by_ip.get(ip)
        if c is None:
            c = by_ip[ip] = Controller(kind="remote-ip", value=ip, port=port, source=src, extra={
                "what": "operator's address: direct TeamViewer connection (UDP punch received)",
                "teamviewer_ids": [], "private": _private(ip)})
            d.controllers.append(c)
        for rid in ids:
            if rid not in c.extra["teamviewer_ids"]:
                c.extra["teamviewer_ids"].append(rid)
    for rid in sorted({s.remote for s in incoming if s.remote}):
        d.controllers.append(Controller(kind="remote-id", value=rid, extra={"what": "TeamViewer ID that connected"}))
    path, vals = first_value(ev, "SOFTWARE", ["Wow6432Node\\TeamViewer", "TeamViewer"])
    if vals:
        if vals.get("ClientID"):
            d.settings["local_id"] = str(vals["ClientID"])
        if vals.get("Version"):
            d.versions.append(str(vals["Version"]))
    if own:
        d.settings["endpoint_ip"] = ", ".join(sorted(own))
    if servers:
        d.settings["teamviewer_servers"] = ", ".join(servers[:12]) + (f" (+{len(servers) - 12})"
                                                                       if len(servers) > 12 else "")
        d.notes.append(f"{len(servers)} TeamViewer server address(es) in the log (routers and keepalive on 5938): "
                       "TeamViewer's own infrastructure, not the operator. They are not block targets.")
    for c in by_ip.values():
        who = ", ".join(c.extra["teamviewer_ids"]) or "an unmatched session"
        d.notes.append(f"Session from TeamViewer ID {who} came directly from {c.value} (UDP punch received): the "
                       "operator's own address" + (", a private one: the operator was inside this network, on a "
                                                   "VPN, or on another host here." if c.extra["private"] else "."))
    if incoming and not by_ip:
        d.notes.append("No direct connection in the log: the sessions went through TeamViewer's routers, so the "
                       "operator's IP is not recorded on this host. Pivot on the remote ID instead.")
    if d.sessions:
        d.notes.append("Connections_incoming.txt times read as UTC; older TeamViewer builds wrote local time.")
    d.sessions.sort(key=lambda s: (s.start is None, s.start))
    d.transfers.sort(key=lambda t: (t.ts is None, t.ts))
    return d
