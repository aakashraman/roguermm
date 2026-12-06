"""AnyDesk. Sources: docs/RMM-ARTIFACTS.md#anydesk. Formats checked in the lab on AnyDesk 9.8.5 (service install,
2026-12-06; operators AnyDesk 8.1.1 Linux and 8.3.0 mobile).

  connection_trace.txt   incoming sessions, one per line (UTF-16LE, no BOM): direction, "YYYY-MM-DD, HH:MM", auth
                         (User = accepted on screen, Passwd = unattended password, Token = saved login), remote ID,
                         alias. ProgramData = service, AppData = portable
  ad_svc.trace           service log: "Accepting from <ID>", "Logged in from <IP>:<port> on relay <id>" (the
                         participant's public IP), "Authenticated by local user" / "with correct passphrase of profile
                         '<p>'", "Session closed locally|by remote side", "External address: <IP>" (THIS endpoint's own
                         public IP: never the attacker's), "* Version x.y.z"
  ad.trace               user / portable log: "Incoming session request: <alias> (<ID>)", "Remote version: x.y.z"
  file_transfer_trace    "File Manager<TAB>YYYY-MM-DD, HH:MM<TAB>start|finish<TAB>upload|download<TAB>'name' (~N B out
                         of N B)" (UTF-16LE, no BOM). Seen from the endpoint: upload = file OUT, download = file IN.
                         File name only, no folder
  *.conf                 ad.anynet.id / alias (local ID), ad.anynet.pwd_hash (service.conf) or
                         ad.security.permission_profiles._unattended_access.pwd (system.conf): unattended password set
  4688 / Sysmon 1        AnyDesk.exe --set-password (unattended password set from the command line; the password is
                         either after the switch or echoed into it: both are redacted)
Times are read as UTC: the lab VM ran on UTC, so whether 9.8.5 writes local time on other machines is still open.
"""

from __future__ import annotations

import re
from datetime import timedelta

from ..util import redact_secrets
from . import Command, Controller, Session, ToolDetail, Transfer
from .common import files, first_time, read_text, utc

CONN_RE = re.compile(r"^\s*(Incoming|Outgoing)\s+(\d{4})-(\d{2})-(\d{2}),\s*(\d{2}):(\d{2})\s+(\w+)\s+(\S+)(?:\s+(\S+))?",
                     re.I | re.M)
TRACE_TS = re.compile(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})")
EXTERNAL_RE = re.compile(r"External address:\s*((?:\d{1,3}\.){3}\d{1,3})", re.I)
LOGGED_RE = re.compile(r"Logged in from\s*((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?(?:\s+on relay\s+([^\s.]+))?", re.I)
ACCEPT_RE = re.compile(r"Accepting from (\d{6,12})\b", re.I)
REQUEST_RE = re.compile(r"Incoming session request:\s*(.*?)\s*\((\d{6,12})\)", re.I)
AUTH_RE = re.compile(r"\bAuthenticated (.+?)\.?\s*$", re.I)
CLOSED_RE = re.compile(r"Session closed (locally|by remote side)|session (?:ended|terminated)", re.I)
VERSION_RE = re.compile(r"(?:AnyDesk (?:Windows )?|\*\s*Version\s+)(\d+\.\d+\.\d+)", re.I)
REMOTE_VER_RE = re.compile(r"Remote version:\s*(\d+\.\d+\.\d+)", re.I)
FT_RE = re.compile(r"^\s*File Manager\s+(\d{4})-(\d{2})-(\d{2}),\s*(\d{2}):(\d{2})\s+(start|finish)\s+(upload|download)\s+"
                   r"'(.+?)'\s*(?:\(~?\s*([^)]*?)\s+out of\s+([^)]*?)\))?\s*$", re.I)
XFER_RE = re.compile(r"\b(upload|download)\b.*?([A-Za-z]:\\[^\r\n'\"]+)", re.I)    # older builds: full path
CONF_RE = re.compile(r"^\s*(ad\.anynet\.(?:id|alias|pwd_hash)|ad\.security\.permission_profiles\.[^.=\s]+\.pwd)\s*=\s*(.*)$",
                     re.I | re.M)


def _auth(text: str) -> str:
    t = text.lower()
    if "local user" in t:
        return "User"
    if "passphrase" in t or "password" in t:
        return "Passwd"
    if "token" in t:
        return "Token"
    return text[:40]


def _trace_sessions(text: str, source) -> tuple[list[dict], set[str], list[str], dict[str, str]]:
    """Sessions in one trace file, the endpoint's own public IPs, AnyDesk versions, remote client versions by ID."""
    sessions, own_ips, versions, remote_versions = [], set(), [], {}
    for line in text.splitlines():
        t = TRACE_TS.search(line)
        ts = utc(*t.groups()) if t else None
        if m := EXTERNAL_RE.search(line):
            own_ips.add(m.group(1))
        if (m := ACCEPT_RE.search(line)) or (m := REQUEST_RE.search(line)):
            rid = m.group(1) if m.re is ACCEPT_RE else m.group(2)
            sessions.append({"start": ts, "id": rid, "ip": None, "relay": None, "auth": None, "end": None,
                             "source": source})
            continue
        last = sessions[-1] if sessions and sessions[-1]["end"] is None else None
        if (m := REMOTE_VER_RE.search(line)) and sessions:
            remote_versions.setdefault(sessions[-1]["id"], m.group(1))
        elif (m := VERSION_RE.search(line)) and m.group(1) not in versions:
            versions.append(m.group(1))
        if last is None:
            continue
        if m := LOGGED_RE.search(line):
            last["ip"], last["relay"] = m.group(1), m.group(2)
        elif m := AUTH_RE.search(line):
            last["auth"] = _auth(m.group(1))
        elif CLOSED_RE.search(line) or "socket was closed remotely" in line.lower():
            last["end"] = ts
    return sessions, own_ips, versions, remote_versions


def _merge(found: list[dict]) -> list[dict]:
    """ad_svc.trace and ad.trace both log the same session (lab: 1.3 s apart): one per remote ID, merged only across
    files and within 15 s, so two real sessions from the same ID a minute apart stay two."""
    out: list[dict] = []
    for s in sorted(found, key=lambda x: (x["start"] is None, x["start"])):
        twin = next((o for o in out if o["id"] == s["id"] and o["start"] and s["start"] and o["source"] != s["source"]
                     and abs((o["start"] - s["start"]).total_seconds()) <= 15), None)
        if twin is None:
            out.append(dict(s))
        else:
            for k in ("ip", "relay", "auth", "end"):
                twin[k] = twin[k] or s[k]
    return out


def _transfers(text: str, f) -> list[Transfer]:
    out, pending = [], {}
    for line in text.splitlines():
        m = FT_RE.match(line)
        if not m:
            old = XFER_RE.search(line)
            if old:
                t = TRACE_TS.search(line)
                out.append(Transfer(ts=utc(*t.groups()) if t else first_time(f), action=old.group(1).lower(),
                                    files=[old.group(2).strip()], source=f.source,
                                    direction="from_endpoint" if old.group(1).lower() == "upload" else "to_endpoint"))
            continue
        y, mo, da, h, mi, phase, word, name, done, total = m.groups()
        key = (word.lower(), name)
        if phase.lower() == "start":
            pending[key] = utc(y, mo, da, h, mi)
            continue
        size = f", {total.strip()}" if total else ""
        out.append(Transfer(ts=pending.pop(key, None) or utc(y, mo, da, h, mi),
                            action=f"AnyDesk File Manager {word.lower()} finished{size}", files=[name],
                            direction="from_endpoint" if word.lower() == "upload" else "to_endpoint", source=f.source))
    for (word, name), ts in pending.items():                       # started, never finished (cancelled or cut off)
        out.append(Transfer(ts=ts, action=f"AnyDesk File Manager {word} started, not finished", files=[name],
                            direction="from_endpoint" if word == "upload" else "to_endpoint", source=f.source))
    return out


def parse(ev, inst) -> ToolDetail:
    d = ToolDetail()
    portable = not inst.services
    for f in files(ev, r"\\anydesk\\connection_trace\.txt$"):
        for m in CONN_RE.finditer(read_text(ev, f)):
            direction, y, mo, da, h, mi, auth, rid, alias = m.groups()
            d.sessions.append(Session(start=utc(y, mo, da, h, mi), end=None, operator=alias if alias != rid else None,
                                      remote=rid, auth=auth, direction=direction.lower(), source=f.source))

    found, own_ips, remote_versions = [], set(), {}
    for f in files(ev, r"\\anydesk\\(ad_svc|ad)\.trace(\.old)?$"):
        s, ips, vers, rv = _trace_sessions(read_text(ev, f), f.source)
        found += s
        own_ips |= ips
        for v in vers:
            if v not in d.versions:
                d.versions.append(v)
        for k, v in rv.items():
            remote_versions.setdefault(k, v)
    traced = _merge(found)

    # connection_trace has minute resolution: refine each session with the trace (start to the second, end, IP)
    ip_of: dict[int, str] = {}
    for s in d.sessions:
        # "10:02" in connection_trace = a trace start between 10:02:00 and 10:02:59 (a few seconds of slack)
        near = [t for t in traced if t["id"] == s.remote and t["start"] and s.start
                and timedelta(seconds=-5) <= t["start"] - s.start <= timedelta(seconds=65)]
        twin = min(near, key=lambda t: abs((t["start"] - s.start).total_seconds()), default=None)
        if twin:
            traced.remove(twin)
            s.start, s.end = twin["start"], twin["end"]
            s.auth = s.auth or twin["auth"]
            if twin["ip"]:
                ip_of[id(s)] = twin["ip"]
    for t in traced:                                                   # sessions the connection_trace lacks
        s = Session(start=t["start"], end=t["end"], operator=None, remote=t["id"], auth=t["auth"], source=t["source"])
        if t["ip"]:
            ip_of[id(s)] = t["ip"]
        d.sessions.append(s)
    if traced and any(files(ev, r"\\anydesk\\connection_trace\.txt$")):
        d.notes.append(f"{len(traced)} session(s) are in the AnyDesk trace but not in connection_trace.txt "
                       "(lines removed, or a different AnyDesk install wrote them).")

    remote_ips: dict[str, Controller] = {}
    for s in d.sessions:
        ip = ip_of.get(id(s))
        if not ip:
            continue
        if ip in own_ips:
            note = (f"Session from AnyDesk ID {s.remote} came from {ip}, the same public IP this endpoint uses "
                    "(External address): the operator was on the same network or behind the same NAT. Not an "
                    "outside address to block.")
            if note not in d.notes:
                d.notes.append(note)
            continue
        c = remote_ips.setdefault(ip, Controller(kind="remote-ip", value=ip, extra={"first_seen": str(s.start)},
                                                 source=s.source))
        c.extra.setdefault("anydesk_ids", [])
        if s.remote and s.remote not in c.extra["anydesk_ids"]:
            c.extra["anydesk_ids"].append(s.remote)
    if own_ips:
        d.settings["endpoint_public_ip"] = ", ".join(sorted(own_ips))
    d.controllers.extend(remote_ips.values())
    for rid in sorted({s.remote for s in d.sessions if s.remote}):
        extra = {"what": "AnyDesk ID that connected"}
        if remote_versions.get(rid):
            extra["client_version"] = remote_versions[rid]
        d.controllers.append(Controller(kind="remote-id", value=rid, extra=extra))

    for f in files(ev, r"\\anydesk\\file_transfer_trace\.txt$"):
        d.transfers += _transfers(read_text(ev, f), f)
    d.transfers.sort(key=lambda t: (t.ts is None, t.ts))

    for f in files(ev, r"\\anydesk\\(service|system|user)\.conf$"):
        for k, v in CONF_RE.findall(read_text(ev, f)):
            k = k.lower()
            if v.strip() and (k == "ad.anynet.pwd_hash" or k.endswith(".pwd")):
                d.settings.setdefault("unattended_password", f"configured ({f.path})")
                d.settings_source.setdefault("unattended_password", f.source)
            elif k == "ad.anynet.id" and v.strip():
                d.settings.setdefault("local_id", v.strip())
            elif k == "ad.anynet.alias" and v.strip():
                d.settings.setdefault("local_alias", v.strip())

    for e in ev.events:
        if e.event_id in (4688, 1):
            cmd = str(e.data.get("CommandLine") or "")
            if "anydesk" in cmd.lower() and "--set-password" in cmd.lower():
                # the password is on the command line: never copy it into a report
                safe = redact_secrets(re.sub(r"(--set-password).*", r"\1 <redacted>", cmd, flags=re.I))[:300]
                d.settings.setdefault("unattended_password_set_by_command", safe)
                d.commands.append(Command(ts=e.ts, text=safe, via=f"event {e.event_id}", source=e.source,
                                          kind="config"))
    if portable:
        d.notes.append("No AnyDesk service: portable use (artifacts under the user's AppData).")
    d.sessions.sort(key=lambda s: (s.start is None, s.start))
    return d
