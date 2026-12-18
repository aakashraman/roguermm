"""Parsers for the rest of the top 10 most abused RMMs: SimpleHelp, NetSupport Manager, RustDesk, MeshAgent, Action1.
Sources: docs/RMM-ARTIFACTS.md (CISA AA25-163A, AA25-071A, SANS ISC, Red Canary, RustDesk source, MeshAgent source,
ISC 33400).

Each answers the same questions: who controls the agent (server / gateway / tenant), what the config says about
stealth and unattended access, and what the operator did (sessions, scripts, transfers) where the tool logs it.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from ..model import SourceRef
from . import Command, Controller, Session, ToolDetail, Transfer
from .common import files, first_time, first_value, ips, read_text, utc

HOSTPORT_RE = re.compile(r"\b((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})(?::(\d{2,5}))?\b")
LOG_TS = re.compile(r"(\d{4})[-/](\d{2})[-/](\d{2})[ T](\d{2}):(\d{2}):(\d{2})")


def _server(value: str, kind: str = "server", source=None, extra=None, default_port=None) -> Controller | None:
    v = (value or "").strip().strip('"').strip("'")
    if not v:
        return None
    if "://" in v:
        u = urlparse(v)
        host, port = u.hostname, u.port
    else:
        m = HOSTPORT_RE.search(v)
        if not m:
            return None
        host, port = m.group(1), int(m.group(2)) if m.group(2) else None
    if not host:
        return None
    return Controller(kind=kind, value=host.lower(), port=port or default_port, hosting="self-hosted",
                      extra={**(extra or {}), "bare_ip": bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))},
                      source=source)


def _dedupe(ctrls):
    out, seen = [], set()
    for c in ctrls:
        k = (c.kind, c.value, c.port)
        if c and k not in seen:
            seen.add(k)
            out.append(c)
    return out


# --------------------------------------------------------------------------- SimpleHelp
def simplehelp(ev, inst) -> ToolDetail:
    """serviceconfig.xml <ConnectTo> entries = the SimpleHelp server(s) the agent answers to (CISA AA25-163A)."""
    d = ToolDetail()
    for f in files(ev, r"\\jwrapper-remote access\\jwappssharedconfig\\serviceconfig\.xml$"):
        text = read_text(ev, f, 512 * 1024)
        for m in re.finditer(r"<ConnectTo[^>]*>([^<]+)</ConnectTo>|ConnectTo\s*=\s*\"([^\"]+)\"", text, re.I):
            for part in re.split(r"[,;\s]+", m.group(1) or m.group(2) or ""):
                c = _server(part, source=f.source, extra={"what": "SimpleHelp server (serviceconfig.xml ConnectTo)"})
                if c:
                    d.controllers.append(c)
    for f in files(ev, r"\\(jwrapper-remote access|simplehelp)\\logs?\\[^\\]+\.(log|txt)$"):
        text = read_text(ev, f)
        for ip in ips(text)[:10]:
            d.controllers.append(Controller(kind="remote-ip", value=ip, source=f.source))
        for v in re.findall(r"SimpleHelp\s+(?:version\s+)?v?(\d+\.\d+(?:\.\d+)?)", text, re.I):
            if v not in d.versions:
                d.versions.append(v)
    d.controllers = _dedupe(d.controllers)
    # CISA: after CVE-2024-57727 exploitation, three-letter EXEs (aaa.exe) appeared next to the agent's activity
    odd = [f for f in ev.files if re.fullmatch(r"[a-z]{3}\.exe", (f.path.rsplit("\\", 1)[-1]).lower())
           and "\\windows\\system32\\" not in f.path.lower()]
    if odd:
        d.notes.append("Three-letter executables present (CISA AA25-163A pattern after SimpleHelp exploitation): "
                       + ", ".join(f.path for f in odd[:5]))
    return d


# --------------------------------------------------------------------------- NetSupport Manager / RAT
def netsupport(ev, inst) -> ToolDetail:
    """client32.ini: [HTTP] GatewayAddress / SecondaryGateway (controller), GSK; [Client] silent flags; NSM.LIC."""
    d = ToolDetail()
    for f in files(ev, r"\\client32\.ini$"):
        text = read_text(ev, f, 256 * 1024)
        section, kv = "", {}
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].lower()
            elif "=" in line:
                k, v = line.split("=", 1)
                kv[(section, k.strip().lower())] = v.strip()
        for key in ("gatewayaddress", "secondarygateway"):
            c = _server(kv.get(("http", key), ""), source=f.source, default_port=443,
                        extra={"what": f"NetSupport {key}", "kit_folder": os.path.dirname(f.path)})
            if c:
                d.controllers.append(c)
        gsk = kv.get(("http", "gsk"))
        if gsk:
            d.settings["GSK"] = gsk[:4] + "..." + gsk[-4:] if len(gsk) > 10 else "set"   # a key: show a fragment only
        for flag, silent in (("systray", "0"), ("showuionconnect", "0"), ("silent", "1"), ("silentmode", "1")):
            if kv.get(("client", flag)) == silent:
                d.settings[f"hidden_ui:{flag}"] = silent
        d.settings["config"] = f.path
    for f in files(ev, r"\\nsm\.lic$"):
        lic = dict(re.findall(r"^\s*(\w+)\s*=\s*(.+?)\s*$", read_text(ev, f, 64 * 1024), re.M))
        for k in ("licensee", "serial_no", "serial"):
            v = lic.get(k) or lic.get(k.capitalize())
            if v:
                d.settings[f"license_{k}"] = v[:80]
    kit = [f for f in ev.files if f.path.lower().endswith("\\client32.exe")]
    for f in kit:
        low = f.path.lower()
        if "\\program files" not in low:
            d.notes.append(f"client32.exe outside Program Files: {f.path} (typical NetSupport RAT drop)")
    d.controllers = _dedupe(d.controllers)
    return d


# --------------------------------------------------------------------------- RustDesk
PUBLIC_RUSTDESK = re.compile(r"(^|\.)rustdesk\.com$", re.I)


_IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
# log lines (lab round 3, RustDesk 1.5.3): "[2026-12-06 21:08:47.808468 +00:00] DEBUG [src\server\connection.rs:1507] ..."
RD_LOG_TS = re.compile(r"^\[(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s*([+-])(\d{2}):(\d{2})\]")
RD_OPENED = re.compile(r"#(\d+) Connection opened from " + _IP + r":(\d+)")
RD_CLOSED = re.compile(r"#(\d+) Connection closed:?\s*(.*?)\s*$")
RD_INTRANET = re.compile(r"Handle intranet from " + _IP + r":\d+")      # the peer shares this endpoint's public IP
RD_RELAY = re.compile(r"create_relay requested from " + _IP + r":\d+, relay_server: ([^,\s]+)")
RD_FILE = re.compile(r"new (write|read) File: (.+?)\s*$")               # cm log: write = into the endpoint


def _rd_ts(line):
    from datetime import timedelta
    m = RD_LOG_TS.search(line)
    if not m:
        return None
    y, mo, dd, h, mi, s, sign, oh, om = m.groups()
    off = timedelta(hours=int(oh), minutes=int(om))
    return utc(y, mo, dd, h, mi, s) - (off if sign == "+" else -off)


def _private(ip: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def rustdesk(ev, inst) -> ToolDetail:
    """RustDesk2.toml: rendezvous_server in use, [options] custom-rendezvous-server / relay-server / api-server / key,
    direct-server (direct IP access) / direct-access-port, verification-method, local-ip-addr. RustDesk.toml: id or
    enc_id, password (encrypted). peers\\<id>.toml (outgoing peers).
    Logs (lab round 3, 1.5.3): log\\server: "#N Connection opened from <ip>:<port>." / "#N Connection closed: <why>",
    "Handle intranet from <ip>" (the operator is behind this endpoint's own public IP), "create_relay requested from
    <ip>, relay_server: <host>"; log\\cm: "new write File: <path>" (into the endpoint) / "new read File: <path>"
    (out of it). Times carry their UTC offset."""
    d = ToolDetail()
    for f in files(ev, r"\\rustdesk\\config\\rustdesk2\.toml$"):
        try:
            conf = tomllib.loads(read_text(ev, f, 256 * 1024))
            opts = conf.get("options", {})
        except tomllib.TOMLDecodeError:
            conf = {}
            opts = dict(re.findall(r"^\s*'?([\w-]+)'?\s*=\s*'([^']*)'", read_text(ev, f), re.M))
        for key in ("custom-rendezvous-server", "relay-server", "api-server"):
            c = _server(str(opts.get(key, "")), source=f.source, extra={"what": f"RustDesk {key}"})
            if c:
                if PUBLIC_RUSTDESK.search(c.value):
                    c.hosting = "vendor"
                d.controllers.append(c)
        if opts.get("key"):
            d.settings["server_key"] = str(opts["key"])[:12] + "..."
        if conf.get("rendezvous_server"):
            d.settings["rendezvous_server_in_use"] = str(conf["rendezvous_server"])
        if str(opts.get("direct-server", "")).upper() == "Y":
            d.settings["direct_ip_access"] = f"enabled, port {opts.get('direct-access-port') or 21118}"
            d.settings_source["direct_ip_access"] = f.source
        if opts.get("verification-method"):
            d.settings["verification_method"] = str(opts["verification-method"])
        if opts.get("local-ip-addr"):
            d.settings["endpoint_ip"] = str(opts["local-ip-addr"])
    for f in files(ev, r"\\rustdesk\\config\\rustdesk\.toml$"):
        try:
            conf = tomllib.loads(read_text(ev, f, 256 * 1024))
        except tomllib.TOMLDecodeError:
            conf = {}
        if conf.get("id") or conf.get("enc_id"):
            d.settings["local_id"] = str(conf.get("id") or "(encrypted in RustDesk.toml enc_id)")
        if conf.get("password") or conf.get("salt"):
            d.settings["unattended_password"] = f"permanent password set ({f.path})"
    for f in files(ev, r"\\rustdesk\\config\\peers\\[^\\]+\.toml$"):
        peer = os.path.splitext(f.path.rsplit("\\", 1)[-1])[0]
        d.sessions.append(Session(start=None, end=first_time(f), operator=None, remote=peer, direction="outgoing",
                                  source=f.source))
    opened: dict[str, Session] = {}
    intranet, relays, seen_xfer = [], [], set()
    for f in files(ev, r"\\rustdesk\\log\\(?:(?:server|cm)\\)?[^\\]+\.log$"):
        for line in read_text(ev, f).splitlines():
            ts = _rd_ts(line)
            if m := RD_OPENED.search(line):
                s = Session(start=ts, end=None, operator=None, remote=m.group(2), source=f.source)
                opened[m.group(1)] = s
                d.sessions.append(s)
            elif m := RD_CLOSED.search(line):
                s = opened.get(m.group(1))
                if s and s.end is None:
                    s.end = ts
            elif m := RD_INTRANET.search(line):
                if m.group(1) not in intranet:
                    intranet.append(m.group(1))
            elif m := RD_RELAY.search(line):
                relays.append((m.group(1), m.group(2), f.source))
            elif m := RD_FILE.search(line):
                key = (m.group(1), m.group(2).lower(), ts)
                if key not in seen_xfer:
                    seen_xfer.add(key)
                    into = m.group(1) == "write"
                    d.transfers.append(Transfer(ts=ts, action="received" if into else "sent", files=[m.group(2)],
                                                direction="to_endpoint" if into else "from_endpoint",
                                                source=f.source))
    if intranet:
        d.settings["endpoint_public_ip"] = ", ".join(intranet)
        d.notes.append(f"RustDesk's server saw the operator at {', '.join(intranet)}, this endpoint's own public IP "
                       "(Handle intranet): the operator was behind the same router. Not an outside address to block.")
    for ip, relay, src in relays:
        if PUBLIC_RUSTDESK.search(relay):
            d.settings["relay_used"] = relay + " (RustDesk's public relay)"
        if ip not in intranet:
            d.controllers.append(Controller(kind="remote-ip", value=ip, source=src, extra={
                "what": "operator's public address (relay requested through the rendezvous server)",
                "private": _private(ip)}))
    for ip in dict.fromkeys(s.remote for s in opened.values() if s.remote):
        if ip in intranet:
            continue
        d.controllers.append(Controller(kind="remote-ip", value=ip, source=opened[next(k for k, s in opened.items()
                                                                                      if s.remote == ip)].source,
                                        extra={"what": "address the session came from (the operator's on a direct "
                                                       "connection)", "private": _private(ip)}))
        if _private(ip):
            d.notes.append(f"Sessions came from {ip}, a private address: the operator was inside this network, on a "
                           "VPN, or on another host here.")
    if d.settings.get("direct_ip_access"):
        d.notes.append(f"Direct IP access is {d.settings['direct_ip_access']}: RustDesk accepts connections straight "
                       "to this host, without RustDesk's servers.")
    if not any(c.kind == "server" for c in d.controllers):
        used = d.settings.get("rendezvous_server_in_use", "rs-ny.rustdesk.com")
        d.notes.append(f"No custom server in RustDesk2.toml: the public RustDesk servers ({used}) are used.")
    d.controllers = _dedupe(d.controllers)
    d.sessions.sort(key=lambda s: (s.start is None and s.end is None, s.start or s.end))
    d.transfers.sort(key=lambda t: (t.ts is None, t.ts))
    return d


# --------------------------------------------------------------------------- MeshAgent / MeshCentral
def meshagent(ev, inst) -> ToolDetail:
    """<agent>.msh: MeshServer=wss://host:port/agent.ashx, MeshID, ServerID, MeshName. The file sits next to the
    agent binary, which attackers rename: any .msh in the evidence is read, then tied to this instance."""
    d = ToolDetail()
    for f in files(ev, r"\.msh$"):
        kv = dict(re.findall(r"^\s*(\w+)\s*=\s*(.+?)\s*$", read_text(ev, f, 64 * 1024), re.M))
        c = _server(kv.get("MeshServer", ""), source=f.source,
                    extra={"what": "MeshCentral server (.msh MeshServer)", "mesh_name": kv.get("MeshName"),
                           "mesh_id": (kv.get("MeshID") or "")[:40] or None,
                           "server_id": (kv.get("ServerID") or "")[:24] or None})
        if c:
            d.controllers.append(c)
        if f.path.rsplit("\\", 1)[-1].lower() != "meshagent.msh":
            d.notes.append(f"Renamed agent: {f.path} (default name is MeshAgent.msh next to MeshAgent.exe)")
        folder = f.path.rsplit("\\", 1)[0].lower()
        for s in ev.services:                    # the (renamed) service that runs the agent from this folder
            exe = (s.exe or "").lower()
            if exe.startswith(folder + "\\"):
                d.settings.setdefault("agent_service", f"{s.name} -> {s.exe}")
                if s.name.lower() != "mesh agent":
                    d.notes.append(f"Service '{s.name}' runs the agent from the .msh folder: renamed from "
                                   "'Mesh Agent' (Storm-2570 tradecraft)")
                    d.persistence.append((f"renamed MeshAgent service '{s.name}'", s.source))
                if inst is not None and not any(h.kind == "service" and h.record is s for h in inst.hits):
                    from ..engine.detect import Hit          # the renamed service is this agent: give the instance
                    inst.hits.append(Hit(inst.tool.id, "service", "strong", s.last_write,   # its service and exe
                                         f"service {s.name} ({s.start_label}) -> {s.exe}", s.source, s.exe,
                                         None, s))
    # HKLM\SOFTWARE\Open Source\<service name>: MeshServerUrl, the same server as the .msh (second source)
    names = ["Mesh Agent"] + [v.split(" -> ")[0] for k, v in d.settings.items() if k == "agent_service"]
    for name in dict.fromkeys(names):
        path, vals = first_value(ev, "SOFTWARE", [f"Open Source\\{name}", f"WOW6432Node\\Open Source\\{name}"])
        if vals:
            get = {k.lower(): v for k, v in vals.items()}
            src = SourceRef(ev.sources.get("SOFTWARE", "SOFTWARE"), path)
            c = _server(str(get.get("meshserverurl") or ""), source=src,
                        extra={"what": "MeshCentral server (registry MeshServerUrl)"})
            if c:
                if not any(x.value == c.value for x in d.controllers):
                    d.notes.append(f"Registry MeshServerUrl names {c.value} but no .msh does: the .msh is missing or "
                                   "was changed")
                d.controllers.append(c)
            if get.get("nodeid"):
                d.settings["node_id"] = str(get["nodeid"])[:64]
    _mesh_install_and_shells(ev, d)
    d.controllers = _dedupe(d.controllers)
    return d


MESH_TASK = re.compile(r"\\MeshUserTask$", re.I)
MESH_USERID = re.compile(r"<UserId>\s*([^<]+?)\s*</UserId>", re.I)


def _mesh_install_and_shells(ev, d: ToolDetail) -> None:
    """The install (<agent>.exe -fullinstall, from wherever it was staged) and every shell opened from the console.
    MeshCentral starts a shell through a scheduled task it creates, runs and deletes within ~35 ms: \\MeshUserTask
    (4698 / 4699, or TaskScheduler 106 / 141). The task's UserId says which shell: S-1-5-18 = Admin Shell (SYSTEM),
    a user SID = User Shell as that user. Each one is a session; its commands are the agent's cmd / powershell
    children (RR-H01)."""
    from ..util import is_user_writable
    shells, seen = [], []
    for e in ev.events:
        prov = e.provider.lower()
        if (prov == "microsoft-windows-security-auditing" and e.event_id == 4688) or \
                (prov == "microsoft-windows-sysmon" and e.event_id == 1):
            cmd = str(e.data.get("CommandLine") or "")
            if re.search(r"(?:^|\s)-{1,2}fullinstall\b", cmd, re.I):
                img = str(e.data.get("NewProcessName") or e.data.get("Image") or "")
                d.settings.setdefault("installed_with", f"{img} -fullinstall at {e.ts:%Y-%m-%d %H:%M:%S} UTC"
                                      if e.ts else f"{img} -fullinstall")
                if is_user_writable(img):
                    d.notes.append(f"Agent installed from a user-writable folder: {img} (staged, not an IT "
                                   "deployment path)")
            continue
        name = str(e.data.get("TaskName") or "")
        if not MESH_TASK.search(name):
            continue
        if prov == "microsoft-windows-security-auditing" and e.event_id == 4698:
            m = MESH_USERID.search(str(e.data.get("TaskContent") or ""))
            who = m.group(1) if m else None
        elif prov == "microsoft-windows-taskscheduler" and e.event_id == 106:
            who = str(e.data.get("UserContext") or "") or None
        else:
            continue                                  # 4699 / 141: the deletion, ~35 ms later
        if e.ts and any(abs((e.ts - t).total_seconds()) <= 2 for t in seen):
            continue                                  # the same shell in Security and TaskScheduler
        seen.append(e.ts)
        system = (who or "").upper() in ("S-1-5-18", "SYSTEM", "NT AUTHORITY\\SYSTEM")
        user = None if system else (ev.sid_profiles.get(who or "", "").rsplit("\\", 1)[-1] or who)
        label = "Admin Shell as SYSTEM" if system else f"User Shell as {user or 'the logged-on user'}"
        shells.append(label)
        d.sessions.append(Session(start=e.ts, end=None, operator=None, remote=None, source=e.source,
                                  auth=f"{label} (MeshUserTask, {e.event_id})"))
    if shells:
        counts = {s: shells.count(s) for s in dict.fromkeys(shells)}
        d.settings["console_shells"] = ", ".join(f"{k} x{v}" for k, v in counts.items())


# --------------------------------------------------------------------------- Action1
# Agent 6.1 log lines (lab round 4): "261207 02:27:03+0000[1,31601914] <message>" = yymmdd HH:MM:SS+zone [thread]
A1_LINE = re.compile(r"^(\d{2})(\d{2})(\d{2}) (\d{2}):(\d{2}):(\d{2})([+-]\d{4})\[[^\]]*\]\s?(.*)$")
A1_CORE = re.compile(r"Starting CoreMain\. Customer ID: ([0-9a-f-]{36}), service ID: ([0-9a-f-]{36}), "
                     r"computer name: ([^,]+), full version: ([\d.]+)", re.I)
A1_SERVER = re.compile(r"Use address to server connection: ([A-Za-z0-9.-]+)(?::(\d+))?")
A1_MSG = re.compile(r"^(.{0,80}?)(\{.*\})\s*$")


def _a1_ts(m) -> datetime | None:
    yy, mo, dd, hh, mi, ss, off = m.groups()[:7]
    try:
        local = datetime(2000 + int(yy), int(mo), int(dd), int(hh), int(mi), int(ss))
    except ValueError:
        return None
    sign = -1 if off[0] == "-" else 1
    shift = timedelta(hours=int(off[1:3]), minutes=int(off[3:5])) * sign
    return (local - shift).replace(tzinfo=timezone.utc)


def _a1_scripts(obj, out: list) -> None:
    """Every object in an agent message that carries PowerShell to run: data sources (COMMAND_S), rules, batches."""
    if isinstance(obj, dict):
        if isinstance(obj.get("script_text"), str):
            out.append(obj)
        for v in obj.values():
            _a1_scripts(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _a1_scripts(v, out)


def action1(ev, inst) -> ToolDetail:
    """Action1 agent 6.1 (lab round 4, docs/LAB-VALIDATION.md):
    HKLM\\SOFTWARE\\WOW6432Node\\Action1\\Agent CustomerId (tenant; the same key holds the agent's PrivateKey, never
    read out); logs\\action1_log_*.log: 'Starting CoreMain. Customer ID, service ID, computer name, full version',
    'Use address to server connection: server.<region>.action1.com:443' (Action1's cloud, not a block target), and the
    JSON the console sends. Every script the agent runs arrives as an object with script_text: the console's own
    inventory queries are marked "builtin": "yes" (Installed Software, Antivirus Status...), anything else was written
    in the console (a custom data source or script) and is the operator's. The agent feeds scripts to
    'powershell -Command -' over stdin, so 4688 never shows them: the log is where the text is.
    first_install (install time) and previousUser.txt (last logged-on user) sit next to the agent.
    Action1 is also a known daisy-chain launcher (rogue ScreenConnect MSIs): the generic RR-P03 hunt ties it in."""
    d = ToolDetail()
    path, vals = first_value(ev, "SOFTWARE", ["Wow6432Node\\Action1\\Agent", "Action1\\Agent", "Action1"])
    if vals:
        get = {k.lower(): v for k, v in vals.items()}
        if get.get("customerid"):
            d.controllers.append(Controller(kind="tenant", value=str(get["customerid"]).lower(),
                                            extra={"what": "Action1 organisation (CustomerId)"},
                                            source=SourceRef(ev.sources.get("SOFTWARE", "SOFTWARE"), path)))
    for f in files(ev, r"\\windows\\action1\\scripts\\[^\\]+\.(ps1|cmd|bat|vbs)$"):
        text = read_text(ev, f, 16 * 1024).strip()
        if text:
            d.commands.append(Command(ts=first_time(f), text=text, via="Action1 pushed script", source=f.source))
    for f in files(ev, r"\\windows\\action1\\first_install$"):
        m = LOG_TS.search(read_text(ev, f, 4096))
        if m:
            d.settings["installed_at"] = f"{utc(*m.groups()).strftime('%Y-%m-%d %H:%M:%S')} UTC (first_install)"
            d.settings_source["installed_at"] = f.source
    for f in files(ev, r"\\windows\\action1\\previoususer\.txt$"):
        user = read_text(ev, f, 1024).strip()
        if user:
            d.settings["last_logged_on_user"] = user
            d.settings_source["last_logged_on_user"] = f.source
    builtin_runs, builtin_names, seen = 0, [], set()
    for f in sorted(files(ev, r"\\windows\\action1\\logs\\[^\\]+\.log$"), key=lambda x: x.path):
        text = read_text(ev, f)
        for m in re.finditer(r"customer[_ ]?id\W{1,3}([0-9a-f-]{16,})", text, re.I):
            d.controllers.append(Controller(kind="tenant", value=m.group(1).lower(),
                                            extra={"what": "Action1 organisation (log)"}, source=f.source))
        for line in text.splitlines():
            lm = A1_LINE.match(line)
            ts = _a1_ts(lm) if lm else None
            msg = lm.group(8) if lm else line
            if (m := A1_CORE.search(msg)):
                d.settings["agent_id"] = m.group(2)
                d.settings["agent_computer_name"] = m.group(3).strip()
                if m.group(4) not in d.versions:
                    d.versions.append(m.group(4))
                continue
            if (m := A1_SERVER.search(msg)):
                host, port = m.group(1).lower(), m.group(2)
                where = f"{host}:{port}" if port else host
                if host.endswith(".action1.com"):
                    region = host.split(".")[1] if host.count(".") >= 3 else None
                    d.settings["cloud_server"] = where + (f" (Action1 cloud, region {region})" if region else
                                                          " (Action1 cloud)")
                    d.settings_source["cloud_server"] = f.source
                else:                                # Action1 is cloud-only: any other server is not the vendor's
                    c = _server(where, source=f.source, extra={"what": "server the Action1 agent connects to "
                                                                       "(not *.action1.com)"})
                    if c:
                        d.controllers.append(c)
                continue
            jm = A1_MSG.match(msg)
            if jm and "script_text" in jm.group(2):
                try:
                    obj = json.loads(jm.group(2))
                except ValueError:
                    continue
                found: list = []
                _a1_scripts(obj, found)
                for s in found:
                    name = str(s.get("name") or s.get("id") or "unnamed")
                    if str(s.get("builtin", "")).lower() == "yes":
                        if "COMMAND_S" in jm.group(1):
                            builtin_runs += 1
                            if name not in builtin_names:
                                builtin_names.append(name)
                        continue
                    key = (name, s["script_text"])
                    if key in seen:
                        continue
                    seen.add(key)
                    kind = jm.group(1).strip().rstrip(":").strip() or "agent message"
                    d.commands.append(Command(ts=ts, text=f"{name}: {s['script_text'].strip()}"[:4000],
                                              via=f"Action1 console script, not built-in ({kind})", source=f.source))
                continue
            if "{" not in line and re.search(r"deploy|install|package|script|msi", line, re.I) \
                    and re.search(r"\.(msi|exe|ps1)\b", line, re.I) and not lm:
                t = LOG_TS.search(line)
                d.commands.append(Command(ts=utc(*t.groups()) if t else None, text=line.strip()[:300],
                                          via="Action1 log (deployment)", source=f.source))
    if builtin_runs:
        d.settings["builtin_queries"] = (f"{builtin_runs} run(s) of {len(builtin_names)} built-in inventory "
                                         f"queries ({', '.join(builtin_names[:5])}{', ...' if len(builtin_names) > 5 else ''})")
    d.controllers = _dedupe(d.controllers)
    d.commands.sort(key=lambda c: (c.ts is None, c.ts))
    return d
