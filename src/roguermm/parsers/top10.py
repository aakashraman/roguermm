"""Parsers for the rest of the top 10 most abused RMMs: SimpleHelp, NetSupport Manager, RustDesk, MeshAgent, Action1.
Sources: docs/RMM-ARTIFACTS.md (CISA AA25-163A, SANS ISC, Red Canary, RustDesk source, MeshAgent source, ISC 33400).

Each answers the same questions: who controls the agent (server / gateway / tenant), what the config says about
stealth and unattended access, and what the operator did (sessions, scripts, transfers) where the tool logs it.
"""

from __future__ import annotations

import os
import re
import tomllib
from urllib.parse import urlparse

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
    d.controllers = _dedupe(d.controllers)
    return d


# --------------------------------------------------------------------------- Action1
def action1(ev, inst) -> ToolDetail:
    """HKLM\\SOFTWARE\\Action1\\Agent CustomerId (tenant); C:\\Windows\\Action1\\scripts\\ (pushed scripts, full text);
    logs. Action1 is a known daisy-chain launcher (rogue ScreenConnect MSIs): the generic RR-P03 hunt ties it in."""
    d = ToolDetail()
    path, vals = first_value(ev, "SOFTWARE", ["Action1\\Agent", "Wow6432Node\\Action1\\Agent", "Action1"])
    if vals:
        get = {k.lower(): v for k, v in vals.items()}
        if get.get("customerid"):
            d.controllers.append(Controller(kind="tenant", value=str(get["customerid"]),
                                            extra={"what": "Action1 organisation (CustomerId)"}))
    for f in files(ev, r"\\windows\\action1\\scripts\\[^\\]+\.(ps1|cmd|bat|vbs)$"):
        text = read_text(ev, f, 16 * 1024).strip()
        if text:
            d.commands.append(Command(ts=first_time(f), text=text, via="Action1 pushed script", source=f.source))
    for f in files(ev, r"\\windows\\action1\\logs\\[^\\]+\.log$"):
        text = read_text(ev, f)
        for m in re.finditer(r"customer[_ ]?id\W{1,3}([0-9a-f-]{16,})", text, re.I):
            d.controllers.append(Controller(kind="tenant", value=m.group(1).lower(),
                                            extra={"what": "Action1 organisation (log)"}, source=f.source))
        for line in text.splitlines():
            if re.search(r"deploy|install|package|script|msi", line, re.I) and re.search(r"\.(msi|exe|ps1)\b", line, re.I):
                t = LOG_TS.search(line)
                d.commands.append(Command(ts=utc(*t.groups()) if t else None, text=line.strip()[:300],
                                          via="Action1 log (deployment)", source=f.source))
    d.controllers = _dedupe(d.controllers)
    d.commands.sort(key=lambda c: (c.ts is None, c.ts))
    return d
