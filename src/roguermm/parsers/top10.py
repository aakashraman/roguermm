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

from . import Command, Controller, Session, ToolDetail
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


def rustdesk(ev, inst) -> ToolDetail:
    """RustDesk2.toml [options]: custom-rendezvous-server / relay-server / api-server / key; RustDesk.toml id;
    peers\\<id>.toml (outgoing peers); log lines with peer IDs / IPs."""
    d = ToolDetail()
    for f in files(ev, r"\\rustdesk\\config\\rustdesk2\.toml$"):
        try:
            opts = tomllib.loads(read_text(ev, f, 256 * 1024)).get("options", {})
        except tomllib.TOMLDecodeError:
            opts = dict(re.findall(r"^\s*'?([\w-]+)'?\s*=\s*'([^']*)'", read_text(ev, f), re.M))
        for key in ("custom-rendezvous-server", "relay-server", "api-server"):
            c = _server(str(opts.get(key, "")), source=f.source, extra={"what": f"RustDesk {key}"})
            if c:
                if PUBLIC_RUSTDESK.search(c.value):
                    c.hosting = "vendor"
                d.controllers.append(c)
        if opts.get("key"):
            d.settings["server_key"] = str(opts["key"])[:12] + "..."
    for f in files(ev, r"\\rustdesk\\config\\rustdesk\.toml$"):
        try:
            conf = tomllib.loads(read_text(ev, f, 256 * 1024))
        except tomllib.TOMLDecodeError:
            conf = {}
        if conf.get("id") or conf.get("enc_id"):
            d.settings["local_id"] = str(conf.get("id") or "(encrypted)")
        if conf.get("password") or conf.get("salt"):
            d.settings["unattended_password"] = f"permanent password set ({f.path})"
    for f in files(ev, r"\\rustdesk\\config\\peers\\[^\\]+\.toml$"):
        peer = os.path.splitext(f.path.rsplit("\\", 1)[-1])[0]
        d.sessions.append(Session(start=None, end=first_time(f), operator=None, remote=peer, direction="outgoing",
                                  source=f.source))
    for f in files(ev, r"\\rustdesk\\log\\(server\\)?[^\\]+\.log$"):
        for line in read_text(ev, f).splitlines():
            if re.search(r"incoming|new connection|connection from|peer", line, re.I):
                t = LOG_TS.search(line)
                addr = (ips(line) or [None])[0]
                pid = re.search(r"\bid[:= ]+(\d{6,12})\b", line, re.I)
                if addr or pid:
                    d.sessions.append(Session(start=utc(*t.groups()) if t else None, end=None, operator=None,
                                              remote=(pid.group(1) if pid else addr), source=f.source))
                    if addr:
                        d.controllers.append(Controller(kind="remote-ip", value=addr, source=f.source))
    if not any(c.kind == "server" for c in d.controllers):
        d.notes.append("No custom server in RustDesk2.toml: the public RustDesk servers (rs-ny.rustdesk.com) are used.")
    d.controllers = _dedupe(d.controllers)
    d.sessions.sort(key=lambda s: (s.start is None and s.end is None, s.start or s.end))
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
