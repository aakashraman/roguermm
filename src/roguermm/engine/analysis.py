"""Run the whole engine on loaded evidence: detect -> authorize -> mine logs -> hunt -> story -> playbook -> verdict.

Everything here is deterministic and explainable: each story line, playbook step and pivot is built from named
artifacts, never guessed. Gaps (missing logs that would have answered a question) are stated as gaps.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .. import attack
from ..config import Allowlist
from ..loader import coverage
from ..model import Evidence
from ..util import basename, iso
from .. import parsers
from . import commands as cmds
from . import logmine
from .detail_hunts import detail_hunts, session_programs
from .detect import RmmInstance, detect
from .hunts import SEV_ORDER, Finding, remote_tech, run_hunts

ROGUE_SIGNALS = {"RR-C01", "RR-C04", "RR-D02", "RR-D03", "RR-S01", "RR-S02", "RR-S07", "RR-H01", "RR-H02",
                 "RR-H04", "RR-H05", "RR-H07", "RR-P05", "RR-I01", "RR-I03", "RR-S03", "RR-S04"}


@dataclass
class Analysis:
    instances: list[RmmInstance]
    findings: list[Finding]
    mined: dict[str, list[logmine.MinedFile]]
    story: list[dict]
    playbook: dict[str, list[dict]]
    pivots: list[dict]
    verdict: dict
    matrix: list[dict]
    timeline: list[dict]
    allowlist_given: bool
    notes: list[str] = field(default_factory=list)
    fleet: list[dict] = field(default_factory=list)


from .fleet import build_fleet_hunts  # noqa: E402


def analyze(ev: Evidence, allowlist: Allowlist | None = None) -> Analysis:
    instances = detect(ev)
    tool_parsers = parsers.parsers()
    for i in instances:
        fn = tool_parsers.get(i.tool.id)
        if fn:
            try:
                i.detail = fn(ev, i)
                i.detail.commands += session_programs(ev, i.detail)
            except Exception as exc:                 # a parser bug must not cost the generic analysis
                ev.warnings.append(f"{i.tool.name} parser: {type(exc).__name__}: {exc}")
        if allowlist is not None:
            ctrls = [c.value for c in i.detail.controllers] if i.detail else []
            i.authorized, i.allow_reason = allowlist.check(i.tool.id, i.tool.name, i.instance_id, ctrls)
    # the generic log miner is the Standard depth; a dedicated parser (Full depth) already decoded those files
    mined = {i.key: ([] if i.detail is not None else logmine.mine(ev, i)) for i in instances}
    findings = run_hunts(ev, instances, allowlist_given=allowlist is not None)
    findings = sorted(findings + detail_hunts(instances, allowlist is not None),
                      key=lambda f: (SEV_ORDER.get(f.severity, 9), f.ts.isoformat() if f.ts else "~", f.id))
    cov = {r["log"]: r["status"] for r in coverage(ev)}
    return Analysis(
        instances=instances, findings=findings, mined=mined,
        story=build_story(ev, instances, findings, mined, cov),
        playbook=build_playbook(ev, instances, findings, mined),
        pivots=build_pivots(instances, mined),
        verdict=build_verdict(instances, findings, allowlist is not None),
        matrix=build_matrix(instances, findings),
        timeline=build_timeline(instances, findings),
        allowlist_given=allowlist is not None,
        fleet=build_fleet_hunts(instances),
    )


# --------------------------------------------------------------------------- verdict
def build_verdict(instances, findings, allowlist_given: bool) -> dict:
    if not instances:
        return {"status": "clean", "label": "NO RMM",
                "headline": "No remote monitoring and management tool found",
                "detail": "No RMM artifacts in the collected evidence. Check Evidence Coverage for missing sources."}
    signals = [f for f in findings if f.id in ROGUE_SIGNALS and f.severity == "high"]
    names = ", ".join(i.name for i in instances)
    if signals:
        top = signals[0]
        return {"status": "rogue", "label": "ROGUE RMM",
                "headline": f"Suspicious RMM activity: {top.title}",
                "detail": f"Tools: {names}. High-severity findings: {len(signals)}."
                          + ("" if allowlist_given else " Authorization not checked (no --allow).")}
    if allowlist_given and all(i.authorized for i in instances):
        return {"status": "clean", "label": "AUTHORIZED ONLY",
                "headline": f"Only allowlisted RMM tools found: {names}",
                "detail": "No abuse indicators in the collected evidence."}
    return {"status": "review", "label": "REVIEW",
            "headline": f"RMM tool(s) found: {names}",
            "detail": "No high-severity findings. Confirm each tool is approved"
                      + ("." if allowlist_given else " (--allow).")}


# --------------------------------------------------------------------------- ATT&CK matrix
def build_matrix(instances, findings) -> list[dict]:
    observed: dict[str, list[str]] = {}
    for f in findings:
        for t in f.techniques:
            observed.setdefault(t, []).append(f.id)
    for i in instances:
        observed.setdefault(remote_tech(i), []).append("detected")
    capability: dict[str, list[str]] = {}
    for i in instances:
        for c in i.tool.capability_techniques:
            if c["technique"] not in observed:
                capability.setdefault(c["technique"], []).append(f"{i.tool.name}: {c['what']}"
                                                                 + (f" (look for: {'; '.join(c['look_for'])})"
                                                                    if c.get("look_for") else ""))
    rows = []
    for tac in attack.tactics():
        obs, cap = [], []
        for tid, why in observed.items():
            t = attack.technique(tid)
            if tac["id"] in t.tactics:
                obs.append({"id": tid, "name": t.name, "url": t.url, "because": sorted(set(why))})
        for tid, why in capability.items():
            t = attack.technique(tid)
            if tac["id"] in t.tactics:
                cap.append({"id": tid, "name": t.name, "url": t.url, "look_for": why})
        rows.append({"tactic": tac["id"], "name": tac["name"], "observed": sorted(obs, key=lambda x: x["id"]),
                     "capability": sorted(cap, key=lambda x: x["id"])})
    return rows


# --------------------------------------------------------------------------- story
def _fmt(ts) -> str:
    return iso(ts.replace(microsecond=0)).replace("T", " ").replace("Z", " UTC") if ts else "time unknown"


def build_story(ev, instances, findings, mined, cov) -> list[dict]:
    lines = []

    def add(conf, phase, ts, text, refs=()):
        lines.append({"confidence": conf, "phase": phase, "ts": iso(ts) if ts else None, "text": text,
                      "refs": [str(r) for r in refs][:4]})

    by_id = {}
    for f in findings:
        by_id.setdefault(f.id, []).append(f)
    for f in by_id.get("RR-D02", []) + by_id.get("RR-D03", []) + by_id.get("RR-D01", []):
        add(f.confidence, "Delivery", f.ts, f"{f.title}.", [s for _t, s in f.evidence])
    for i in instances:
        kinds = sorted({h.kind for h in i.hits})
        installed = i.by_kind("service_install", "msi_install")
        conf = "confirmed" if installed or i.by_kind("service", "uninstall", "bam", "prefetch", "process") else "likely"
        users = f", user(s) {', '.join(i.users)}" if i.users else ""
        add(conf, "Install", i.first_seen,
            f"{i.name} present ({', '.join(i.modes)}){users}; first seen {_fmt(i.first_seen)}, last seen "
            f"{_fmt(i.last_seen)}. Evidence: {', '.join(kinds)}.", [h.source for h in i.hits[:3]])
    for fid in ("RR-P03", "RR-P04", "RR-P01", "RR-P02", "RR-P06"):
        for f in by_id.get(fid, []):
            add(f.confidence, "Persistence" if fid in ("RR-P01", "RR-P02", "RR-P06") else "Access", f.ts,
                f"{f.title}. {f.description}", [s for _t, s in f.evidence])
    for i in instances:
        for mf in mined.get(i.key, []):
            if mf.lines:
                extra = []
                if mf.ips:
                    extra.append(f"public IPs {', '.join(mf.ips[:5])}")
                if mf.emails:
                    extra.append(f"e-mails {', '.join(mf.emails[:3])}")
                add("likely", "Access", None,
                    f"{i.tool.name} log {mf.path} holds {len(mf.lines)} lines about connections, sessions or "
                    f"transfers" + (f" ({'; '.join(extra)})" if extra else "") + ": read them in the report.",
                    [mf.source])
    for i in instances:
        _detail_story(i, add)
    for fid in ("RR-H01", "RR-H04", "RR-I03"):
        for f in by_id.get(fid, []):
            add(f.confidence, "Hands-on", f.ts, f"{f.title}.", [s for _t, s in f.evidence])
    for fid in ("RR-S01", "RR-S02", "RR-S03", "RR-S04", "RR-S06", "RR-S07"):
        for f in by_id.get(fid, []):
            add(f.confidence, "Stealth", f.ts, f"{f.title}.", [s for _t, s in f.evidence])
    for f in by_id.get("RR-I01", []):
        add(f.confidence, "Impact", f.ts, f"{f.title}.", [s for _t, s in f.evidence])
    if instances:
        for gap in _gaps(ev, instances, mined, cov):
            add("gap", "Gaps", None, gap)
    order = {"Delivery": 0, "Install": 1, "Access": 2, "Persistence": 3, "Hands-on": 4, "Stealth": 5, "Impact": 6,
             "Gaps": 9}
    return sorted(lines, key=lambda x: (order[x["phase"]] if x["phase"] == "Gaps" else 0, x["ts"] or "~",
                                        order[x["phase"]]))


def _detail_story(i: RmmInstance, add) -> None:
    """Story lines from a dedicated parser: who controls the tool, sessions, commands, files."""
    d = i.detail
    if d is None:
        return
    for c in d.controllers:
        if c.kind in ("relay", "server"):
            mode = c.extra.get("session_type")
            company = c.extra.get("company")
            add("confirmed", "Access", i.install_time,
                f"{i.name} is controlled by {c.value}:{c.port or '?'} ({c.hosting}"
                + (f", {mode} = {'persistent unattended access' if mode == 'Access' else 'ad-hoc session'}" if mode
                   else "") + (f", Company '{company}'" if company else "") + ").", [c.source] if c.source else [])
        elif c.kind == "relay-ip":
            add("likely", "Access", None, f"The relay {c.extra.get('host')} resolved to {c.value} (cached by the "
                "client).", [c.source] if c.source else [])
    for s in d.sessions:
        span = f"{_fmt(s.start)} to {_fmt(s.end)}" + (f" ({s.minutes} min)" if s.minutes is not None else "")
        who = f"'{s.operator}'" if s.operator else (f"from {s.remote}" if s.remote else "(unknown)")
        add("confirmed", "Access", s.start or s.end, f"Operator {who} session on {i.name}"
            + (f" (auth {s.auth})" if s.auth else "") + f": {span}.", [s.source] if s.source else [])
    for c in d.commands:
        what = (c.text or "").splitlines()
        text = "; ".join(x.strip() for x in what if x.strip())[:200] if what else f"a command of length {c.length}"
        lead = f"Operator ran through {i.tool.name}" if c.kind == "operator" else f"{i.tool.name} configured locally"
        add("confirmed", "Hands-on" if c.kind == "operator" else "Persistence", c.ts, f"{lead}: {text}",
            [c.source] if c.source else [])
    for t in d.transfers:
        way = {"to_endpoint": "into the endpoint", "from_endpoint": "out of the endpoint"}.get(t.direction, "")
        add("confirmed", "Hands-on", t.ts, f"File {way} through {i.tool.name} ({t.action}): "
            f"{', '.join(t.files)[:200]}.", [t.source] if t.source else [])
    if d.settings.get("SendFilesDirectory"):
        add("possible", "Impact", None, f"The operator browsed or sent files from {d.settings['SendFilesDirectory']} "
            "(user.config SendFilesDirectory): files there may have been taken.")


def _gaps(ev, instances, mined, cov) -> list[str]:
    out = []
    procs = any(e.event_id in (4688, 1) and e.provider in ("Microsoft-Windows-Security-Auditing",
                                                          "Microsoft-Windows-Sysmon") for e in ev.events)
    if not procs:
        out.append("No process creation events (4688 auditing off or Sysmon absent): which process installed each "
                   "RMM, and what its operators ran, cannot be shown from logs.")
    if cov.get("Application") != "present":
        out.append(f"Application log {cov.get('Application', 'missing')}: MSI install records and vendor events "
                   "(ScreenConnect, LogMeIn, Splashtop sessions) are unavailable.")
    if cov.get("System") != "present":
        out.append(f"System log {cov.get('System', 'missing')}: service installation times (7045) are unavailable.")
    if not ev.prefetch and not ev.amcache:
        out.append("No Prefetch or Amcache in the evidence: execution history and file hashes are limited to BAM.")
    if not ev.files:
        out.append("No program or user folders in the evidence: installers, vendor logs and dropped tools were not "
                   "examined (collect Program Files, ProgramData and user AppData/Downloads).")
    for i in instances:
        read = i.detail and (i.detail.sessions or i.detail.transfers or any(c.kind == "operator"
                                                                            for c in i.detail.commands))
        if (i.tool.disk or (i.tool.kb_entry and i.tool.kb_entry.artifacts)) and not mined.get(i.key) and ev.files \
                and not read:
            out.append(f"{i.tool.name}: none of its known log files were in the evidence; sessions and transfers "
                       "could not be read.")
    return out


# --------------------------------------------------------------------------- playbook
def _step(text, instance=None, commands=None):
    return {"text": text, "instance": instance, "commands": commands or {}}


def _folders(i: RmmInstance) -> list[str]:
    out = []
    for p in i.exe_paths:
        d = p.rsplit("\\", 1)[0] if "\\" in p else None
        if d and not re.search(r"\\(windows|system32|downloads|desktop|temp)$", d, re.I) \
                and d.lower() not in (x.lower() for x in out):
            out.append(d)
    # robocopy /E copies sub-folders: drop a folder whose parent is already listed (lab: WinSCP and WinSCP\putty)
    return [d for d in out if not any(d.lower().startswith(o.lower() + "\\") for o in out if o is not d)]


def build_playbook(ev, instances, findings, mined) -> dict[str, list[dict]]:
    pb = {"preserve": [], "contain": [], "eradicate": [], "recover": [], "mistakes": []}
    if not instances:
        return pb
    sid_of = {u.name.lower(): u.sid for u in ev.users if u.sid}
    flagged = {k for f in findings if f.severity == "high" for k in f.instances}
    pb["preserve"].append(_step("Save the registry hives and event logs before changing anything (also copy every "
                                "NTUSER.DAT, Amcache.hve and Windows\\Prefetch with your triage collector).", None,
                                cmds.save_hives()))
    pb["contain"].append(_step("Isolate the host (EDR network isolation or NAC). Fallback without EDR: block all "
                               "traffic at the host firewall (this also cuts remote IR access).", None,
                               cmds.pair("Set-NetFirewallProfile -All -DefaultInboundAction Block "
                                         "-DefaultOutboundAction Block",
                                         "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound")))
    for i in instances:
        k = i.name
        sev = " (abuse indicators)" if i.key in flagged else ""
        for d in _folders(i):
            pb["preserve"].append(_step(f"Copy the {i.tool.name} folder {d}", k, cmds.copy_folder(d)))
        for mf in mined.get(i.key, []):
            pb["preserve"].append(_step(f"Copy {i.tool.name} log {mf.path}", k, cmds.copy_file(mf.path)))
        for raw in (i.tool.kb_entry.remediation.get("preserve", []) if i.tool.kb_entry else []):
            pb["preserve"].append(_step(_fill(raw, i), k))
        for p in i.exe_paths:
            if p.lower().endswith(".exe"):
                pb["contain"].append(_step(f"Block outbound traffic for {p}{sev}", k,
                                           cmds.block_program(p, f"RogueRMM block {basename(p)}")))
        if i.tool.domains:
            doms = ", ".join(i.tool.domains[:6]) + (" ..." if len(i.tool.domains) > 6 else "")
            pb["contain"].append(_step(f"Block {i.tool.name} vendor/relay domains at the proxy or DNS (if not "
                                       f"approved): {doms}", k))
        for raw in (i.tool.kb_entry.remediation.get("contain", []) if i.tool.kb_entry else []):
            pb["contain"].append(_step(_fill(raw, i), k))
        det = i.detail
        if det is not None and i.authorized is not True:
            for c in det.controllers:
                if c.kind in ("relay", "server"):
                    pb["contain"].append(_step(f"Block the controller {c.value} at the proxy / DNS; host fallback: "
                                               "sinkhole it in the hosts file", k, cmds.block_host(c.value)))
                elif c.kind == "relay-ip":
                    pb["contain"].append(_step(f"Block the relay address {c.value} ({c.extra.get('host')})", k,
                                               cmds.block_ip(c.value, f"RogueRMM block {c.value}")))
            dirs = sorted({re.sub(r"\\[^\\]+$", "", str(x.source.path)) for x in det.commands if x.source
                           and x.via == "run script"})
            for dr in dirs:
                win = "C:\\" + dr.split("\\", 1)[1] if "\\" in dr else dr
                pb["preserve"].append(_step(f"Copy the operator's command scripts folder {win} (exact commands typed)",
                                            k, cmds.copy_folder(win)))
        pb["contain"].append(_step(f"If {i.tool.name} runs under your own tenant: end active sessions, remove the "
                                   "device and rotate its account or unattended password.", k))
        for s in i.services:
            pb["eradicate"].append(_step(f"Stop and delete service '{s.name}'", k, cmds.stop_delete_service(s.name)))
        for h in i.by_kind("uninstall"):
            u = h.record
            if u.uninstall_string:
                pb["eradicate"].append(_step(f"Uninstall '{u.display_name}' ({u.scope})", k,
                                             cmds.uninstall(u.uninstall_string)))
        for h in i.by_kind("run"):
            r = h.record
            user = r.scope.split("\\", 1)[1].lower() if r.scope.startswith("HKCU\\") else None
            pb["eradicate"].append(_step(f"Remove the {r.scope} {r.key} value '{r.name}'", k,
                                         cmds.delete_run_value(r.scope, r.key, r.name, sid_of.get(user or ""))))
        for h in i.by_kind("task"):
            pb["eradicate"].append(_step(f"Delete scheduled task {h.record.name}", k, cmds.delete_task(h.record.name)))
        for d in _folders(i):
            pb["eradicate"].append(_step(f"Delete the folder {d} (after it is preserved)", k, cmds.delete_folder(d)))
        for raw in (i.tool.kb_entry.remediation.get("eradicate", []) if i.tool.kb_entry else []):
            pb["eradicate"].append(_step(_fill(raw, i), k))
        for what, src in (i.detail.persistence if i.detail else []):
            loc = re.sub(r"^ControlSet\d{3}", "CurrentControlSet", src.locator or "")
            hive = "HKLM\\SYSTEM" if "system" in str(src.path).lower().rsplit("\\", 1)[-1] else "HKLM\\SOFTWARE"
            svc = re.search(r"service '([^']+)'", what)
            if svc and any(x.name.lower() == svc.group(1).lower() for x in i.services):
                continue                                # already stopped and deleted with the tool's services
            if svc and re.match(r"CurrentControlSet\\Services\\", loc, re.I):   # a live service: stop it, then delete
                pb["eradicate"].append(_step(f"Stop and delete the {what.split(':')[0]}", k,
                                             cmds.stop_delete_service(svc.group(1))))
            elif loc and "[" not in loc:                # LSA packages are a value inside the Lsa key: manual step
                pb["eradicate"].append(_step(f"Remove {what.split(':')[0]}", k, cmds.delete_key(f"{hive}\\{loc}")))
            else:
                pb["eradicate"].append(_step(f"Remove {what} (edit the value; do not delete the key)", k))
        for c in (i.detail.controllers if i.detail else []):
            if c.kind == "relay":            # the relay is inside the service ImagePath (ScreenConnect)
                pb["eradicate"].append(_step(f"Hunt the fleet for any service pointing at {c.value}", k,
                                             cmds.hunt_relay(c.value)))
            elif c.kind == "server":
                pb["eradicate"].append(_step(f"Hunt proxy / DNS / firewall logs fleet-wide for {c.value}"
                                             + (f":{c.port}" if c.port else ""), k))
        for s in i.services:
            pb["eradicate"].append(_step(f"Hunt the fleet for service '{s.name}' (hosts.txt = one host per line)", k,
                                         cmds.hunt_service(s.name)))
        for p in [p for p in i.exe_paths if not p.lower().startswith("c:\\program files")][:2]:
            pb["eradicate"].append(_step(f"Hunt the fleet for {p}", k, cmds.hunt_file(p)))
        if i.sha1s:
            pb["eradicate"].append(_step(f"Hunt the fleet (EDR / Amcache) for SHA-1 {', '.join(i.sha1s[:3])}", k))
        for raw in (i.tool.kb_entry.remediation.get("recover", []) if i.tool.kb_entry else []):
            pb["recover"].append(_step(_fill(raw, i), k))
    users = sorted({u for i in instances for u in i.users})
    pb["recover"].append(_step("Reset the passwords of accounts used on this host while the RMM was present"
                               + (f" ({', '.join(users)})" if users else "") + ", plus admin, service and VPN "
                               "credentials reachable from it; revoke browser sessions."))
    if any(f.id == "RR-H04" and "T1555.003" in f.techniques for f in findings):
        pb["recover"].append(_step("A browser password viewer ran: treat every password saved in browsers on this "
                                   "host as stolen."))
    pb["recover"].append(_step("Allow only approved RMM tools (application control by publisher and path); alert "
                               "on new RMM services, RMM processes spawning shells, and RMM installs from user folders."))
    names = sorted({basename(p) for i in instances for p in i.exe_paths if p.lower().endswith(".exe")})
    pattern = "|".join(re.escape(n) for n in names) or "^$"
    pb["recover"].append(_step("Re-image if hands-on activity or attacker tooling was found; otherwise verify that no "
                               "service, Run value, task or folder of these tools remains.", None,
                               cmds.pair("Get-CimInstance Win32_Service | Where-Object PathName -match "
                                         f"{cmds.ps(pattern)} | Select-Object Name, State, PathName",
                                         "sc query state= all | findstr /i "
                                         + " ".join(cmds.cmd(n.rsplit('.', 1)[0]) for n in names[:6]))))
    pb["mistakes"] = [
        _step("Uninstalling first: the agent's logs and config (who controlled it, what they did) disappear. "
              "Preserve, then contain, then remove."),
        _step("Blocking one IP: RMMs use many relays. Block by program and by vendor domain, and revoke the tenant "
              "or device."),
        _step("Cleaning one host: attackers install the same RMM on several hosts and keep a second tool as "
              "backup. Hunt the fleet with the pivots."),
        _step("Trusting the signature: rogue RMM agents are the vendor's genuine signed software."),
    ]
    return pb


def _fill(text: str, i: RmmInstance) -> str:
    svc = i.services[0] if i.services else None
    repl = {
        "<id>": i.instance_id or "<id>",
        "<service name>": svc.name if svc else "<service name>",
        "<service exe>": (svc.exe if svc and svc.exe else (i.exe_paths[0] if i.exe_paths else "<service exe>")),
    }
    for k, v in repl.items():
        text = text.replace(k, v)
    return text


# --------------------------------------------------------------------------- pivots
def build_pivots(instances, mined) -> list[dict]:
    out, seen = [], set()

    def add(kind, value, inst, why):
        key = (kind, str(value).lower())
        if value and key not in seen:
            seen.add(key)
            out.append({"kind": kind, "value": value, "tool": inst.tool.name, "why": why})

    for i in instances:
        d = i.detail
        for c in (d.controllers if d else []):
            if c.kind in ("relay", "server"):
                add(c.kind, f"{c.value}:{c.port}" if c.port else c.value, i,
                    f"controller ({c.hosting}); block it and search proxy / DNS logs fleet-wide")
                if c.extra.get("server_key_prefix"):
                    add("server key", c.extra["server_key_prefix"], i, "k= prefix: same key = same ScreenConnect server")
                for prop in c.extra.get("custom_properties") or []:
                    add("company property", prop, i, "c= value set by whoever built the installer")
            elif c.kind == "relay-ip":
                add("ip", c.value, i, f"address the relay {c.extra.get('host')} resolved to")
            elif c.kind == "remote-ip":
                add("ip", c.value, i, c.extra.get("what") or "remote participant address in the tool's log")
            elif c.kind == "remote-id":
                add("remote id", c.value, i, f"{i.tool.name} ID that connected: search other hosts' logs for it")
            elif c.kind == "account":
                add("account", c.value, i, c.extra.get("what") or "account in the tool's artifacts")
            elif c.kind == "tenant":
                add("tenant", c.value, i, "tenant / organisation that owns the agent")
                if c.extra.get("email"):
                    add("account", c.extra["email"], i, "tenant e-mail")
        for s in (d.sessions if d else []):
            if s.operator:
                add("operator", s.operator, i, "account that connected (vendor event log)")
        for v in (d.versions if d else []):
            add("version", v, i, "client version: same build on other hosts = same installer")
        for x in (d.deployments if d else []):
            for t in x.targets:
                add("host", t, i, f"{i.tool.name} pushed '{x.package}' there from this console: triage it")
        if i.instance_id:
            add("instance id", i.instance_id, i, "same ID on another host = same controlling server")
        for s in i.services:
            add("service name", s.name, i, "search fleet services / 7045")
            if s.exe:
                add("path", s.exe, i, "service binary")
        for p in i.exe_paths:
            add("path", p, i, "executable seen on this host")
        for h in i.sha1s:
            add("sha1", h, i, "Amcache hash")
        for h in i.by_kind("uninstall"):
            add("product", h.record.display_name, i, "Uninstall DisplayName / MSI product")
        for h in i.by_kind("dns"):
            q = re.search(r"(query|connection to) (\S+)", h.summary)
            if q:
                add("domain", q.group(2).rstrip(":"), i, "observed DNS / connection")
        for mf in mined.get(i.key, []):
            for ip in mf.ips:
                add("ip", ip, i, f"in {basename(mf.path)}")
            for em in mf.emails:
                add("email", em, i, f"in {basename(mf.path)}")
    return out


# --------------------------------------------------------------------------- timeline
def build_timeline(instances, findings, limit: int = 1000) -> list[dict]:
    rows = []
    for i in instances:
        for h in i.hits:
            rows.append({"ts": iso(h.ts), "tool": i.name, "kind": h.kind, "what": h.summary,
                         "source": str(h.source), "strength": h.strength})
    for f in findings:
        rows.append({"ts": iso(f.ts), "tool": ", ".join(f.instances), "kind": f"finding {f.id}",
                     "what": f"[{f.severity.upper()}] {f.title}", "source": str(f.evidence[0][1]) if f.evidence else "",
                     "strength": f.confidence})
    rows.sort(key=lambda r: (r["ts"] or "~", r["kind"]))
    return rows[:limit]


def severity_counts(findings) -> dict[str, int]:
    out = {k: 0 for k in SEV_ORDER}
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    return out


__all__ = ["Analysis", "analyze", "severity_counts"]
