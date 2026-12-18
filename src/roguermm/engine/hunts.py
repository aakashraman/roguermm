"""Hunts: tool-agnostic rules over RMM instances and the surrounding Windows evidence. Every detected tool, at any
depth, gets every hunt. Each finding names its evidence (artifact + locator), a confidence and ATT&CK IDs.

IDs follow docs/DESIGN.md section 6: D = delivery, P = install/persistence, C = controller, H = hands-on,
S = stealth/defense impairment, I = impact.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..model import EventRecord, Evidence, SourceRef
from ..util import basename, is_user_writable, iso, normalise_win_path, redact_secrets
from .detect import RmmInstance, edata

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

LURE_RE = re.compile(
    r"invit|rsvp|evite|punchbowl|statement|\bssa\b|ssa[_ -]|social.?security|\btax|w-?2\b|w-?9\b|invoice|gift.?card|"
    r"payment|remittance|agreement|receipt|voicemail|document|scan(ned)?[_ -]|\.(pdf|docx?|xlsx?|jpg|png|mp4)\.[^.]+$",
    re.I)
DOUBLE_EXT_RE = re.compile(r"\.(pdf|docx?|xlsx?|txt|jpg|png|mp4)\.(exe|msi|scr|bat|cmd|js|vbs|lnk)$", re.I)
DOWNLOAD_MARKERS = ("\\downloads\\", "\\appdata\\local\\temp\\", "\\content.outlook\\", "\\inetcache\\",
                    "\\windows\\temp\\", "\\desktop\\")
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
          "regsvr32.exe", "bitsadmin.exe", "certutil.exe", "msiexec.exe"}
SCRIPT_HOSTS = {"wscript.exe", "cscript.exe", "mshta.exe", "powershell.exe", "pwsh.exe"}
HIDE_TOOLS_RE = re.compile(r"hideul|hide_?from_?(cp|control)|hidefromcontrolpanel|hide.?from.?uninstall", re.I)

# Attacker tooling often pushed through an RMM session: name regex -> (label, techniques)
TOOLING = [
    (r"^rclone", "rclone (sync to cloud storage)", ["T1567.002"]),
    (r"^mega(sync|cmd|client)|^megasync", "MEGA client", ["T1567.002"]),
    (r"^ngrok", "ngrok tunnel", ["T1572"]),
    (r"^cloudflared", "cloudflared tunnel", ["T1572"]),
    (r"^(netscan|advanced_?ip_?scanner|ipscan|angryip|softperfect)", "network scanner", ["T1046"]),
    (r"^psexe(c|svc)", "PsExec", ["T1569.002"]),
    (r"^mimikatz|^mimidrv|^mimilib", "Mimikatz", ["T1003"]),
    (r"webbrowserpassview|^wbpv", "WebBrowserPassView (browser passwords)", ["T1555.003"]),
    (r"^(mailpassview|netpass|pstpassword|credentialsfileview|lazagne)", "credential dumper", ["T1555"]),
    (r"hideul|hide_?from_?cp|hidefromcontrolpanel", "hide-from-uninstall tool", ["T1564"]),
    (r"^(processhacker|systeminformer|pchunter|gmer|powertool|ytsysmanager|defendercontrol|dcontrol)",
     "defence-killing utility", ["T1685"]),
    (r"^(winscp|filezilla|pscp)", "file transfer client", ["T1048"]),
    (r"^(7z|7za|rar|winrar)\.exe$", "archiver", ["T1560.001"]),
    (r"^(lin|win)peas", "privilege-escalation enumeration script (PEASS)", ["T1082", "T1083"]),
]


@dataclass
class Finding:
    id: str
    title: str
    severity: str                       # high | medium | low | info
    confidence: str                     # confirmed | likely | possible
    techniques: list[str]
    description: str
    ts: datetime | None = None
    instances: list[str] = field(default_factory=list)       # RmmInstance.key
    evidence: list[tuple[str, SourceRef]] = field(default_factory=list)


def remote_tech(inst: RmmInstance) -> str:
    return "T1219.002" if any(c["technique"] == "T1219.002" for c in inst.tool.capability_techniques) else "T1219"


def _ev(h) -> tuple[str, SourceRef]:
    return (h.summary, h.source)


_ENV_DIRS = {"%programfiles%": "c:\\program files", "%programfiles(x86)%": "c:\\program files (x86)",
             "%systemroot%": "c:\\windows", "%windir%": "c:\\windows", "%systemdrive%": "c:",
             "%programdata%": "c:\\programdata"}


def _fw_app(app: str) -> str:
    a = app.strip().strip('"').lower()
    for var, real in _ENV_DIRS.items():
        if a.startswith(var):
            a = real + a[len(var):]
    return (normalise_win_path(a) or "").lower()


def _proto(p) -> str:
    return {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPv6", None: "any protocol"}.get(p, f"protocol {p}")


def firewall_rules_for(ev: Evidence, inst: RmmInstance) -> list[tuple[dict, SourceRef]]:
    """Active inbound Allow rules whose program is one of this instance's binaries (the rule's App equals a path
    the instance was seen at)."""
    exes = {(normalise_win_path(h.path) or "").lower() for h in inst.hits if h.path and h.path.lower().endswith(".exe")}
    exes.discard("")
    return [(r, src) for r, src in ev.firewall_rules
            if r.get("dir", "").lower() == "in" and r.get("action", "").lower() == "allow"
            and r.get("active", "true").lower() == "true" and _fw_app(r["app"]) in exes]


def renamed(name: str, original: str) -> bool:
    """A binary whose name hides what it is. The vendor's own versioned download name still shows it
    (rustdesk-1.5.3-x86_64.exe for OriginalFileName rustdesk.exe, lab round 3): not a rename."""
    n, o = name.lower(), original.lower()
    stem = o.rsplit(".", 1)[0]
    return n != o and not (stem and stem in n)


TASKKILL_IM_RE = re.compile(r"/im\s+\"?([^\s\"]+)", re.I)


def self_housekeeping(tool_name: str, cmd: str | None) -> bool:
    """The RMM ending its own helper processes: 'cmd /c "taskkill /F /IM RuntimeBroker_rustdesk.exe"' (RustDesk 1.5.3,
    lab round 3). Not the operator."""
    word = re.split(r"\W+", tool_name.lower())[0]
    targets = TASKKILL_IM_RE.findall(cmd or "")
    return bool(word and re.search(r"\btaskkill\b", cmd or "", re.I) and targets
                and all(word in t.lower() for t in targets))


# The agent's own script runner, per tool: it feeds every script (its built-in inventory and the operator's alike)
# to PowerShell over stdin, so the 4688 command line never holds the script. Lab round 4: Action1 6.1 ran
# 'powershell -NoLogo -NonInteractive -NoProfile -ExecutionPolicy Bypass -Command -' 48 times in 20 minutes after
# install, plus a '$ExecutionContext.SessionState.LanguageMode' probe at start-up. One summary line, not one alarm each.
AGENT_RUNNER = {
    "action1": re.compile(r"-command\s+-\s*$|\$ExecutionContext\.SessionState\.LanguageMode", re.I),
}


def agent_runner(tool_id: str, cmd: str | None) -> bool:
    rx = AGENT_RUNNER.get(tool_id)
    return bool(rx and cmd and rx.search(cmd.strip().strip('"')))


def _creator(procs: list[EventRecord], e: EventRecord) -> EventRecord | None:
    """The process event that started e's parent (4688 ProcessId -> NewProcessId; Sysmon ParentProcessGuid)."""
    guid = edata(e, "ParentProcessGuid")
    pid = None if guid else edata(e, "ProcessId")
    best = None
    for p in procs:
        if p is e or (p.ts and e.ts and p.ts > e.ts):
            continue
        if guid and edata(p, "ProcessGuid") == guid or pid and p.event_id == 4688 \
                and str(edata(p, "NewProcessId") or "").lower() == str(pid).lower():
            if best is None or (p.ts and best.ts and p.ts > best.ts):
                best = p
    return best


def _runner_finding(inst, runs: list[EventRecord]) -> Finding:
    d = inst.detail
    custom = [c for c in (d.commands if d else []) if c.kind == "operator" and c.text]
    routine = (d.settings.get("builtin_queries") if d else None)
    ev0 = [(f"{e.event_id}: {_proc_fields(e)[1]} -> {_proc_fields(e)[0]} {_proc_fields(e)[2] or ''}".strip(), e.source)
           for e in runs[:3]]
    span = f"{iso(runs[0].ts) or '?'} to {iso(runs[-1].ts) or '?'}"
    if custom:
        return Finding("RR-H01", f"{inst.name} ran PowerShell {len(runs)} time(s) through its script runner, "
                       f"including {len(custom)} script(s) written in the console", "high", "likely", ["T1059.001"],
                       f"The agent passes scripts to PowerShell over stdin ({span}), so 4688 never shows them. Its log "
                       "names scripts that are not built-in: see RR-H02 for their text.", runs[0].ts, [inst.key], ev0)
    if routine:
        return Finding("RR-H01", f"{inst.name} ran PowerShell {len(runs)} time(s) through its script runner "
                       "(built-in inventory only)", "info", "likely", ["T1059.001"],
                       f"The agent passes scripts to PowerShell over stdin ({span}), so 4688 never shows them. Its log "
                       f"accounts for them: {routine}, and no script written in the console.", runs[0].ts,
                       [inst.key], ev0)
    return Finding("RR-H01", f"{inst.name} ran PowerShell {len(runs)} time(s) through its script runner "
                   "(content not visible)", "medium", "possible", ["T1059.001"],
                   f"The agent passes scripts to PowerShell over stdin ({span}), so 4688 never shows them, and its log "
                   "is missing: built-in inventory and the operator's scripts look the same. Check PowerShell 4104 "
                   "script blocks at these times.", runs[0].ts, [inst.key], ev0)


def _first(ts_list):
    ts = [t for t in ts_list if t]
    return min(ts) if ts else None


def _proc_fields(e: EventRecord):
    """(image, parent image, command line, original file name) for 4688 or Sysmon 1."""
    return (edata(e, "NewProcessName", "Image"), edata(e, "ParentProcessName", "ParentImage"),
            redact_secrets(edata(e, "CommandLine")), edata(e, "OriginalFileName"))


def _process_events(ev: Evidence) -> list[EventRecord]:
    return [e for e in ev.events if (e.provider == "Microsoft-Windows-Security-Auditing" and e.event_id == 4688)
            or (e.provider == "Microsoft-Windows-Sysmon" and e.event_id == 1)]


def _owner(instances: list[RmmInstance], exe: str | None) -> RmmInstance | None:
    """The instance an executable path belongs to (exact path seen in its hits, or a strong name/path match)."""
    if not exe:
        return None
    low = exe.lower()
    for i in instances:
        if any(p.lower() == low for p in i.exe_paths):
            return i
    # the file's own name beats the folder it sits in: an installer dropped into Action1's scripts folder named
    # *.ClientSetup.msi belongs to ScreenConnect, not to Action1
    for i in instances:
        if i.tool.match_exe(basename(exe)) == "strong":
            return i
    for i in instances:
        if i.tool.match_path(exe):
            return i
    return None


def run_hunts(ev: Evidence, instances: list[RmmInstance], *, allowlist_given: bool) -> list[Finding]:
    out: list[Finding] = []
    procs = _process_events(ev)

    for inst in instances:
        rt = remote_tech(inst)
        # ------------------------------------------------------------ controller / authorization
        if allowlist_given and inst.authorized is False:
            out.append(Finding("RR-C01", f"{inst.name} is not on the allowlist", "high", "confirmed", [rt],
                               f"{inst.tool.name} was found but is not an approved remote-access tool for this "
                               "environment.", inst.first_seen, [inst.key], [_ev(h) for h in inst.hits[:3]]))
        # ------------------------------------------------------------ persistence
        svc_hits = inst.by_kind("service", "service_install")
        if svc_hits:
            user_path = [h for h in svc_hits if is_user_writable(h.path)]
            out.append(Finding(
                "RR-P01", f"{inst.name} runs as a Windows service", "high" if user_path else "medium", "confirmed",
                ["T1543.003", rt],
                "The agent starts automatically with Windows and reconnects to its controller after every reboot"
                + (" (service binary in a user-writable folder)" if user_path else "") + ".",
                _first(h.ts for h in svc_hits), [inst.key], [_ev(h) for h in svc_hits]))
        portable = [h for h in inst.hits if h.kind in ("bam", "prefetch", "amcache", "run", "task", "file", "process")
                    and is_user_writable(h.path) and h.path and h.path.lower().endswith((".exe", ".scr"))]
        if portable and not svc_hits:
            out.append(Finding("RR-P02", f"{inst.name} ran from a user-writable folder (portable)", "medium",
                               "confirmed" if any(h.kind in ("bam", "prefetch", "process") for h in portable) else "likely",
                               [rt, "T1204.002"],
                               "No service was installed: the tool was started from a user's folder, which needs no "
                               "admin rights and leaves fewer traces.",
                               _first(h.ts for h in portable), [inst.key], [_ev(h) for h in portable[:5]]))
        for h in inst.by_kind("run"):
            out.append(Finding("RR-P06", f"{inst.name} starts at logon (Run key)", "medium", "confirmed",
                               ["T1547.001", rt], f"{h.record.scope}\\{h.record.key} value '{h.record.name}' starts it.",
                               h.ts, [inst.key], [_ev(h)]))
        for h in inst.by_kind("task"):
            out.append(Finding("RR-P06", f"{inst.name} is started by a scheduled task", "medium", "confirmed",
                               ["T1053.005", rt], f"Task {h.record.name} runs it"
                               + (" (task is hidden)" if h.record.hidden else "") + ".", h.ts, [inst.key], [_ev(h)]))
        fw = firewall_rules_for(ev, inst)
        if fw:
            names = list(dict.fromkeys(r.get("name") or "?" for r, _ in fw))
            protos = ", ".join(dict.fromkeys(_proto(r.get("protocol")) for r, _ in fw))
            apps = ", ".join(dict.fromkeys(r["app"] for r, _ in fw))
            out.append(Finding(
                "RR-P07", f"{inst.name} has {len(fw)} inbound firewall rule(s): {', '.join(names)}", "medium",
                "confirmed", ["T1686.003", rt],
                f"Windows Firewall allows inbound {protos} to {apps}: the agent can be reached from outside, not "
                "just call out. Installers add these themselves (MeshAgent -fullinstall, lab round 11).",
                inst.first_seen, [inst.key],
                [(f"rule {r.get('name') or '?'}: {r.get('dir')} {r.get('action')} {_proto(r.get('protocol'))}"
                  f"{' port ' + r['lport'] if r.get('lport') else ''} {r.get('profile') or 'all profiles'} "
                  f"{r['app']}", src) for r, src in fw]))
        # ------------------------------------------------------------ delivery
        dl = [h for h in inst.hits if h.path and any(m in h.path.lower() for m in DOWNLOAD_MARKERS)
              and h.path.lower().endswith((".exe", ".msi", ".scr"))]
        if dl:
            out.append(Finding("RR-D01", f"{inst.name} came from a download or temp folder", "medium", "confirmed",
                               ["T1204.002"], "The installer or binary sat in Downloads, Temp, Desktop or a mail "
                               "cache: typical of a user being talked into running it, or of a script drop.",
                               _first(h.ts for h in dl), [inst.key], [_ev(h) for h in dl[:5]]))
        zones = [h for h in inst.by_kind("file") if getattr(h.record, "zone_url", None)]
        for h in zones:
            out.append(Finding("RR-D01", f"{inst.name} installer downloaded from {h.record.zone_url}", "medium",
                               "confirmed", ["T1204.002"], "Zone.Identifier keeps the download URL.", h.ts,
                               [inst.key], [_ev(h)]))
        lures = [h for h in inst.hits if h.path and LURE_RE.search(basename(h.path) or "")]
        if lures:
            dbl = any(DOUBLE_EXT_RE.search(basename(h.path) or "") for h in lures)
            out.append(Finding("RR-D02", f"{inst.name} delivered with a lure file name", "high", "confirmed",
                               ["T1204.002"] + (["T1036.007"] if dbl else []),
                               "File names like invitations, statements, invoices or tax forms are the social-"
                               "engineering lures used to get rogue RMM installers run (Huntress 2025-2026).",
                               _first(h.ts for h in lures), [inst.key], [_ev(h) for h in lures[:5]]))
        # ------------------------------------------------------------ stealth
        # an installer often hides its own MSI packages behind one visible entry (lab: ZeroTier One shows once, its two
        # MSI products have SystemComponent=1): only a tool with NO visible entry is hidden from the user
        entries = inst.by_kind("uninstall")
        hidden = [h for h in entries if h.record.system_component]
        if hidden and len(hidden) == len(entries):
            out.append(Finding("RR-S01", f"{inst.name} is hidden from Programs and Features", "high", "confirmed",
                               ["T1564", "T1112"], "Its Uninstall entry has SystemComponent=1, so it does not show in "
                               "Programs and Features: legitimate MSP deployments rarely hide the agent.",
                               _first(h.ts for h in hidden), [inst.key], [_ev(h) for h in hidden]))
        for h in inst.by_kind("amcache"):
            a = h.record
            if a.original_name and a.name and renamed(a.name, a.original_name) \
                    and inst.tool.match_exe(a.original_name) == "strong":
                out.append(Finding("RR-S02", f"{inst.name} binary renamed to {a.name}", "high", "confirmed",
                                   ["T1036.003"], f"Amcache records OriginalFileName {a.original_name} for {a.path}.",
                                   h.ts, [inst.key], [_ev(h)]))
        for h in inst.by_kind("process"):
            img, _par, _cmd, orig = _proc_fields(h.record)
            if orig and img and renamed(basename(img), orig) and inst.tool.match_exe(orig) == "strong":
                out.append(Finding("RR-S02", f"{inst.name} binary renamed to {basename(img)}", "high", "confirmed",
                                   ["T1036.003"], f"Sysmon OriginalFileName {orig} for {img}.", h.ts, [inst.key],
                                   [_ev(h)]))

    # ------------------------------------------------------------ across instances
    if len(instances) >= 2:
        firsts = sorted(((i.first_seen, i) for i in instances if i.first_seen), key=lambda x: (x[0], x[1].key))
        close = firsts and len(firsts) >= 2 and (firsts[-1][0] - firsts[0][0]) <= timedelta(hours=24)
        out.append(Finding("RR-P04", f"{len(instances)} remote-access tools on one host", "high" if close else "medium",
                           "confirmed", ["T1219"],
                           "Attackers install several RMMs for redundant access" + (
                               " and these appeared within 24 hours of each other." if close else "."),
                           firsts[0][0] if firsts else None, [i.key for i in instances],
                           [(f"{i.name}: first seen {iso(i.first_seen) or 'time unknown'}", i.hits[0].source)
                            for i in instances]))
        out += _daisy_chain(instances, procs)

    runner_runs: dict[str, list[EventRecord]] = {}
    for e in procs:
        img, parent, cmd, _orig = _proc_fields(e)
        own = _owner(instances, parent)
        child = (basename(img) or "").lower()
        if own and child in SHELLS and agent_runner(own.tool.id, cmd):
            runner_runs.setdefault(own.key, []).append(e)
        elif own and child in SHELLS and not self_housekeeping(own.tool.name, cmd):
            out.append(Finding("RR-H01", f"{own.name} spawned {child}", "high", "confirmed",
                               ["T1059.001" if child in ("powershell.exe", "pwsh.exe") else
                                "T1059.005" if child in ("wscript.exe", "cscript.exe") else "T1059.003"],
                               "A shell or script host started by the RMM agent: commands typed by the remote operator.",
                               e.ts, [own.key], [(f"{e.event_id}: {parent} -> {img} {cmd or ''}".strip(), e.source)]))
        target = _owner(instances, img) or (_owner(instances, _msi_target(cmd)) if child == "msiexec.exe" else None)
        creator = _creator(procs, e) if target else None
        if creator is not None and _owner(instances, _proc_fields(creator)[1]) is target:
            target = None                # the agent's own script host relaunching it (Action1 'loggedonuser')
        if target and (basename(parent) or "").lower() in SCRIPT_HOSTS:
            out.append(Finding("RR-D03", f"{target.name} installed or started by a script host", "high", "confirmed",
                               ["T1059.005" if (basename(parent) or "").lower() in ("wscript.exe", "cscript.exe")
                                else "T1059.001", "T1204.002"],
                               "A VBS/JS/HTA or PowerShell script launched the RMM or its installer (seen in the "
                               "wscript-delivered ScreenConnect campaigns).", e.ts, [target.key],
                               [(f"{e.event_id}: {parent} -> {img} {cmd or ''}".strip(), e.source)]))

    by_key = {i.key: i for i in instances}
    for key, runs in runner_runs.items():
        out.append(_runner_finding(by_key[key], sorted(runs, key=lambda e: (e.ts is None, e.ts))))

    out += _tooling(ev, instances, procs)
    out += _impairment(ev, instances)
    return sorted(out, key=lambda f: (SEV_ORDER.get(f.severity, 9), f.ts.isoformat() if f.ts else "~", f.id))


def _msi_target(cmd: str | None) -> str | None:
    m = re.search(r'/[iI]\s+"?([^"]+?\.msi)"?(\s|$)', cmd or "")
    return m.group(1) if m else None


def _daisy_chain(instances: list[RmmInstance], procs: list[EventRecord]) -> list[Finding]:
    out = []
    seen = set()
    for e in procs:                      # confirmed: an RMM's process started another RMM (or its msiexec)
        img, parent, cmd, _ = _proc_fields(e)
        a = _owner(instances, parent)
        b = _owner(instances, img) or (_owner(instances, _msi_target(cmd)) if (basename(img) or "").lower() == "msiexec.exe" else None)
        if a and b and a.key != b.key and (a.key, b.key) not in seen:
            seen.add((a.key, b.key))
            out.append(Finding("RR-P03", f"{a.name} installed {b.name} (daisy chain)", "high", "confirmed",
                               ["T1219", "T1105", "T1072"],
                               f"{a.tool.name}'s own process launched {b.tool.name}: one RMM used to deploy another, as "
                               "in the Action1 -> ScreenConnect chains Huntress reported.", e.ts, [a.key, b.key],
                               [(f"{e.event_id}: {parent} -> {img} {cmd or ''}".strip(), e.source)]))
    firsts = sorted(((i.install_time, i) for i in instances if i.install_time), key=lambda x: (x[0], x[1].key))
    for (ta, a), (tb, b) in zip(firsts, firsts[1:]):
        if a.tool.id != b.tool.id and timedelta(0) <= tb - ta <= timedelta(minutes=30) and (a.key, b.key) not in seen:
            seen.add((a.key, b.key))
            secs = int((tb - ta).total_seconds())
            gap = f"{secs} s" if secs < 120 else f"{secs // 60} min"
            out.append(Finding("RR-P03", f"{b.name} appeared {gap} after {a.name} (possible daisy chain)", "medium",
                               "possible", ["T1219"],
                               "Two RMMs installed minutes apart: check whether the first one deployed the second "
                               "(process creation events would confirm it).", tb, [a.key, b.key],
                               [(f"{a.name} installed {ta}", a.hits[0].source),
                                (f"{b.name} installed {tb}", b.hits[0].source)]))
    return out


def _window(instances: list[RmmInstance]):
    starts = [i.first_seen for i in instances if i.first_seen]
    return (min(starts) - timedelta(hours=1)) if starts else None


def _tooling(ev: Evidence, instances: list[RmmInstance], procs) -> list[Finding]:
    """Attacker tooling anywhere on the host after the first RMM appeared (or anywhere, if no time is known)."""
    if not instances:
        return []
    start = _window(instances)
    out, seen = [], set()
    # files moved through an RMM first: the evidence then says so (lab round 3: linpeas.sh sent in through RustDesk)
    candidates = [(p, t.ts, t.source, f"{i.tool.name} transfer ({t.direction.replace('_', ' ')}): {p}")
                  for i in instances if i.detail for t in i.detail.transfers for p in t.files]
    candidates += [(normalise_win_path(b.path), b.last_run, b.source,
                    f"BAM: {b.user or b.sid} ran {normalise_win_path(b.path)}") for b in ev.bam]
    candidates += [(p.path or p.exe, p.last_runs[0] if p.last_runs else None, p.source,
                    f"Prefetch: {p.exe} ran {p.run_count} time(s)") for p in ev.prefetch]
    candidates += [(a.path, a.last_write, a.source, f"Amcache: {a.path}") for a in ev.amcache]
    candidates += [(f.path, f.created or f.modified, f.source, f"file {f.path}") for f in ev.files
                   if f.path.lower().endswith((".exe", ".scr", ".txt", ".sh", ".ps1", ".bat"))]
    candidates += [(_proc_fields(e)[0], e.ts, e.source, f"{e.event_id}: process {_proc_fields(e)[0]}") for e in procs]
    for path, ts, src, summary in candidates:
        name = (basename(path) or "").lower()
        if not name:
            continue
        if any(i.tool.match_exe(name) or i.tool.match_path(path) for i in instances):
            continue                    # the tool itself is already an RMM instance (e.g. MEGAsync in LOLRMM)
        if start and ts and ts < start:
            continue
        for rx, label, techs in TOOLING:
            if re.search(rx, name):
                key = (label, name)
                if key in seen:
                    break
                seen.add(key)
                out.append(Finding("RR-H04", f"{label}: {name}", "high", "confirmed", ["T1105"] + techs,
                                   "Tooling commonly pushed through RMM sessions, present after the RMM appeared.",
                                   ts, [], [(summary, src)]))
                break
        if name == "output.txt" and "screenconnect" in (path or "").lower():
            out.append(Finding("RR-I03", "Possible fake PIN-prompt capture (output.txt in ScreenConnect Temp)", "high",
                               "likely", ["T1056.002"], "Huntress saw pin.exe write captured Windows PINs to output.txt "
                               "in the ScreenConnect Temp folder.", ts, [], [(summary, src)]))
    return out


def _impairment(ev: Evidence, instances: list[RmmInstance]) -> list[Finding]:
    if not instances:
        return []
    start = _window(instances)
    out, clears = [], []
    for e in ev.events:
        if start and e.ts and e.ts < start:
            continue
        p, eid = e.provider, e.event_id
        if p == "Microsoft-Windows-Eventlog" and eid in (1102, 104):
            clears.append(e)
        elif p == "Microsoft-Windows-Windows Defender" and eid in (5001, 5007):
            text = " ".join(str(v) for v in e.data.values())
            # 5007 also logs Microsoft's own feature-flag pushes (lab: Features\EcsConfigs\MpFC_..._Exclusions):
            # only the real exclusion keys and protection switches count
            if eid == 5001 or ("\\ecsconfigs\\" not in text.lower() and re.search(
                    r"\\Exclusions\\(?:Paths|Extensions|Processes|IpAddresses|TemporaryPaths)\\|"
                    r"DisableRealtime|DisableAntiSpyware|TamperProtection", text, re.I)):
                out.append(Finding("RR-S03", "Microsoft Defender protection changed", "high", "confirmed", ["T1685"],
                                   "Real-time protection turned off or an exclusion added after the RMM appeared.",
                                   e.ts, [], [(f"{eid}: {text[:160]}", e.source)]))
        elif p == "Microsoft-Windows-Security-Auditing" and eid == 4720:
            out.append(Finding("RR-I01", f"Local account created: {edata(e, 'TargetUserName')}", "high", "confirmed",
                               ["T1136.001"], "A new account appeared after the RMM: a common way to keep access.",
                               e.ts, [], [(f"4720 by {edata(e, 'SubjectUserName')}", e.source)]))
        elif p == "Microsoft-Windows-Security-Auditing" and eid in (4732, 4728, 4756):
            group = str(edata(e, "TargetUserName") or "")
            if re.search(r"admin|remote desktop", group, re.I):
                out.append(Finding("RR-I01", f"Account added to {group}", "high", "confirmed", ["T1098"],
                                   "Privileged group membership changed after the RMM appeared.", e.ts, [],
                                   [(f"{eid}: {edata(e, 'MemberName') or edata(e, 'MemberSid')} -> {group}", e.source)]))
    return _log_clear_bursts(clears) + out


def _log_clear_bursts(clears) -> list[Finding]:
    """One RR-S04 per clearing burst: the same account clearing several logs within a minute is one action (lab: one
    clear-all wrote 1102 plus four 104s in a second)."""
    out, burst = [], []

    def who(e):
        return edata(e, "SubjectUserName") or "?"

    def flush():
        if not burst:
            return
        logs = [("Security" if e.event_id == 1102 else edata(e, "Channel") or "a") for e in burst]
        out.append(Finding("RR-S04", "Event log cleared" if len(burst) == 1 else f"{len(burst)} event logs cleared",
                           "high", "confirmed", ["T1685.005"],
                           f"{', '.join(dict.fromkeys(logs))} cleared by {who(burst[0])} after the RMM appeared.",
                           burst[0].ts, [], [(f"{e.event_id} {lg} log cleared by {who(e)}", e.source)
                                             for e, lg in zip(burst, logs)][:8]))
        burst.clear()

    for e in sorted(clears, key=lambda x: (x.ts is None, x.ts)):
        if burst and (who(e) != who(burst[0]) or not (e.ts and burst[-1].ts)
                      or (e.ts - burst[-1].ts).total_seconds() > 60):
            flush()
        burst.append(e)
    flush()
    return out
