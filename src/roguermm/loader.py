"""Resolve --root, then run every generic parser in the right order and return one Evidence object.

Order matters: SOFTWARE first (ProfileList names users and BAM SIDs), then SYSTEM, then each NTUSER.DAT, then event
logs. One bad artifact never stops the run: its error becomes a warning in the report.
"""

from __future__ import annotations

from collections.abc import Callable

from .artifacts import amcache, evtx, files, prefetch, registry, tasks
from .model import Evidence, UserProfile
from .resolver import EvidencePaths, resolve

# Events the generic engine uses, by provider (lower-case) -> event IDs. Vendor providers named by the catalog
# (ScreenConnect, LogMeIn, Splashtop...) are added at run time with every ID.
WANTED_EVENTS: dict[str, set[int]] = {
    "service control manager": {7045, 7036, 7040},
    # 4699: MeshCentral deletes its MeshUserTask ~35 ms after 4698. 5140: ADMIN$ opened from the PDQ Deploy console
    # (5145, one record per file touched, is left out: it can run to millions on a file server)
    "microsoft-windows-security-auditing": {4688, 4697, 4624, 4720, 4722, 4732, 4728, 4756, 4698, 4699, 5058, 5140},
    "microsoft-windows-eventlog": {1102, 104},
    "eventlog": {104},
    "msiinstaller": {1033, 11707, 1040, 1042, 11724},
    "powershell": {400, 403, 600},
    "microsoft-windows-powershell": {4104},
    "microsoft-windows-sysmon": {1, 3, 11, 22},
    "microsoft-windows-windows defender": {1116, 1117, 5001, 5007},
    "microsoft-windows-taskscheduler": {106, 140, 141, 200},
    "microsoft-windows-terminalservices-localsessionmanager": {21, 24, 25},
}


def default_want(vendor_providers=()) -> evtx.Want:
    vendor = list(vendor_providers)

    def want(eid: int, provider: str) -> bool:
        ids = WANTED_EVENTS.get(provider.lower())
        if ids is not None and eid in ids:
            return True
        return any(rx.search(provider) for rx in vendor)
    return want

# Logs the coverage section always reports on, present or not: their absence changes what silence means.
KEY_LOGS = {
    "System": "service installs (7045), service state (7036, 7040), log cleared (104)",
    "Security": "process creation (4688), logons (4624), service install (4697), accounts (4720, 4732), "
                "log cleared (1102)",
    "Application": "MSI installs (1033, 11707), ScreenConnect, LogMeIn, Pulseway and other vendor events",
    "Windows PowerShell": "PowerShell engine start with host application (400, 600)",
    "Microsoft-Windows-PowerShell/Operational": "script block logging (4104)",
    "Microsoft-Windows-Sysmon/Operational": "process tree, network, DNS (1, 3, 22)",
    "Microsoft-Windows-Windows Defender/Operational": "detections and tampering (1116, 5001, 5007)",
    "Microsoft-Windows-TaskScheduler/Operational": "scheduled task persistence (106, 140, 200)",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": "interactive and RDP sessions (21-25)",
}


def load(root: str, *, want: evtx.Want | None = None,
         progress: Callable[[str], None] = lambda _m: None) -> tuple[Evidence, EvidencePaths]:
    paths = resolve(root)
    ev = Evidence(root=paths.root, windows_root=paths.system_root)

    def run(label: str, fn, *args):
        try:
            n = fn(*args)
            progress(f"parsed {label}" + (f" ({n} records)" if isinstance(n, int) else ""))
        except Exception as exc:          # one bad artifact must never sink the triage
            msg = f"{label}: {type(exc).__name__}: {exc}"
            ev.warnings.append(msg)
            progress(f"[!] {msg}")

    ev.sources = {
        "SOFTWARE": paths.rel(paths.software_hive) or None,
        "SYSTEM": paths.rel(paths.system_hive) or None,
        "Amcache.hve": paths.rel(paths.amcache) or None,
        "event logs": f"{len(paths.evtx)} .evtx files" if paths.evtx else None,
        "user hives": f"{sum(1 for u in paths.users if u.ntuser)} NTUSER.DAT" if paths.users else None,
    }
    for p, why in paths.skipped:
        progress(f"skipped {paths.rel(p)}: {why}")

    if paths.software_hive:
        run(f"SOFTWARE {paths.rel(paths.software_hive)}", registry.parse_software, paths.software_hive, ev,
            paths.rel(paths.software_hive))
    if paths.system_hive:
        run(f"SYSTEM {paths.rel(paths.system_hive)}", registry.parse_system, paths.system_hive, ev,
            paths.rel(paths.system_hive))
    # user profiles: the folders found, named with their SID from ProfileList when it matches
    by_path = {v.rstrip("\\").rsplit("\\", 1)[-1].lower(): sid for sid, v in ev.sid_profiles.items()}
    for u in paths.users:
        ev.users.append(UserProfile(name=u.name, sid=by_path.get(u.name.lower()),
                                    profile_path=ev.sid_profiles.get(by_path.get(u.name.lower(), ""), None),
                                    profile_dir=paths.rel(u.profile_dir), ntuser=paths.rel(u.ntuser) or None,
                                    usrclass=paths.rel(u.usrclass) or None))
        if u.ntuser:
            run(f"NTUSER.DAT {u.name}", registry.parse_ntuser, u.ntuser, ev, paths.rel(u.ntuser), u.name)
    registry.name_bam_users(ev)

    if paths.amcache:
        run(f"Amcache.hve {paths.rel(paths.amcache)}", amcache.parse_amcache, paths.amcache, ev,
            paths.rel(paths.amcache))
    pf_dir = paths.under_system("Windows", "Prefetch")
    ev.sources["Prefetch"] = paths.rel(pf_dir) if pf_dir else None
    if pf_dir:
        run("Prefetch", prefetch.parse_prefetch_dir, pf_dir, ev, paths.rel)
    task_dir = paths.under_system("Windows", "System32", "Tasks")
    ev.sources["Scheduled tasks"] = paths.rel(task_dir) if task_dir else None
    if task_dir:
        run("Scheduled tasks", tasks.parse_tasks_dir, task_dir, ev, paths.rel)
    if paths.system_root:
        run("file index", files.index_files, ev, paths, paths.rel)

    if paths.evtx:
        invs, records = evtx.scan_all(((p, paths.rel(p)) for p in paths.evtx), want)
        ev.logs = invs
        ev.events = records
        damaged = sum(1 for i in invs if i.damaged_records or i.error)
        progress(f"parsed {len(invs)} event logs ({sum(i.records for i in invs)} records"
                 + (f", {damaged} with damage" if damaged else "") + ")")
        for inv in invs:
            if inv.error:
                ev.warnings.append(f"event log {inv.path}: unreadable ({inv.error})")
            elif inv.damaged_records:
                ev.warnings.append(f"event log {inv.path}: {inv.damaged_records} damaged record(s) skipped")
    if not ev.host.hostname:
        ev.host.hostname = "unknown-host"
    return ev, paths


def coverage(ev: Evidence) -> list[dict]:
    """One row per key log: present?, records, time span. Missing/empty logs are stated, never silently ignored."""
    by_channel = {}
    for inv in ev.logs:
        if inv.channel:                  # several sources for one channel (.evtx and --ez-csv): the fuller one counts
            cur = by_channel.get(inv.channel.lower())
            if cur is None or inv.records > cur.records:
                by_channel[inv.channel.lower()] = inv
    rows = []
    for channel, why in KEY_LOGS.items():
        inv = by_channel.get(channel.lower())
        if inv is None:
            status = "missing"
        elif inv.error:
            status = "unreadable"
        elif inv.records == 0:
            status = "empty"
        else:
            status = "present"
        rows.append({"log": channel, "status": status, "records": inv.records if inv else 0,
                     "first": inv.first if inv else None, "last": inv.last if inv else None,
                     "path": inv.path if inv else None, "used_for": why})
    return rows
