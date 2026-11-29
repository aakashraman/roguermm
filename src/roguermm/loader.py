"""Resolve --root, then run every generic parser in the right order and return one Evidence object.

Order matters: SOFTWARE first (ProfileList names users and BAM SIDs), then SYSTEM, then each NTUSER.DAT, then event
logs. One bad artifact never stops the run: its error becomes a warning in the report.
"""

from __future__ import annotations

from collections.abc import Callable

from .artifacts import evtx, registry
from .model import Evidence, UserProfile
from .resolver import EvidencePaths, resolve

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
        if inv.channel:
            by_channel.setdefault(inv.channel.lower(), inv)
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
