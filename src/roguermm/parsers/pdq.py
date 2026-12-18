"""PDQ Deploy: an agentless deployment console (docs/RMM-ARTIFACTS.md#pdq-deploy). Not lab-tested yet.

The tool leaves evidence on two kinds of host, and one host can be both:

  console  ProgramData\\Admin Arsenal\\PDQ Deploy\\Database.db (SQLite: Deployments + DeploymentComputers): every
           push with its package, console user, console, start and finish (console LOCAL time), and each target;
           PDQDeployAuditLog.log (package commands, Created times with the UTC offset); console_summary.txt
           (Background Service User, License Email). Pushes become ToolDetail.deployments.
  target   7045 PDQDeployRunner-<n> (image under %windir%\\AdminArsenal\\PDQDeployRunner\\, account = the deploy
           user), 7036 running / stopped, the console's address in 5140 (ADMIN$) or 4624 type 3 just before, and the
           runner's process tree (runner -> cmd script.cmd -> PowerShell wrapper -> package -> payload). Each push
           becomes a session from the console; the runner's descendants are the package's commands.

Sources: PDQ docs (database, files and registry settings, target service), CISA AA25-071A (Medusa pushed its
encryptor with PDQ Deploy), The DFIR Report 2025-02-24 (PDQ Deploy brought in and run from C:\\Temp).
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone

from ..model import SourceRef
from ..util import redact_secrets
from . import Command, Controller, Deployment, Session, ToolDetail
from .common import files, hive_values, read_text

RUNNER_SVC = re.compile(r"^PDQDeployRunner-\d+$", re.I)
RUNNER_EXE = re.compile(r"\\PDQDeployRunner-\d+\.exe$", re.I)
OFFSET = re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*([+-])(\d{2}):?(\d{2})\b")
SUMMARY_KEYS = {"background service user": "background_service_user", "run as": "run_as",
                "deploy user": "deploy_user", "license email": "license_email", "license name": "license_name",
                "version": "console_version"}
FREE_PUSH_SLACK = timedelta(seconds=60)          # the console logs on and opens ADMIN$ seconds before the 7045


def parse(ev, inst) -> ToolDetail:
    d = ToolDetail()
    _console(ev, d)
    _target(ev, d)
    d.commands.sort(key=lambda c: (c.ts is None, c.ts))
    d.sessions.sort(key=lambda s: (s.start is None, s.start))
    return d


# --------------------------------------------------------------------------- console
def _bias(ev) -> timedelta | None:
    """UTC - local for the console, from TimeZoneInformation ActiveTimeBias (minutes; at collection time)."""
    cs = ev.host.control_set or "ControlSet001"
    vals = hive_values(ev, "SYSTEM", f"{cs}\\Control\\TimeZoneInformation") or {}
    b = {k.lower(): v for k, v in vals.items()}.get("activetimebias")
    if not isinstance(b, int):
        return None
    if b >= 2**31:
        b -= 2**32
    return timedelta(minutes=b)


def _local(text, shift: timedelta) -> datetime | None:
    if text in (None, ""):
        return None
    s = str(text).strip().replace("T", " ")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return (datetime.strptime(s[:26], fmt) + shift).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _pick(cols: list[str], *names: str) -> str | None:
    low = {c.lower(): c for c in cols}
    return next((low[n.lower()] for n in names if n.lower() in low), None)


def _read_db(path: str) -> tuple[list[dict], list[dict]]:
    """Deployments and DeploymentComputers rows. The evidence is never opened in place: the file and its -wal / -shm
    are copied first (uncheckpointed pushes live in the WAL)."""
    tmp = tempfile.mkdtemp(prefix="roguermm-pdq-")
    try:
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(path + suffix):
                shutil.copyfile(path + suffix, os.path.join(tmp, "Database.db" + suffix))
        con = sqlite3.connect(os.path.join(tmp, "Database.db"))
        con.row_factory = sqlite3.Row
        try:
            tables = {r[0].lower(): r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}

            def rows(name):
                t = tables.get(name.lower())
                return [dict(r) for r in con.execute(f'SELECT * FROM "{t}"')] if t else []
            return rows("Deployments"), rows("DeploymentComputers")
        finally:
            con.close()
    except sqlite3.Error:
        return [], []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _console(ev, d: ToolDetail) -> None:
    folder = r"\\programdata\\admin arsenal\\pdq deploy\\"
    offset = None
    for f in files(ev, folder + r"pdqdeployauditlog\.log$"):
        text = read_text(ev, f)
        m = OFFSET.search(text)
        if m:                                       # "Created 2026-05-05 09:30:00-07:00": local = UTC - 7 h
            sign = 1 if m.group(1) == "+" else -1
            offset = -sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
            d.settings["console_utc_offset"] = f"{m.group(1)}{m.group(2)}:{m.group(3)} (audit log)"
        for line in text.splitlines():
            pkg = re.search(r"package\W{0,3}(?:name)?\W{1,3}['\"]?([^'\",;]+?)['\"]?\s*(?:[,;]|$)", line, re.I)
            cmd = re.search(r"(?:command|script|powershell)\w*\W{1,3}(.+)$", line, re.I)
            if pkg and cmd and re.search(r"creat|add|new", line, re.I):
                d.commands.append(Command(ts=None, text=f"{pkg.group(1).strip()}: {redact_secrets(cmd.group(1).strip())}"[:4000],
                                          via="PDQ Deploy package created (audit log)", source=f.source,
                                          kind="package"))
    shift = offset if offset is not None else _bias(ev)
    if shift is None:
        shift = timedelta(0)
        d.notes.append("PDQ Deploy times are the console's local time and no UTC offset was found: shown as UTC")
    elif "console_utc_offset" not in d.settings:
        mins = -int(shift.total_seconds() // 60)
        d.settings["console_utc_offset"] = f"{'+' if mins >= 0 else '-'}{abs(mins) // 60:02d}:{abs(mins) % 60:02d} " \
                                           "(registry ActiveTimeBias, at collection time)"
    for f in files(ev, folder + r"console_summary\.txt$"):
        for line in read_text(ev, f, 256 * 1024).splitlines():
            k, _, v = line.partition(":")
            key = SUMMARY_KEYS.get(k.strip().lower())
            if key and v.strip():
                d.settings[key] = v.strip()
                d.settings_source[key] = f.source
        if d.settings.get("license_email"):
            d.controllers.append(Controller(kind="account", value=d.settings["license_email"].lower(), source=f.source,
                                            extra={"what": "PDQ Deploy license e-mail (whoever registered it)"}))
    for f in files(ev, folder + r"database\.db$"):
        deps, comps = _read_db(os.path.join(ev.root, f.source.path))
        if not deps:
            continue
        dc = list(deps[0].keys())
        cc = list(comps[0].keys()) if comps else []
        c_id, c_pkg = _pick(dc, "DeploymentId", "Id"), _pick(dc, "PackageName", "Name")
        c_user, c_con = _pick(dc, "DeployConsoleUser", "DeployedBy", "UserName"), _pick(dc, "DeployConsole", "Console")
        c_start, c_end = _pick(dc, "Started", "StartTime", "Created"), _pick(dc, "Finished", "EndTime")
        t_id = _pick(cc, "DeploymentId")
        t_name, t_status = _pick(cc, "ShortName", "Name", "ComputerName", "HostName"), _pick(cc, "Status", "Result")
        by_dep: dict = {}
        for r in comps:
            if t_id and t_name:
                by_dep.setdefault(r.get(t_id), []).append(r)
        for r in deps:
            targets = by_dep.get(r.get(c_id), [])
            d.deployments.append(Deployment(
                started=_local(r.get(c_start), shift), finished=_local(r.get(c_end), shift),
                package=str(r.get(c_pkg) or "?"), operator=str(r.get(c_user) or "") or None,
                console=str(r.get(c_con) or "") or None,
                targets=[str(t.get(t_name)) for t in targets if t.get(t_name)],
                statuses={str(t.get(t_name)): str(t.get(t_status)) for t in targets if t.get(t_name) and t_status},
                source=SourceRef(f.source.path, f"Deployments {c_id}={r.get(c_id)}")))
    for dep in d.deployments:                        # the package's command, when the audit log has it
        cmd = next((c.text.split(": ", 1)[1] for c in d.commands
                    if c.text and c.text.split(": ", 1)[0].lower() == dep.package.lower()), None)
        dep.command = cmd
    d.deployments.sort(key=lambda x: (x.started is None, x.started))
    if d.deployments:
        hosts = sorted({t for x in d.deployments for t in x.targets})
        d.settings["pushes"] = f"{len(d.deployments)} deployment(s) to {len(hosts)} host(s) (Database.db)"


# --------------------------------------------------------------------------- target
def _addr(e) -> str | None:
    ip = str(e.data.get("IpAddress") or e.data.get("SourceAddress") or "").strip()
    ip = ip.removeprefix("::ffff:")
    return None if ip in ("", "-", "::1", "127.0.0.1") else ip


def _target(ev, d: ToolDetail) -> None:
    sec = [e for e in ev.events if e.provider == "Microsoft-Windows-Security-Auditing"]
    logons = sorted([e for e in sec if (e.event_id == 5140 and "admin$" in str(e.data.get("ShareName") or "").lower())
                     or (e.event_id == 4624 and str(e.data.get("LogonType")) == "3")],
                    key=lambda e: e.ts or datetime.min.replace(tzinfo=timezone.utc))
    states = [e for e in ev.events if e.provider == "Service Control Manager" and e.event_id == 7036]
    procs = [e for e in ev.events if (e.provider == "Microsoft-Windows-Security-Auditing" and e.event_id == 4688)
             or (e.provider == "Microsoft-Windows-Sysmon" and e.event_id == 1)]
    installs = [e for e in ev.events if e.provider == "Service Control Manager" and e.event_id == 7045
                and RUNNER_SVC.match(str(e.data.get("ServiceName") or ""))]
    consoles = []
    for e in sorted(installs, key=lambda x: (x.ts is None, x.ts)):
        name = str(e.data.get("ServiceName"))
        account = str(e.data.get("AccountName") or "") or None
        end = next((s.ts for s in states if s.ts and e.ts and s.ts >= e.ts
                    and str(s.data.get("param1") or "").lower() == name.lower()
                    and str(s.data.get("param2") or "").lower() == "stopped"), None)
        src = None
        if e.ts:
            near = [x for x in logons if x.ts and e.ts - FREE_PUSH_SLACK <= x.ts <= e.ts + timedelta(seconds=2)
                    and _addr(x)]
            near.sort(key=lambda x: (x.event_id != 5140, abs((e.ts - x.ts).total_seconds())))
            src = near[0] if near else None
        ip = _addr(src) if src else None
        d.sessions.append(Session(start=e.ts, end=end, operator=account, remote=ip, source=e.source,
                                  auth=f"pushed as service {name}" + (f" ({src.event_id} from {ip})" if ip else "")))
        if ip:
            consoles.append((ip, src))
        for c in _runner_tree(procs, e.ts, end):
            d.commands.append(c)
    for ip, src in consoles:
        d.controllers.append(Controller(kind="remote-ip", value=ip, source=src.source,
                                        extra={"what": "PDQ Deploy console that pushed to this host "
                                                       f"({'5140 ADMIN$' if src.event_id == 5140 else '4624 type 3'})"}))
    seen = set()
    d.controllers = [c for c in d.controllers if not ((c.kind, c.value) in seen or seen.add((c.kind, c.value)))]
    for f in files(ev, r"\\windows\\adminarsenal\\pdqdeployrunner\\.+\.(ps1|cmd|bat)$"):
        text = read_text(ev, f, 16 * 1024).strip()
        if text:
            d.commands.append(Command(ts=f.modified, text=redact_secrets(text), via="PDQ Deploy runner script left on disk",
                                      source=f.source))
    if installs:
        d.settings["pushes_received"] = f"{len(installs)} (7045 PDQDeployRunner-<n>)"


def _runner_tree(procs, start, end) -> list[Command]:
    """Everything the runner started during the push: runner -> cmd (script.cmd) -> wrapper -> package -> payload."""
    if not start:
        return []
    hi = (end or start + timedelta(hours=1)) + timedelta(seconds=5)
    window = [p for p in procs if p.ts and start - timedelta(seconds=5) <= p.ts <= hi]
    window.sort(key=lambda p: p.ts)
    pids, guids, out = set(), set(), []
    for p in window:
        img = str(p.data.get("NewProcessName") or p.data.get("Image") or "")
        if RUNNER_EXE.search(img):
            pids.add(str(p.data.get("NewProcessId") or "").lower())
            guids.add(str(p.data.get("ProcessGuid") or ""))
            continue
        parent_pid = str(p.data.get("ProcessId") or "").lower() if p.event_id == 4688 else None
        parent_guid = str(p.data.get("ParentProcessGuid") or "") if p.event_id == 1 else None
        parent_img = str(p.data.get("ParentProcessName") or p.data.get("ParentImage") or "")
        if (parent_pid and parent_pid in pids) or (parent_guid and parent_guid in guids) or \
                (not parent_pid and not parent_guid and RUNNER_EXE.search(parent_img)):
            pids.add(str(p.data.get("NewProcessId") or "").lower())
            guids.add(str(p.data.get("ProcessGuid") or ""))
            if img.lower().endswith("\\conhost.exe"):
                continue
            cmd = redact_secrets(str(p.data.get("CommandLine") or "")) or img
            out.append(Command(ts=p.ts, text=cmd, via="PDQ Deploy package step (child of the runner)", source=p.source))
    return out
