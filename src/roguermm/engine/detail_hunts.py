"""Hunts over what dedicated parsers extract (ToolDetail): controller, sessions, commands, transfers, settings,
extra persistence. Generic across tools: any parser that fills a ToolDetail gets these.

IDs: C02 cloud-hosted controller, C04 several controllers, C05 self-hosted on an odd port or bare IP,
C06 custom-property oddities, S06 hidden client UI, S07 extra persistence, H02 operator commands,
H05 operator-pushed files, H06 operator sessions.
"""

from __future__ import annotations

import re
from datetime import timedelta

from ..parsers.common import free_mail
from ..util import iso
from .hunts import Finding

# what operators type -> ATT&CK (first match per pattern; all validated against the pinned ATT&CK in tests)
COMMAND_TECHNIQUES = [
    (r"\bwhoami\b|\bquser\b|query user", "T1033"),
    (r"net(\.exe)?\s+(user|group)\b.*?/domain|get-aduser|dsquery", "T1087.002"),
    (r"net(\.exe)?\s+user\b(?!.*?/domain)", "T1087.001"),
    (r"net(\.exe)?\s+localgroup", "T1069.001"),
    (r"net(\.exe)?\s+group\b|get-adgroup", "T1069.002"),
    (r"nltest\b.*?(domain_trusts|dclist)|get-adtrust", "T1482"),
    (r"\bipconfig\b|\barp\s+-a\b|\broute\s+print\b|get-netipconfiguration", "T1016"),
    (r"\bsysteminfo\b|get-computerinfo|\bhostname\b", "T1082"),
    (r"net(\.exe)?\s+view\b|\bping\b.*\s-n\s|test-netconnection|get-adcomputer", "T1018"),
    (r"net(\.exe)?\s+share\b", "T1135"),
    (r"\btasklist\b|get-process\b", "T1057"),
    (r"vssadmin.*delete|wbadmin.*delete|bcdedit.*recoveryenabled", "T1490"),
    (r"wevtutil\s+cl\b|clear-eventlog", "T1685.005"),
    (r"\breg(\.exe)?\s+query\b", "T1012"),
    (r"\bdir\b\s|get-childitem", "T1083"),
]
SUSPICIOUS_PROPERTY = re.compile(r"exploit|crypto|hack|pwn|test|victim|target|bot|^x+$|^\W*$", re.I)


# programs an operator runs by hand (discovery, shells, admin and impact tools): a Prefetch run time inside a remote
# session links them to it. Background programs (svchost, Defender, search) are left out: they run in any window.
HANDS_ON = {
    "whoami": "T1033", "quser": "T1033", "query": "T1033", "qwinsta": "T1033",
    "net": "T1087", "net1": "T1087", "nltest": "T1482", "dsquery": "T1087.002", "adfind": "T1087.002",
    "ipconfig": "T1016", "arp": "T1016", "route": "T1016", "nslookup": "T1016", "netstat": "T1049",
    "systeminfo": "T1082", "hostname": "T1082", "tasklist": "T1057", "klist": "T1558", "cmdkey": "T1555",
    "cmd": "T1059.003", "powershell": "T1059.001", "pwsh": "T1059.001", "wmic": "T1047", "reg": "T1012",
    "sc": "T1543.003", "schtasks": "T1053.005", "certutil": "T1105", "bitsadmin": "T1197", "curl": "T1105",
    "mshta": "T1218.005", "vssadmin": "T1490", "wbadmin": "T1490", "bcdedit": "T1490", "wevtutil": "T1685.005",
    "psexec": "T1569.002", "psexec64": "T1569.002", "taskmgr": "T1057", "regedit": "T1012", "mmc": "T1112",
}
# Prefetch's run time is the launch time to the second (lab round 3); a few seconds of slack after the session's end
# only. 60 s caught the responder's own collection, which started 10 s after the operator left (reg, wevtutil).
SESSION_SLACK_S = 5


def session_programs(ev, d) -> list:
    """Hands-on programs whose Prefetch run time falls inside one of the tool's incoming sessions (lab round 2:
    whoami.exe ran 20:13:15 in a TeamViewer session; TeamViewer logs no commands). Prefetch says when, not who: the
    finding is 'likely', not confirmed."""
    from datetime import timedelta

    from ..parsers import Command
    sessions = [s for s in d.sessions if s.start and s.direction == "incoming"]
    out = []
    for p in ev.prefetch:
        name = (p.exe or "").lower().rsplit(".", 1)[0]
        if name not in HANDS_ON:
            continue
        for run in p.last_runs:
            s = next((s for s in sessions if s.start <= run <= (s.end or s.start) + timedelta(seconds=SESSION_SLACK_S)),
                     None)
            if s:
                out.append(Command(ts=run, text=f"{p.exe.lower()} ran (Prefetch, run count {p.run_count})",
                                   via=f"Prefetch run time inside the session from {s.remote or s.operator or '?'}",
                                   source=p.source, kind="session-program"))
    return sorted(out, key=lambda c: c.ts)


# CISA's remote access guide: one account deploying to 10 or more devices within an hour
MASS_TARGETS, MASS_WINDOW = 10, timedelta(hours=1)
DOWNLOAD_RUN = re.compile(r"invoke-webrequest|\biwr\b|downloadfile|downloadstring|start-bitstransfer|bitsadmin|"
                          r"certutil\S*\s.*-urlcache|\bcurl(?:\.exe)?\s|\bwget\s|https?://", re.I)


def deployment_findings(inst, d) -> list[Finding]:
    """Pushes made FROM this host (a deployment console: PDQ Deploy Database.db). RR-H09 lists them; it is high when
    a package downloads something (the Medusa pattern: a push that fetches and runs a binary). RR-H10 is one console
    user reaching 10+ hosts within an hour."""
    out = []
    hosts = sorted({t for x in d.deployments for t in x.targets})
    risky = [x for x in d.deployments if x.command and DOWNLOAD_RUN.search(x.command)]
    pkgs = list(dict.fromkeys(x.package for x in d.deployments))
    out.append(Finding("RR-H09", f"{inst.name} on this host pushed {len(pkgs)} package(s) to {len(hosts)} host(s)"
                       + (f", {len(risky)} that download something" if risky else ""),
                       "high" if risky else "medium", "confirmed", ["T1072"],
                       "This host is a deployment console. Check each push against the change record: who ran it "
                       "(console user), when (inside the maintenance window?), which hosts, and what the package "
                       "runs. A package that downloads and runs a binary is how Medusa pushed its encryptor "
                       "(CISA AA25-071A). Triage the target hosts too.",
                       d.deployments[0].started, [inst.key],
                       [(f"{iso(x.started)} {x.operator or '?'}: '{x.package}' -> {', '.join(x.targets[:8])}"
                         + (f" | {x.command[:120]}" if x.command else ""), x.source)
                        for x in (risky + [y for y in d.deployments if y not in risky])[:6]]))
    by_op: dict = {}
    for x in d.deployments:
        by_op.setdefault(x.operator or "?", []).append(x)
    for op, deps in sorted(by_op.items()):
        pushes = sorted((x.started, t) for x in deps if x.started for t in x.targets)
        best, best_ts = 0, None
        for i, (ts, _t) in enumerate(pushes):
            n = len({t for u, t in pushes[i:] if u - ts <= MASS_WINDOW})
            if n > best:
                best, best_ts = n, ts
        if best >= MASS_TARGETS:
            out.append(Finding("RR-H10", f"{op} pushed to {best} hosts within an hour through {inst.name}", "high",
                               "confirmed", ["T1072"],
                               "One account deploying to 10 or more devices within an hour (CISA's remote access "
                               "guide): ransomware crews push their encryptor this way. Confirm it was a planned "
                               "change.", best_ts, [inst.key],
                               [(f"{iso(x.started)} '{x.package}' -> {len(x.targets)} host(s)", x.source)
                                for x in deps[:6]]))
    return out


def command_techniques(text: str) -> list[str]:
    out = []
    for rx, tid in COMMAND_TECHNIQUES:
        if tid not in out and re.search(rx, text or "", re.I):
            out.append(tid)
    return out


def detail_hunts(instances, allowlist_given: bool) -> list[Finding]:
    out: list[Finding] = []
    by_tool: dict[str, set[str]] = {}
    for inst in instances:
        d = inst.detail
        if d is None:
            continue
        relays = [c for c in d.controllers if c.kind in ("relay", "server")]
        for c in relays:                      # one controller per host: RustDesk's 21116 / 21117 are one server
            by_tool.setdefault(inst.tool.id, set()).add(c.value.lower())
        for c in d.controllers:
            if c.kind == "tenant":
                by_tool.setdefault(inst.tool.id, set()).add(f"tenant {c.value}")
        trusted = inst.authorized is True
        # ---------------------------------------------------------------- tenant / account
        if not trusted:
            for c in d.controllers:
                mail = c.value if c.kind == "account" else c.extra.get("email")
                if c.kind in ("account", "tenant") and free_mail(mail):
                    out.append(Finding("RR-C03", f"{inst.name} is tied to a free-mail account {mail}", "medium",
                                       "confirmed", ["T1585", "T1219.002"],
                                       "MSPs register RMM tenants with company domains; a free-mail tenant or account "
                                       "is typical of a trial set up by an attacker.", None, [inst.key],
                                       [(f"{c.kind} {c.value}", c.source)]))
        # ---------------------------------------------------------------- unattended access
        by_cmd = d.settings.get("unattended_password_set_by_command")
        if by_cmd or d.settings.get("unattended_password"):
            pw_sessions = [s for s in d.sessions if (s.auth or "").lower() == "passwd"]
            cfg = [c for c in d.commands if c.kind == "config"]
            out.append(Finding(
                "RR-P05", f"{inst.name} has unattended access configured"
                + (" from the command line" if by_cmd else ""), "high" if by_cmd or pw_sessions else "medium",
                "confirmed", ["T1133"],
                "A saved password lets the remote side connect without anyone accepting on screen"
                + (f"; {len(pw_sessions)} session(s) used it" if pw_sessions else "") + ".", None, [inst.key],
                [(f"set by command: {c.text}", c.source) for c in cfg[:2]]
                + ([(f"unattended password {d.settings['unattended_password']}", d.settings_source.get(
                    "unattended_password"))] if d.settings.get("unattended_password") else [])
                + [(f"session from {s.remote} accepted with Passwd at {iso(s.start)}", s.source)
                   for s in pw_sessions[:4]]))
        # ---------------------------------------------------------------- controller
        c05_hosts: set[str] = set()
        for c in relays:
            ev = [(f"{inst.tool.name} relay {c.value}:{c.port} ({c.hosting}, {c.extra.get('session_type')})", c.source)]
            if c.hosting == "cloud" and not trusted:
                out.append(Finding(
                    "RR-C02", f"{inst.name} is controlled by cloud instance {c.value}", "medium", "confirmed",
                    ["T1219.002"],
                    "Vendor-hosted instance (cloud or free trial), the setup used for most rogue ScreenConnect clients. "
                    "Confirm the relay belongs to your MSP (add it to the allowlist under controllers).",
                    None, [inst.key], ev))
            # one RR-C05 per host, listing every port seen for it
            same = [x for x in relays if x.value.lower() == c.value.lower()]
            ports = sorted({x.port for x in same if x.port})
            odd = [p for p in ports if p not in (443, 80)]
            # a relay is only notable when self-hosted on an odd port / IP; a tool's own server (SimpleHelp,
            # MeshCentral, NetSupport gateway, custom RustDesk server) always is, until it is allowlisted
            if (c.hosting == "self-hosted" and not trusted and c.value.lower() not in c05_hosts
                    and (any(x.kind == "server" for x in same) or c.extra.get("bare_ip") or odd)):
                c05_hosts.add(c.value.lower())
                where = f"{c.value}:{'/'.join(map(str, ports))}" if ports else c.value
                server = any(x.kind == "server" for x in same)
                out.append(Finding(
                    "RR-C05", f"{inst.name} reports to a self-hosted server {where}", "medium", "confirmed",
                    ["T1219.002"] + (["T1571"] if odd else []),
                    "Self-hosted " + ("server" if server else "relay")
                    + (" on a bare IP address" if c.extra.get("bare_ip") else "")
                    + (" on port 8041 (ScreenConnect's self-hosted default)" if odd == [8041] else
                       f" on port {'/'.join(map(str, odd))}" if odd else "")
                    + ": confirm it is your MSP's (allowlist it under controllers); attacker-run and cracked servers "
                    "are common in RMM abuse.", None, [inst.key],
                    [(f"{inst.tool.name} {x.kind} {x.value}:{x.port} ({x.hosting})", x.source) for x in same]))
            company = c.extra.get("company")
            props = c.extra.get("custom_properties") or []
            if c.extra.get("session_type") == "Access" and not company and not trusted:
                out.append(Finding("RR-C06", f"{inst.name} has no Company property", "low", "possible", ["T1219.002"],
                                   "MSP deployments normally tag clients with the customer's company; a blank one is "
                                   "typical of a one-off attacker install.", None, [inst.key], ev))
            odd = [p for p in props if SUSPICIOUS_PROPERTY.search(p)]
            if odd:
                out.append(Finding("RR-C06", f"{inst.name} custom properties look suspicious: {', '.join(odd)}",
                                   "medium", "likely", ["T1219.002"],
                                   "Custom properties are set by whoever built the installer.", None, [inst.key], ev))
        # ---------------------------------------------------------------- stealth / persistence
        hidden = {k: v for k, v in d.settings.items()
                  if (k.endswith(("Icon", "OnConnect", "Banner")) and v == "false") or k.startswith("hidden_ui:")}
        if hidden:
            out.append(Finding("RR-S06", f"{inst.name} client UI is hidden from the user", "medium", "confirmed",
                               ["T1564.003"], "Tray icon / connection balloon / 'under control' banner turned off: the "
                               "user does not see that someone is connected. MSPs sometimes do this too.",
                               None, [inst.key], [(f"{k.removeprefix('hidden_ui:')} = {hidden[k]}", None) for k in sorted(hidden)]))
        for what, src in d.persistence:
            if what.startswith("SafeBoot"):
                fid, sev, techs = "RR-S07", "medium", ["T1688", "T1112"]
            elif what.startswith("LSA"):
                fid, sev, techs = "RR-S07", "high", ["T1547.002"]
            elif "service" in what and "renamed" in what:     # e.g. MeshAgent installed under a Windows-like name
                fid, sev, techs = "RR-S02", "high", ["T1036.004", "T1543.003"]
            else:
                fid, sev, techs = "RR-S07", "high" if "renamed" in what else "medium", ["T1556"]
            out.append(Finding(fid, f"{inst.name}: {what.split(':')[0]}", sev, "confirmed", techs,
                               what, None, [inst.key], [(what, src)]))
        # ---------------------------------------------------------------- hands-on
        operator_cmds = [c for c in d.commands if c.kind == "operator"]       # config commands feed RR-P05
        with_text = [c for c in operator_cmds if c.text]
        if with_text:
            techs = []
            for c in with_text:
                for t in command_techniques(c.text):
                    if t not in techs:
                        techs.append(t)
            shells = ["T1059.001" if (c.source and str(c.source.path).lower().endswith(".ps1")) else "T1059.003"
                      for c in with_text]
            out.append(Finding("RR-H02", f"Operator ran {len(with_text)} command script(s) through {inst.tool.name}",
                               "high", "confirmed", sorted(set(shells)) + techs,
                               "The scripts the RMM wrote to disk hold the exact commands typed by the remote operator."
                               + (" They include discovery or impact commands." if techs else ""),
                               with_text[0].ts, [inst.key],
                               [(f"{(c.text or '')[:160]}", c.source) for c in with_text[:6]]))
        only_len = [c for c in operator_cmds if not c.text]
        if only_len:
            out.append(Finding("RR-H02", f"{len(only_len)} command(s) executed through {inst.tool.name} "
                               "(content not logged)", "high", "confirmed", ["T1059"],
                               "The event log records only the command length; look for the matching run scripts "
                               "and 4688 / PowerShell events at the same times.", only_len[0].ts, [inst.key],
                               [(f"command of length {c.length}", c.source) for c in only_len[:6]]))
        progs = [c for c in d.commands if c.kind == "session-program"]
        if progs:
            names = sorted({c.text.split(" ", 1)[0] for c in progs})
            techs = sorted({HANDS_ON[n.rsplit(".", 1)[0]] for n in names})
            out.append(Finding("RR-H08", f"{len(names)} hands-on program(s) ran during a {inst.name} session: "
                               + ", ".join(names[:6]), "high" if len(names) > 1 else "medium", "likely", techs,
                               "Prefetch run times inside the remote session. Prefetch records when a program ran, "
                               "not who ran it: confirm with 4688, Sysmon or PowerShell logs, or with the operator's "
                               "screen recording if the tool keeps one.", progs[0].ts, [inst.key],
                               [(f"{iso(c.ts)} {c.text}; {c.via}", c.source) for c in progs[:6]]))
        ran = [t for t in d.transfers if t.action.lower().startswith("run")]
        if ran:
            out.append(Finding("RR-H05", f"Operator pushed and ran {len(ran)} file(s) through {inst.tool.name}",
                               "high", "confirmed", ["T1105", "T1204.002"],
                               "Files sent with the Run / RunElevated action are executed on the endpoint at once.",
                               ran[0].ts, [inst.key], [(f"{t.action}: {', '.join(t.files)[:160]}", t.source)
                                                       for t in ran[:6]]))
        pushed = [t for t in d.transfers if not t.action.lower().startswith("run") and t.direction != "from_endpoint"]
        if pushed:
            out.append(Finding("RR-H05", f"{len(pushed)} file(s) pushed to the endpoint through {inst.tool.name}",
                               "medium", "confirmed", ["T1105"],
                               "Files the operator transferred or dropped in the tool's working folders.",
                               pushed[0].ts, [inst.key], [(f"{t.action}: {', '.join(t.files)[:160]}", t.source)
                                                          for t in pushed[:6]]))
        taken = [t for t in d.transfers if t.direction == "from_endpoint"]
        if taken:
            out.append(Finding("RR-H07", f"{len(taken)} file(s) taken from the endpoint through {inst.tool.name}",
                               "high", "confirmed", ["T1041"],
                               "Files copied from this host to the remote operator over the RMM channel: treat them "
                               "as exfiltrated and check what they contain.", taken[0].ts, [inst.key],
                               [(f"{t.action}: {', '.join(t.files)[:160]}", t.source) for t in taken[:6]]))
        if d.sessions:
            ops = sorted({s.operator for s in d.sessions if s.operator})
            out.append(Finding("RR-H06", f"{len(d.sessions)} remote session(s) on {inst.name}"
                               + (f" by {', '.join(ops)}" if ops else ""), "medium", "confirmed", ["T1219.002"],
                               "Operator connections recorded by the client.", d.sessions[0].start or d.sessions[0].end,
                               [inst.key], [(f"{s.operator or s.auth or s.remote or '?'}: {s.start} -> {s.end}", s.source)
                                           for s in d.sessions[:6]]))
        if d.deployments:
            out += deployment_findings(inst, d)
    for tool, relays in by_tool.items():
        if len(relays) > 1:
            keys = [i.key for i in instances if i.tool.id == tool]
            name = next(i.tool.name for i in instances if i.tool.id == tool)
            out.append(Finding("RR-C04", f"{len(relays)} different {name} controllers on one host", "high", "confirmed",
                               ["T1219.002"], "Several servers control the same product here: e.g. an MSP's instance "
                               "and an attacker's, or a backup instance for re-entry.", None, keys,
                               [(r, None) for r in sorted(relays)]))
    return out
