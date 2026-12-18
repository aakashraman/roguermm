"""Build the triage report (one dict, the contract) and render it as JSON, Markdown and a single-file HTML page.

The report dict is the stable contract: HTML, Markdown and the terminal view are rendered from it, never from
internal objects, so every renderer shows the same facts. Section order follows docs/DESIGN.md section 8:

  verdict -> rmm_instances -> story -> attack_matrix -> findings -> pivots -> playbook -> timeline -> coverage
"""

from __future__ import annotations

import csv
import json
import os
from datetime import datetime, timezone
from importlib import resources

from jinja2 import Environment, select_autoescape

from .. import FULL_NAME, SUBTITLE, __version__, attack, catalog
from ..loader import coverage
from ..model import Evidence, to_jsonable
from ..util import iso

SCHEMA = "roguermm.report/0.3"


def _instance(i, mined) -> dict:
    return {
        "key": i.key, "tool_id": i.tool.id, "tool": i.tool.name, "name": i.name, "instance_id": i.instance_id,
        "category": i.tool.category, "depth": i.tool.depth, "sources": i.tool.sources, "also_matches": i.aliases,
        "modes": i.modes, "first_seen": iso(i.first_seen), "last_seen": iso(i.last_seen),
        "authorized": i.authorized, "authorization": i.allow_reason or ("unknown: no allowlist supplied"
                                                                        if i.authorized is None else None),
        "users": i.users, "services": [{"name": s.name, "image_path": s.image_path, "start": s.start_label,
                                        "account": s.account} for s in i.services],
        "executables": i.exe_paths, "sha1": i.sha1s, "website": i.tool.website,
        "artifacts": [{"kind": h.kind, "strength": h.strength, "ts": iso(h.ts), "what": h.summary,
                       "source": str(h.source)} for h in sorted(i.hits, key=lambda h: (iso(h.ts) or "~", h.kind))],
        "logs": [{"path": m.path, "source": str(m.source), "description": m.description, "size": m.size,
                  "lines": [{"line": n, "text": t} for n, t in m.lines], "ips": m.ips, "emails": m.emails,
                  "error": m.error} for m in mined.get(i.key, [])],
        "references": i.tool.references,
        "detail": _detail(i.detail),
    }


def _src(s) -> str | None:
    return str(s) if s else None


def _detail(d) -> dict | None:
    """What a dedicated parser extracted: controller, sessions, commands, transfers, settings, persistence."""
    if d is None:
        return None
    return {
        "controllers": [{"kind": c.kind, "value": c.value, "port": c.port, "hosting": c.hosting,
                         "extra": {k: v for k, v in c.extra.items() if v not in (None, "", [], False)},
                         "source": _src(c.source)} for c in d.controllers],
        "sessions": [{"start": iso(s.start), "end": iso(s.end), "minutes": s.minutes, "operator": s.operator,
                      "remote": s.remote, "auth": s.auth, "direction": s.direction, "source": _src(s.source)}
                     for s in d.sessions],
        "commands": [{"ts": iso(c.ts), "text": c.text, "length": c.length, "via": c.via, "kind": c.kind,
                      "source": _src(c.source)} for c in d.commands],
        "transfers": [{"ts": iso(t.ts), "action": t.action, "files": t.files, "direction": t.direction,
                       "source": _src(t.source)} for t in d.transfers],
        "settings": d.settings,
        "persistence": [{"what": w, "source": _src(s)} for w, s in d.persistence],
        "versions": d.versions, "notes": d.notes,
        "deployments": [{"started": iso(x.started), "finished": iso(x.finished), "package": x.package,
                         "operator": x.operator, "console": x.console, "targets": x.targets,
                         "statuses": x.statuses, "command": x.command, "source": _src(x.source)}
                        for x in d.deployments],
    }


def controller_label(inst: dict) -> str:
    """'instance-k2m9p1-relay.screenconnect.com:443 (cloud)' for the tools table; '-' when unknown."""
    d = inst.get("detail") or {}
    order = {"relay": 0, "server": 0, "tenant": 1, "account": 2, "remote-id": 3, "remote-ip": 4}
    ctrls = sorted((c for c in d.get("controllers", []) if c["kind"] in order), key=lambda c: order[c["kind"]])
    if not ctrls:
        return "-"
    c = ctrls[0]
    more = f" +{len(ctrls) - 1}" if len(ctrls) > 1 else ""
    if c["kind"] in ("relay", "server"):
        return f"{c['value']}{':' + str(c['port']) if c['port'] else ''} ({c['hosting'] or '?'}){more}"
    return f"{c['kind']} {c['value']}{more}"


def _finding(f) -> dict:
    return {"id": f.id, "title": f.title, "severity": f.severity, "confidence": f.confidence,
            "techniques": [{"id": t, "name": attack.technique(t).name, "url": attack.technique(t).url}
                           for t in f.techniques],
            "description": f.description, "ts": iso(f.ts), "instances": f.instances,
            "evidence": [{"what": w, "source": str(s) if s else "-"} for w, s in f.evidence]}


def build(ev: Evidence, analysis=None, *, generated: datetime | None = None) -> dict:
    generated = generated or datetime.now(timezone.utc)
    a = analysis
    if a is None:
        verdict = {"status": "not-analysed", "label": "NOT ANALYSED", "headline": "Evidence loaded, not analysed",
                   "detail": "Run roguermm triage to detect RMM tools."}
        matrix = [{"tactic": t["id"], "name": t["name"], "observed": [], "capability": []} for t in attack.tactics()]
    else:
        verdict, matrix = a.verdict, a.matrix
    snap = catalog.snapshot_info()
    rep = {
        "schema": SCHEMA,
        "tool": {"name": "RogueRMM", "full_name": FULL_NAME, "subtitle": SUBTITLE, "version": __version__,
                 "attack_version": attack.version(),
                 "catalog": {"lolrmm_snapshot": snap["snapshot"], "lolrmm_tools": snap["count"],
                             "curated_tools": sum(1 for t in catalog.tools() if t.kb_entry),
                             "license": snap["license"]}},
        "generated": iso(generated),
        "evidence": {"root": ev.root, "windows_root": ev.windows_root, "sources": ev.sources,
                     "allowlist": bool(a and a.allowlist_given)},
        "host": to_jsonable(ev.host),
        "users": to_jsonable(ev.users),
        "verdict": verdict,
        "rmm_instances": [_instance(i, a.mined) for i in a.instances] if a else [],
        "story": a.story if a else [],
        "attack_matrix": matrix,
        "findings": [_finding(f) for f in a.findings] if a else [],
        "pivots": a.pivots if a else [],
        "playbook": a.playbook if a else {"preserve": [], "contain": [], "eradicate": [], "recover": [],
                                          "mistakes": []},
        "timeline": a.timeline if a else [],
        "coverage": {
            "logs": to_jsonable(coverage(ev)),
            "artifact_counts": {
                "services": len(ev.services), "uninstall_entries": len(ev.uninstall), "run_entries": len(ev.run_keys),
                "bam_entries": len(ev.bam), "amcache_entries": len(ev.amcache), "prefetch_files": len(ev.prefetch),
                "scheduled_tasks": len(ev.tasks), "files_indexed": len(ev.files), "event_logs": len(ev.logs),
                "event_records": sum(i.records for i in ev.logs), "events_used": len(ev.events),
            },
        },
        "warnings": list(ev.warnings),
        "fleet_hunts": a.fleet if a else [],
    }
    rep["summary"] = key_summary(rep)
    return rep


# --------------------------------------------------------------------------- renderers
def _env() -> Environment:
    env = Environment(autoescape=select_autoescape(["html", "j2"]), trim_blocks=True, lstrip_blocks=True)
    env.filters["dash"] = lambda v: "-" if v in (None, "", []) else v
    env.filters["t"] = lambda v: (v or "-").replace("T", " ").replace("Z", "")
    env.filters["controller"] = controller_label
    return env


def _template(name: str):
    text = resources.files(__package__).joinpath("templates", name).read_text(encoding="utf-8")
    return _env().from_string(text)


def render_html(report: dict) -> str:
    return _template("report.html.j2").render(r=report)


NL = "\n"


def _md_escape(text) -> str:
    return str(text if text is not None else "-").replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict) -> str:
    r = report
    h = r["host"]
    v = r["verdict"]
    lines = [f"# RogueRMM: {h.get('hostname') or 'unknown host'}", "", f"*{r['tool']['subtitle']}*", "",
             f"RogueRMM {r['tool']['version']} · ATT&CK {r['tool']['attack_version']} · LOLRMM "
             f"{r['tool']['catalog']['lolrmm_snapshot']} · generated {r['generated']}", "",
             "## Verdict", "", f"**{v.get('label', '')}: {v['headline']}**", "", v["detail"], ""]
    if r.get("summary"):
        lines += ["## Key Summary", "", "```text", render_summary_text(r).rstrip(), "```", ""]
    lines += ["## Host", "", "| Field | Value |", "|---|---|"]
    for label, key in (("Hostname", "hostname"), ("Domain", "domain"), ("OS", "os_product"), ("Build", "os_build"),
                       ("Version", "os_display_version"), ("Installed (UTC)", "os_install_time"),
                       ("Time zone", "timezone_key")):
        lines.append(f"| {label} | {_md_escape(h.get(key))} |")
    lines += ["", "## RMM Tools", ""]
    if r["rmm_instances"]:
        lines += ["| Tool | Mode | Controller | Authorization | First seen (UTC) | Last seen (UTC) | Users |",
                  "|---|---|---|---|---|---|---|"]
        for i in r["rmm_instances"]:
            lines.append(f"| {_md_escape(i['name'])} | {', '.join(i['modes'])} | {_md_escape(controller_label(i))} | "
                         f"{_md_escape(i['authorization'])} | "
                         f"{i['first_seen'] or '-'} | {i['last_seen'] or '-'} | {', '.join(i['users']) or '-'} |")
    else:
        lines.append("_None found._")
    lines += ["", "## Activity Summary", ""]
    for s in r["story"]:
        lines.append(f"- **{s['confidence']}** {s['ts'] or ''} {_md_escape(s['text'])}".replace("  ", " "))
    lines += ["", "## Findings", ""]
    if r["findings"]:
        lines += ["| Severity | ID | Finding | ATT&CK | Evidence |", "|---|---|---|---|---|"]
        for f in r["findings"]:
            ev = f["evidence"][0] if f["evidence"] else {"what": "", "source": ""}
            lines.append(f"| {f['severity'].upper()} | {f['id']} | {_md_escape(f['title'])} | "
                         f"{', '.join(t['id'] for t in f['techniques'])} | {_md_escape(ev['source'])} |")
    else:
        lines.append("_None._")
    lines += ["", "## MITRE ATT&CK Mapping", "", f"ATT&CK {r['tool']['attack_version']}.", "",
              "| Tactic | Observed | Capability (not observed) |", "|---|---|---|"]
    for t in r["attack_matrix"]:
        if t["observed"] or t["capability"]:
            obs = ", ".join(f"{x['id']} {x['name']}" for x in t["observed"]) or "-"
            cap = ", ".join(f"{x['id']} {x['name']}" for x in t["capability"]) or "-"
            lines.append(f"| {t['name']} | {obs} | {cap} |")
    lines += ["", "## IOCs and Pivots", ""] + ([f"- {p['kind']}: `{p['value']}` ({p['tool']}; {p['why']})"
                                                for p in r["pivots"]] or ["_None._"])
    lines += ["", "## Response Playbook", ""]
    titles = {"preserve": "Preserve Evidence", "contain": "Containment", "eradicate": "Eradication",
              "recover": "Recovery", "mistakes": "Common Mistakes"}
    for stage in ("preserve", "contain", "eradicate", "recover", "mistakes"):
        steps = r["playbook"].get(stage, [])
        if steps:
            lines += [f"### {titles[stage]}", ""]
            for n, s in enumerate(steps, 1):
                lines.append(f"{n}. {s['text']}")
                for shell, label in (("powershell", "powershell"), ("cmd", "bat")):
                    c = (s.get("commands") or {}).get(shell)
                    if c:
                        lines += ["", f"   ```{label}", f"   {c}", "   ```"]
            lines.append("")
    if r.get("fleet_hunts"):
        from ..engine.fleet import render_markdown as fleet_md
        body = fleet_md(r["fleet_hunts"], h.get("hostname")).split(NL, 1)[1]
        lines += ["## Fleet Hunts", body.replace(NL + "## ", NL + "### "), ""]
    lines += ["## Evidence Coverage", "", "| Log | Status | Records | First (UTC) | Last (UTC) | Used for |",
              "|---|---|---|---|---|---|"]
    for row in r["coverage"]["logs"]:
        lines.append(f"| {row['log']} | {row['status']} | {row['records']} | {row['first'] or '-'} | "
                     f"{row['last'] or '-'} | {row['used_for']} |")
    c = r["coverage"]["artifact_counts"]
    lines += ["", "Artifacts parsed: " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in c.items()), ""]
    if r["warnings"]:
        lines += ["## Warnings", ""] + [f"- {_md_escape(w)}" for w in r["warnings"]] + [""]
    return "\n".join(lines)


FORMATS = ("html", "md", "json", "csv", "txt", "hunts")
FILES = {"html": "report.html", "md": "report.md", "json": "report.json", "timeline": "timeline.csv",
         "pivots": "pivots.csv", "summary": "summary.txt", "hunts": "fleet-hunts.md"}
_FILE_FORMAT = {"html": "html", "md": "md", "json": "json", "timeline": "csv", "pivots": "csv", "summary": "txt",
                "hunts": "hunts"}


def write_all(report: dict, out_dir: str, formats=FORMATS) -> dict[str, str]:
    """Write the chosen outputs: report.html / .md / .json, timeline.csv (Timeline Explorer) and pivots.csv (csv),
    summary.txt (txt), fleet-hunts.md (hunts)."""
    from ..engine.fleet import render_markdown as fleet_md
    unknown = set(formats) - set(FORMATS)
    if unknown:
        raise ValueError(f"unknown output format(s): {', '.join(sorted(unknown))} (choose from {', '.join(FORMATS)})")
    os.makedirs(out_dir, exist_ok=True)
    paths = {k: os.path.join(out_dir, n) for k, n in FILES.items() if _FILE_FORMAT[k] in formats}
    if "json" in paths:
        with open(paths["json"], "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
    if "md" in paths:
        with open(paths["md"], "w", encoding="utf-8") as fh:
            fh.write(render_markdown(report))
    if "html" in paths:
        with open(paths["html"], "w", encoding="utf-8") as fh:
            fh.write(render_html(report))
    if "timeline" in paths:
        with open(paths["timeline"], "w", encoding="utf-8-sig", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["Timestamp (UTC)", "Tool", "Kind", "What", "Source", "Strength/Confidence"])
            for t in report["timeline"]:
                w.writerow([t["ts"] or "", t["tool"], t["kind"], t["what"], t["source"], t["strength"]])
    if "pivots" in paths:
        with open(paths["pivots"], "w", encoding="utf-8-sig", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["Kind", "Value", "Tool", "Why"])
            for p in report["pivots"]:
                w.writerow([p["kind"], p["value"], p["tool"], p["why"]])
    if "summary" in paths:
        with open(paths["summary"], "w", encoding="utf-8") as fh:
            fh.write(render_summary_text(report))
    if "hunts" in paths:
        with open(paths["hunts"], "w", encoding="utf-8") as fh:
            fh.write(fleet_md(report.get("fleet_hunts", []), report["host"].get("hostname")))
    return paths


# --------------------------------------------------------------------------- key summary
BLOCK_KINDS = ("relay", "server", "ip", "domain")
HUNT_KINDS = ("instance id", "tenant", "account", "remote id", "operator", "service name", "sha1")
LOG_GAPS = ("System", "Security", "Application", "Microsoft-Windows-Sysmon/Operational")


def _block_list(pivots) -> list[str]:
    """One entry per host, its ports together: '203.0.113.120:21116/21117'."""
    ports: dict[str, list[str]] = {}
    for p in pivots:
        if p["kind"] in BLOCK_KINDS:
            host, sep, port = str(p["value"]).rpartition(":") if p["kind"] in ("relay", "server") else ("", "", "")
            if not sep or not port.isdigit():
                host, port = str(p["value"]), ""
            got = ports.setdefault(host, [])
            if port and port not in got:
                got.append(port)
    return [f"{h}:{'/'.join(ps)}" if ps else h for h, ps in ports.items()]


def key_summary(rep: dict) -> dict:
    """The few facts a responder needs first: verdict, tools and who controls them, the top findings, what to block,
    what to hunt for, and the first steps. Same data in the terminal, summary.txt and the HTML page."""
    fs = rep["findings"]
    count = {s: sum(1 for f in fs if f["severity"] == s) for s in ("high", "medium", "low", "info")}
    tactics = [row["name"] for row in rep["attack_matrix"] if row["observed"]]
    pb = rep["playbook"]
    steps = pb.get("preserve", [])[:1] + pb.get("contain", [])[:2]
    return {
        "verdict": rep["verdict"].get("label"), "status": rep["verdict"].get("status"),
        "headline": rep["verdict"].get("headline"),
        "counts": {"tools": len(rep["rmm_instances"]), **count},
        "tools": [{"name": i["name"], "modes": i["modes"], "controller": controller_label(i),
                   "allowed": i["authorized"]} for i in rep["rmm_instances"]],
        "top_findings": [{"severity": f["severity"], "id": f["id"], "title": f["title"]}
                         for f in fs if f["severity"] in ("high", "medium")][:5],
        "tactics": tactics,
        "techniques": len({t["id"] for row in rep["attack_matrix"] for t in row["observed"]}),
        "block": _block_list(rep["pivots"])[:8],
        "hunt": [f"{p['kind']} {p['value']}" for p in rep["pivots"] if p["kind"] in HUNT_KINDS][:8],
        "next_steps": [s["text"] for s in steps],
        "gaps": [f"{r['log']} {r['status']}" for r in rep["coverage"]["logs"]
                 if r["status"] != "present" and r["log"] in LOG_GAPS] if rep["rmm_instances"] else [],
    }


def render_summary_text(rep: dict) -> str:
    """summary.txt: plain text, short enough to paste into a ticket or chat."""
    s = rep["summary"]
    h = rep["host"]
    c = s["counts"]
    out = [f"RogueRMM {rep['tool']['version']} key summary: {h.get('hostname') or '?'} ({rep['generated']})", "",
           f"Verdict     {s['verdict']}: {s['headline']}",
           f"Counts      {c['tools']} RMM tool(s); findings {c['high']} high, {c['medium']} medium, {c['low']} low"]
    for n, t in enumerate(s["tools"]):
        allowed = "allowed ?" if t["allowed"] is None else ("allowed" if t["allowed"] else "NOT allowed")
        out.append(f"{'Tools' if n == 0 else '':<12}{t['name']} ({', '.join(t['modes'])}) -> {t['controller']} "
                   f"[{allowed}]")
    for n, f in enumerate(s["top_findings"]):
        out.append(f"{'Top risks' if n == 0 else '':<12}{f['severity'].upper():<6} {f['id']}  {f['title']}")
    if s["tactics"]:
        out.append(f"{'ATT&CK':<12}{s['techniques']} technique(s): {', '.join(s['tactics'])}")
    if s["block"]:
        out.append(f"{'Block':<12}{', '.join(s['block'])}")
    if s["hunt"]:
        out.append(f"{'Hunt for':<12}{'; '.join(s['hunt'])}")
    for n, st in enumerate(s["next_steps"], 1):
        out.append(f"{'Do first' if n == 1 else '':<12}{n}. {st}")
    if s["gaps"]:
        out.append(f"{'Gaps':<12}{', '.join(s['gaps'])}")
    return "\n".join(out) + "\n"
