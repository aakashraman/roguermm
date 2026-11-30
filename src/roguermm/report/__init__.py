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

SCHEMA = "roguermm.report/0.2"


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
                      "remote": s.remote, "source": _src(s.source)} for s in d.sessions],
        "commands": [{"ts": iso(c.ts), "text": c.text, "length": c.length, "via": c.via, "source": _src(c.source)}
                     for c in d.commands],
        "transfers": [{"ts": iso(t.ts), "action": t.action, "files": t.files, "direction": t.direction,
                       "source": _src(t.source)} for t in d.transfers],
        "settings": d.settings,
        "persistence": [{"what": w, "source": _src(s)} for w, s in d.persistence],
        "versions": d.versions, "notes": d.notes,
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
    return {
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
    }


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


def _md_escape(text) -> str:
    return str(text if text is not None else "-").replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict) -> str:
    r = report
    h = r["host"]
    v = r["verdict"]
    lines = [f"# RogueRMM: {h.get('hostname') or 'unknown host'}", "", f"*{r['tool']['subtitle']}*", "",
             f"RogueRMM {r['tool']['version']} · ATT&CK {r['tool']['attack_version']} · LOLRMM "
             f"{r['tool']['catalog']['lolrmm_snapshot']} · generated {r['generated']}", "",
             "## Verdict", "", f"**{v.get('label', '')}: {v['headline']}**", "", v["detail"], "",
             "## Host", "", "| Field | Value |", "|---|---|"]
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


def write_all(report: dict, out_dir: str) -> dict[str, str]:
    """report.json, report.md, report.html, timeline.csv (Timeline Explorer) and pivots.csv."""
    os.makedirs(out_dir, exist_ok=True)
    paths = {k: os.path.join(out_dir, n) for k, n in (("html", "report.html"), ("md", "report.md"),
                                                     ("json", "report.json"), ("timeline", "timeline.csv"),
                                                     ("pivots", "pivots.csv"))}
    with open(paths["json"], "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    with open(paths["md"], "w", encoding="utf-8") as fh:
        fh.write(render_markdown(report))
    with open(paths["html"], "w", encoding="utf-8") as fh:
        fh.write(render_html(report))
    with open(paths["timeline"], "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["Timestamp (UTC)", "Tool", "Kind", "What", "Source", "Strength/Confidence"])
        for t in report["timeline"]:
            w.writerow([t["ts"] or "", t["tool"], t["kind"], t["what"], t["source"], t["strength"]])
    with open(paths["pivots"], "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["Kind", "Value", "Tool", "Why"])
        for p in report["pivots"]:
            w.writerow([p["kind"], p["value"], p["tool"], p["why"]])
    return paths
