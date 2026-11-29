"""Build the triage report (one dict, the contract) and render it as JSON, Markdown and a single-file HTML page.

The report dict is the stable contract: HTML and Markdown are rendered from it, never from internal objects, so
every renderer shows the same facts. Section order follows the design (docs/DESIGN.md section 8):

  verdict -> rmm_instances -> story -> attack_matrix -> findings -> pivots -> playbook -> coverage
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from importlib import resources

from jinja2 import Environment, select_autoescape

from .. import FULL_NAME, SUBTITLE, __version__, attack
from ..loader import coverage
from ..model import Evidence, to_jsonable
from ..util import iso

SCHEMA = "roguermm.report/0.1"


def build(ev: Evidence, *, generated: datetime | None = None, engine_note: str | None = None) -> dict:
    generated = generated or datetime.now(timezone.utc)
    rmm_instances: list[dict] = []          # phase 1+: one per detected RMM instance
    findings: list[dict] = []               # phase 1+: hunt results
    verdict = {
        "status": "not-analysed",
        "headline": "Evidence loaded; RMM detection is not built yet (phase 0)",
        "detail": engine_note or "This build parses the evidence and reports coverage. RMM detection, the attack "
                                 "story, ATT&CK mapping and the playbook arrive in phase 1.",
    }
    return {
        "schema": SCHEMA,
        "tool": {"name": "RogueRMM", "full_name": FULL_NAME, "subtitle": SUBTITLE, "version": __version__,
                 "attack_version": attack.version()},
        "generated": iso(generated),
        "evidence": {
            "root": ev.root,
            "windows_root": ev.windows_root,
            "sources": ev.sources,
        },
        "host": to_jsonable(ev.host),
        "users": to_jsonable(ev.users),
        "verdict": verdict,
        "rmm_instances": rmm_instances,
        "story": [],
        "attack_matrix": [{"tactic": t["id"], "name": t["name"], "observed": [], "capability": []}
                          for t in attack.tactics()],
        "findings": findings,
        "pivots": [],
        "playbook": {"preserve": [], "contain": [], "eradicate": [], "recover": []},
        "coverage": {
            "logs": to_jsonable(coverage(ev)),
            "artifact_counts": {
                "services": len(ev.services),
                "uninstall_entries": len(ev.uninstall),
                "run_entries": len(ev.run_keys),
                "bam_entries": len(ev.bam),
                "event_logs": len(ev.logs),
                "event_records": sum(i.records for i in ev.logs),
            },
        },
        "warnings": list(ev.warnings),
    }


# --------------------------------------------------------------------------- renderers
def _env() -> Environment:
    env = Environment(autoescape=select_autoescape(["html", "j2"]), trim_blocks=True, lstrip_blocks=True)
    env.filters["dash"] = lambda v: "-" if v in (None, "", []) else v
    return env


def _template(name: str):
    text = resources.files(__package__).joinpath("templates", name).read_text(encoding="utf-8")
    return _env().from_string(text)


def render_html(report: dict) -> str:
    return _template("report.html.j2").render(r=report)


def render_markdown(report: dict) -> str:
    r = report
    h = r["host"]
    lines = [f"# RogueRMM: {h.get('hostname') or 'unknown host'}", "", f"*{r['tool']['subtitle']}*", "",
             f"RogueRMM {r['tool']['version']} · ATT&CK {r['tool']['attack_version']} · generated {r['generated']}",
             "", "## Verdict", "", f"**{r['verdict']['headline']}**", "", r["verdict"]["detail"], "",
             "## Host", "", "| Field | Value |", "|---|---|"]
    for label, key in (("Hostname", "hostname"), ("Domain", "domain"), ("OS", "os_product"), ("Build", "os_build"),
                       ("Version", "os_display_version"), ("Installed (UTC)", "os_install_time"),
                       ("Time zone", "timezone_key")):
        lines.append(f"| {label} | {h.get(key) or '-'} |")
    lines += ["", "## RMM instances", "", "_None yet (phase 1)._" if not r["rmm_instances"] else "", "",
              "## Coverage", "", "| Log | Status | Records | First (UTC) | Last (UTC) | Used for |",
              "|---|---|---|---|---|---|"]
    for row in r["coverage"]["logs"]:
        lines.append(f"| {row['log']} | {row['status']} | {row['records']} | {row['first'] or '-'} | "
                     f"{row['last'] or '-'} | {row['used_for']} |")
    c = r["coverage"]["artifact_counts"]
    lines += ["", "Artifacts parsed: " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in c.items()), ""]
    if r["warnings"]:
        lines += ["## Warnings", ""] + [f"- {w}" for w in r["warnings"]] + [""]
    return "\n".join(lines)


def write_all(report: dict, out_dir: str) -> dict[str, str]:
    """Write report.json, report.md and report.html into out_dir; return {format: path}."""
    os.makedirs(out_dir, exist_ok=True)
    paths = {"json": os.path.join(out_dir, "report.json"), "md": os.path.join(out_dir, "report.md"),
             "html": os.path.join(out_dir, "report.html")}
    with open(paths["json"], "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    with open(paths["md"], "w", encoding="utf-8") as fh:
        fh.write(render_markdown(report))
    with open(paths["html"], "w", encoding="utf-8") as fh:
        fh.write(render_html(report))
    return paths
