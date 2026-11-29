"""roguermm command line.

  roguermm triage --root <evidence> [--out <folder>] [--json] [-q]
  roguermm kb [list | validate]
  roguermm attack <technique id>...
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone

from rich.console import Console
from rich.table import Table

from . import FULL_NAME, __version__, attack, kb, report
from .banner import banner, show_banner
from .loader import load
from .resolver import EvidenceError

EXAMPLES = """examples:
  roguermm triage --root E:\\                          mounted image (Arsenal, FTK Imager, VHDX)
  roguermm triage --root C:\\Cases\\HOST01\\kape       KAPE / Velociraptor / collect folder
  roguermm triage --root C:\\Cases\\HOST01 --out C:\\Cases\\HOST01\\roguermm
  roguermm kb list                                    RMM tools in the curated knowledge base
  roguermm attack T1219.002 T1562.001                 look up / validate ATT&CK IDs
"""


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="roguermm", formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"{banner()}\n{FULL_NAME}\n\nRead-only: RogueRMM never changes the host it analyses.",
        epilog=EXAMPLES)
    ap.add_argument("--version", action="version", version=f"RogueRMM {__version__} (ATT&CK {attack.version()})")
    sub = ap.add_subparsers(dest="cmd", metavar="command")

    t = sub.add_parser("triage", help="analyse one host's evidence and write the report",
                       description="Analyse one Windows host: a mounted image, a KAPE / Velociraptor triage folder, "
                                   "or loose hives and event logs.")
    t.add_argument("--root", required=True, help="evidence folder or drive (one host)")
    t.add_argument("--out", help="output folder (default: .\\roguermm-out\\<host>-<UTC time>)")
    t.add_argument("--json", action="store_true", help="print the report JSON to stdout instead of the summary")
    t.add_argument("-q", "--quiet", action="store_true", help="no banner, no progress lines")

    k = sub.add_parser("kb", help="the curated RMM knowledge base")
    k.add_argument("action", nargs="?", default="list", choices=["list", "validate"])

    a = sub.add_parser("attack", help="look up MITRE ATT&CK technique IDs (pinned version)")
    a.add_argument("ids", nargs="+", metavar="TID")
    return ap


def _progress(console: Console, quiet: bool):
    if quiet:
        return lambda _m: None
    return lambda m: console.print(f"  [dim]{m}[/dim]", highlight=False)


def cmd_triage(args, out: Console, err: Console) -> int:
    show_banner(args.quiet)
    try:
        ev, paths = load(args.root, progress=_progress(err, args.quiet))
    except EvidenceError as exc:
        err.print(f"[red]error:[/red] {exc}", highlight=False)
        return 2
    rep = report.build(ev)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out or os.path.join("roguermm-out", f"{ev.host.hostname}-{stamp}")
    files = report.write_all(rep, out_dir)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0
    _summary(rep, paths.mode, files, out)
    return 0


def _summary(rep: dict, mode: str, files: dict, con: Console) -> None:
    h = rep["host"]
    con.print(f"\n[bold]RogueRMM[/bold] [dim]v{rep['tool']['version']} | ATT&CK {rep['tool']['attack_version']}[/dim]",
              highlight=False)
    con.print(f"Evidence: {rep['evidence']['root']}  ({mode})", highlight=False)
    con.print(f"Host: [bold]{h.get('hostname')}[/bold]  {h.get('os_product') or ''} {h.get('os_display_version') or ''} "
              f"build {h.get('os_build') or '?'}  tz {h.get('timezone_key') or '?'}", highlight=False)
    con.print(f"\n[bold]Verdict:[/bold] {rep['verdict']['headline']}", highlight=False)

    t = Table(title="Coverage", title_justify="left", show_lines=False)
    for col in ("Log", "Status", "Records", "First (UTC)", "Last (UTC)"):
        t.add_column(col)
    colour = {"present": "green", "missing": "red", "unreadable": "red", "empty": "yellow"}
    for row in rep["coverage"]["logs"]:
        t.add_row(row["log"], f"[{colour[row['status']]}]{row['status']}[/]", str(row["records"]),
                  row["first"] or "-", row["last"] or "-")
    con.print(t)
    c = rep["coverage"]["artifact_counts"]
    con.print("Artifacts parsed: " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in c.items()), highlight=False)
    if rep["warnings"]:
        con.print(f"\n[yellow]Warnings ({len(rep['warnings'])}):[/yellow]")
        for w in rep["warnings"][:10]:
            con.print(f"  - {w}", highlight=False, markup=False)
        if len(rep["warnings"]) > 10:
            con.print(f"  ... {len(rep['warnings']) - 10} more in the report", highlight=False)
    con.print("\nReport: " + "  ".join(files.values()), highlight=False)


def cmd_kb(args, out: Console, err: Console) -> int:
    try:
        entries = kb.load()
    except kb.KnowledgeBaseError as exc:
        err.print(str(exc), highlight=False, markup=False)
        return 1
    if args.action == "validate":
        out.print(f"knowledge base OK: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}, "
                  f"ATT&CK {attack.version()}", highlight=False)
        return 0
    t = Table(title=f"Curated RMM knowledge base ({len(entries)})", title_justify="left")
    for col in ("ID", "Name", "Depth", "Artifacts", "Capabilities (ATT&CK)"):
        t.add_column(col)
    for e in entries:
        t.add_row(e.id, e.name, e.depth, str(len(e.artifacts)),
                  ", ".join(c["technique"] for c in e.capabilities))
    out.print(t)
    return 0


def cmd_attack(args, out: Console, err: Console) -> int:
    rc = 0
    for tid in args.ids:
        try:
            tech = attack.technique(tid)
            tactics = ", ".join(attack.tactic_name(x) for x in tech.tactics)
            out.print(f"{tech.id}  {tech.name}  [{tactics}]  {tech.url}", highlight=False)
        except attack.AttackError as exc:
            err.print(f"[red]{exc}[/red]", highlight=False)
            rc = 1
    return rc


def main(argv: list[str] | None = None) -> int:
    # regipy logs every odd value it hex-dumps at WARNING; that is noise for a responder, not a problem
    logging.getLogger("regipy").setLevel(logging.ERROR)
    ap = _parser()
    args = ap.parse_args(argv)
    out = Console(soft_wrap=True)
    err = Console(stderr=True, soft_wrap=True)
    if args.cmd is None:
        ap.print_help()
        return 0
    return {"triage": cmd_triage, "kb": cmd_kb, "attack": cmd_attack}[args.cmd](args, out, err)


if __name__ == "__main__":
    sys.exit(main())
