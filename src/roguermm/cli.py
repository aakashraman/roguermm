"""roguermm command line.

  roguermm triage --root <evidence> [--allow allowlist.yml] [--out <folder>] [--json] [-q]
  roguermm catalog [info | search <text> | update]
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

from . import FULL_NAME, __version__, attack, catalog, console, kb, report
from .banner import banner, show_banner
from .config import ConfigError, load_allowlist
from .engine.analysis import analyze
from .loader import default_want, load
from .resolver import EvidenceError

EXAMPLES = """examples:
  roguermm triage --root E:\\                          mounted image (Arsenal, FTK Imager, VHDX)
  roguermm triage --root C:\\Cases\\HOST01\\kape       KAPE / Velociraptor / collect folder
  roguermm triage --root C:\\Cases\\HOST01 --allow allowlist.yml --out C:\\Cases\\HOST01\\roguermm
  roguermm catalog search anydesk                     what RogueRMM knows about a tool
  roguermm attack T1219.002 T1562.001                 look up / validate ATT&CK IDs
"""


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="roguermm", formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"{banner()}\n{FULL_NAME}\n\nRead-only: RogueRMM never changes the host it analyses.",
        epilog=EXAMPLES)
    ap.add_argument("--version", action="version", version=f"RogueRMM {__version__} (ATT&CK {attack.version()})")
    sub = ap.add_subparsers(dest="cmd", metavar="command")

    t = sub.add_parser("triage", help="analyse one host's evidence: tools, artifacts, story, ATT&CK, playbook",
                       description="Analyse one Windows host: a mounted image, a KAPE / Velociraptor triage folder, "
                                   "or loose hives and event logs.")
    t.add_argument("--root", required=True, help="evidence folder or drive (one host)")
    t.add_argument("--allow", metavar="YML", help="allowlist of approved RMM tools / instances (see "
                                                  "config/allowlist.example.yml)")
    t.add_argument("--out", help="output folder (default: .\\roguermm-out\\<host>-<UTC time>)")
    t.add_argument("--json", action="store_true", help="print the report JSON to stdout instead of the summary")
    t.add_argument("-q", "--quiet", action="store_true", help="no banner, no progress lines (findings still shown)")

    c = sub.add_parser("catalog", help="the RMM tool catalog (LOLRMM snapshot + curated knowledge base)")
    c.add_argument("action", nargs="?", default="info", choices=["info", "search", "update"])
    c.add_argument("text", nargs="?", help="for search: part of a tool name, executable or domain")

    k = sub.add_parser("kb", help="the curated RMM knowledge base")
    k.add_argument("action", nargs="?", default="list", choices=["list", "validate"])

    a = sub.add_parser("attack", help="look up MITRE ATT&CK technique IDs (pinned version)")
    a.add_argument("ids", nargs="+", metavar="TID")
    return ap


def _progress(con: Console, quiet: bool):
    if quiet:
        return lambda _m: None
    return lambda m: con.print(f"  [dim]{m}[/dim]", highlight=False)


def cmd_triage(args, out: Console, err: Console) -> int:
    show_banner(args.quiet)
    allow = None
    if args.allow:
        try:
            allow = load_allowlist(args.allow)
        except ConfigError as exc:
            err.print(f"[red]error:[/red] {exc}", highlight=False)
            return 2
    vendor = [rx for t in catalog.tools() for rx in t.provider_regexes]
    try:
        ev, paths = load(args.root, want=default_want(vendor), progress=_progress(err, args.quiet))
    except EvidenceError as exc:
        err.print(f"[red]error:[/red] {exc}", highlight=False)
        return 2
    result = analyze(ev, allow)
    rep = report.build(ev, result)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out or os.path.join("roguermm-out", f"{ev.host.hostname}-{stamp}")
    files = report.write_all(rep, out_dir)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        console.render(rep, paths.mode, files, out)
    return 0


def cmd_catalog(args, out: Console, err: Console) -> int:
    if args.action == "update":
        return _catalog_update(out, err)
    tools = catalog.tools()
    info = catalog.snapshot_info()
    if args.action == "info":
        depth = {d: sum(1 for t in tools if t.depth == d) for d in ("full", "standard", "generic")}
        out.print(f"LOLRMM snapshot {info['snapshot']} ({info['count']} tools, {info['license'].split(' (')[0]}) + "
                  f"curated knowledge base: {len(tools)} tools. Depth: full {depth['full']}, standard "
                  f"{depth['standard']}, generic {depth['generic']}. Host-detectable: "
                  f"{sum(1 for t in tools if catalog.host_detectable(t))}; DNS-only: "
                  f"{sum(1 for t in tools if not catalog.host_detectable(t))}.", highlight=False)
        return 0
    if not args.text:
        err.print("[red]error:[/red] catalog search needs a text, e.g. roguermm catalog search anydesk")
        return 2
    q = args.text.lower()
    hits = [t for t in tools if q in t.id or q in t.name.lower() or any(q in e for e in t.exe_names)
            or any(q in d for d in t.domains)]
    tb = Table(title=f"{len(hits)} tool(s) matching '{args.text}'", title_justify="left")
    for col in ("ID", "Name", "Depth", "Executables", "Services", "Log files", "Domains"):
        tb.add_column(col, overflow="fold")
    for t in hits[:40]:
        tb.add_row(t.id, t.name, t.depth, ", ".join(sorted(t.exe_names | t.weak_exes)[:5]),
                   ", ".join(sorted(t.service_exact)[:3] + [r.pattern for r in t.service_regexes][:2]),
                   str(len(t.disk)), ", ".join(t.domains[:3]))
    out.print(tb)
    return 0


def _catalog_update(out: Console, err: Console) -> int:
    """Download the current LOLRMM catalog into the installed package (the only network call RogueRMM makes, and
    only when asked)."""
    import importlib.util
    script = os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "update_catalog.py")
    if not os.path.exists(script):
        err.print("catalog update needs the source checkout (scripts/update_catalog.py); a release build ships a "
                  "dated snapshot instead.", highlight=False)
        return 1
    spec = importlib.util.spec_from_file_location("update_catalog", script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)                  # type: ignore[union-attr]
    data = mod.main([])
    out.print(f"updated: {data['count']} tools, snapshot {data['snapshot']}. Run pytest before relying on it.")
    return 0


def cmd_kb(args, out: Console, err: Console) -> int:
    try:
        entries = kb.load()
    except kb.KnowledgeBaseError as exc:
        err.print(str(exc), highlight=False, markup=False)
        return 1
    if args.action == "validate":
        problems = catalog.validate()
        if problems:
            err.print("catalog problems:\n  " + "\n  ".join(problems), highlight=False, markup=False)
            return 1
        out.print(f"knowledge base OK: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}, catalog "
                  f"{len(catalog.tools())} tools, ATT&CK {attack.version()}", highlight=False)
        return 0
    t = Table(title=f"Curated RMM knowledge base ({len(entries)})", title_justify="left")
    for col in ("ID", "Name", "Depth", "Artifacts", "Capabilities (ATT&CK)"):
        t.add_column(col)
    for e in entries:
        t.add_row(e.id, e.name, e.depth, str(len(e.artifacts)), ", ".join(c["technique"] for c in e.capabilities))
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
    out = Console(highlight=False)
    err = Console(stderr=True, soft_wrap=True)
    if args.cmd is None:
        ap.print_help()
        return 0
    return {"triage": cmd_triage, "catalog": cmd_catalog, "kb": cmd_kb, "attack": cmd_attack}[args.cmd](args, out, err)


if __name__ == "__main__":
    sys.exit(main())
