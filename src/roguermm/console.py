"""The terminal view of a report: the crucial artifacts without opening a file (docs/DESIGN.md section 8.1).

Rendered from the report dict only (same facts as HTML). Plain ASCII boxes so Windows PowerShell 5.1 consoles show
it correctly; severity spelled out as well as coloured (readable in saved logs and for colour-blind readers).
"""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.table import Table

from .report import controller_label

MAX_FINDINGS = 15
VERDICT_STYLE = {"rogue": "bold white on red", "review": "bold black on yellow", "clean": "bold white on green",
                 "not-analysed": "bold"}
SEV_STYLE = {"high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}
SEV_LABEL = {"high": "HIGH", "medium": "MED", "low": "LOW", "info": "INFO"}
CONF_STYLE = {"confirmed": "green", "likely": "yellow", "possible": "dim", "gap": "magenta"}
MAX_STORY = 10


def _t(ts: str | None) -> str:
    return (ts or "-").replace("T", " ").replace("Z", "")[:19]


def _first_sentence(text: str) -> str:
    """Story lines keep their detail in the report; the terminal shows the first sentence."""
    cut = text.find(". ")
    return text if cut == -1 else text[: cut + 1]


def _tbl(title: str) -> Table:
    return Table(title=title, title_justify="left", title_style="bold", box=box.ASCII2, show_edge=False,
                 pad_edge=False, header_style="dim")


SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def render_key_summary(rep: dict, con: Console) -> None:
    """The last block on screen: what a responder needs first, without scrolling back."""
    s = rep.get("summary")
    if not s:
        return
    c = s["counts"]
    con.print("\n[bold]Key Summary[/bold]")

    def row(label, text, style=None):
        con.print(f" {label:<11}", end="", style="dim", highlight=False)
        con.print(text, style=style, highlight=False, markup=False)

    row("Verdict", f"{s['verdict']}: {s['headline']}",
        {"rogue": "bold red", "review": "bold yellow", "clean": "bold green"}.get(s["status"], "bold"))
    row("Counts", f"{c['tools']} RMM tool(s); findings {c['high']} high, {c['medium']} medium, {c['low']} low")
    for n, t in enumerate(s["tools"]):
        allowed = "allowed ?" if t["allowed"] is None else ("allowed" if t["allowed"] else "NOT allowed")
        row("Tools" if n == 0 else "", f"{t['name']} ({', '.join(t['modes'])}) -> {t['controller']} [{allowed}]")
    for n, f in enumerate(s["top_findings"]):
        row("Top risks" if n == 0 else "", f"{SEV_LABEL[f['severity']]:<5} {f['id']}  {f['title']}",
            SEV_STYLE.get(f["severity"]))
    if s["tactics"]:
        row("ATT&CK", f"{s['techniques']} technique(s): {', '.join(s['tactics'])}")
    if s["block"]:
        row("Block", ", ".join(s["block"]), "bold")
    if s["hunt"]:
        row("Hunt for", "; ".join(s["hunt"]))
    for n, st in enumerate(s["next_steps"], 1):
        row("Do first" if n == 1 else "", f"{n}. {st}")
    if s["gaps"]:
        row("Gaps", ", ".join(s["gaps"]), "magenta")


def render(rep: dict, mode: str, files: dict, con: Console, *, summary_only: bool = False,
           min_severity: str = "info", max_findings: int = MAX_FINDINGS) -> None:
    h = rep["host"]
    con.print(f"\n[bold]RogueRMM[/bold] [dim]v{rep['tool']['version']} | ATT&CK {rep['tool']['attack_version']} | "
              f"LOLRMM {rep['tool']['catalog']['lolrmm_snapshot']} ({rep['tool']['catalog']['lolrmm_tools']} tools)[/dim]",
              highlight=False)
    dom = f" ({h['domain']})" if h.get("domain") else ""
    con.print(f"Host: [bold]{h.get('hostname')}[/bold]{dom}  {h.get('os_product') or ''} "
              f"{h.get('os_display_version') or ''}  tz {h.get('timezone_key') or '?'}  [dim]evidence {mode}[/dim]",
              highlight=False)
    v = rep["verdict"]
    con.print()
    con.print(f" {v.get('label', '')} ", style=VERDICT_STYLE.get(v["status"], "bold"), end="")
    con.print(f"  {v['headline']}", highlight=False, markup=False)
    con.print(f"  {v['detail']}", style="dim", highlight=False, markup=False)
    if summary_only:
        render_key_summary(rep, con)
        con.print("\nReport: " + "  ".join(files.values()), highlight=False)
        return

    inst = rep["rmm_instances"]
    if inst:
        t = _tbl(f"\nRMM Tools ({len(inst)})")
        for c in ("Tool", "Mode", "Controller", "Allowed", "First seen (UTC)", "Last seen (UTC)", "Users", "Depth"):
            t.add_column(c, overflow="fold")
        for i in inst:
            allowed = "?" if i["authorized"] is None else ("yes" if i["authorized"] else "[bold red]NO[/]")
            name = i["name"] + (f" [dim](= {', '.join(i['also_matches'])})[/]" if i["also_matches"] else "")
            t.add_row(name, ", ".join(i["modes"]), controller_label(i), allowed, _t(i["first_seen"]),
                      _t(i["last_seen"]), ", ".join(i["users"]) or "-", i["depth"])
        con.print(t)
        for i in inst:
            d = i.get("detail") or {}
            cmds = [c for c in d.get("commands", []) if c.get("text")]
            xfers = d.get("transfers", [])
            deps = d.get("deployments", [])
            if cmds or xfers or d.get("sessions") or deps:
                n_op = sum(1 for c in d.get("commands", []) if c.get("kind", "operator") == "operator")
                n_prog = sum(1 for c in d.get("commands", []) if c.get("kind") == "session-program")
                con.print(f"\n[bold]{i['name']}[/bold] sessions {len(d.get('sessions', []))}, commands {n_op}, "
                          + (f"programs in sessions {n_prog}, " if n_prog else "")
                          + f"files {len(xfers)}" + (f", pushes {len(deps)}" if deps else "")
                          + (" [dim](times UTC)[/dim]" if cmds or xfers or deps else ""),
                          highlight=False)
                for c in cmds[:4]:
                    first = "; ".join(x.strip() for x in c["text"].splitlines() if x.strip())[:150]
                    tag = {"operator": "", "session-program": "(in session) ",
                           "package": "(package) "}.get(c.get("kind", "operator"), "(config) ")
                    con.print(f"  {_t(c['ts'])[5:16]}  > {tag}{first}", style="cyan", highlight=False, markup=False)
                for x in deps[:4]:
                    con.print(f"  {_t(x['started'])[5:16]}  PUSH {x.get('operator') or '?'}: '{x['package']}' -> "
                              f"{len(x['targets'])} host(s) ({', '.join(x['targets'][:4])}"
                              f"{', ...' if len(x['targets']) > 4 else ''})", highlight=False, markup=False)
                for t in xfers[:4]:
                    way = {"to_endpoint": "IN ", "from_endpoint": "OUT"}.get(t["direction"], "?  ")
                    con.print(f"  {_t(t['ts'])[5:16]}  {way} {', '.join(t['files'])[:120]}", highlight=False,
                              markup=False)

    every = rep["findings"]
    fs = [f for f in every if SEV_RANK.get(f["severity"], 3) <= SEV_RANK.get(min_severity, 3)]
    max_findings = max_findings or len(fs)
    if fs:
        hidden = len(every) - len(fs)
        t = _tbl(f"\nFindings ({len(fs)}" + (f" of {len(every)}, {min_severity} and above" if hidden else "") + ")")
        for c, kw in (("Sev", {}), ("ID", {}), ("Finding", {"ratio": 3}), ("Artifact", {"ratio": 4}),
                      ("ATT&CK", {})):
            t.add_column(c, overflow="fold", **kw)
        for f in fs[:max_findings]:
            src = f["evidence"][0]["source"] if f["evidence"] else "-"
            more = f" (+{len(f['evidence']) - 1})" if len(f["evidence"]) > 1 else ""
            t.add_row(f"[{SEV_STYLE[f['severity']]}]{SEV_LABEL[f['severity']]}[/]", f["id"], f["title"],
                      src + more, ", ".join(x["id"] for x in f["techniques"]))
        con.print(t)
        if len(fs) > max_findings:
            con.print(f"  ... +{len(fs) - max_findings} more in report.html (--max-findings 0 shows all)",
                      style="dim")

    mapped = [(row["name"], [x["id"] for x in row["observed"]]) for row in rep["attack_matrix"] if row["observed"]]
    if mapped:
        con.print("\n[bold]MITRE ATT&CK Mapping[/bold]")
        for tactic, techs in mapped:
            con.print(f" {tactic:<22} {', '.join(techs)}", highlight=False)

    story = [s for s in rep["story"] if s["phase"] not in ("Persistence", "Gaps")]
    gaps = [s for s in rep["story"] if s["phase"] == "Gaps"]
    if story or gaps:
        con.print("\n[bold]Activity Summary[/bold] [dim](times UTC)[/dim]")
        for s in story[:MAX_STORY]:
            when = _t(s["ts"])[5:16] if s["ts"] else "     -     "
            con.print(f" [{CONF_STYLE.get(s['confidence'], 'dim')}]{s['confidence']:<9}[/] [dim]{when}[/dim] ",
                      end="", highlight=False)
            con.print(_first_sentence(s["text"]), highlight=False, markup=False)
        if len(story) > MAX_STORY:
            con.print(f"  ... +{len(story) - MAX_STORY} more", style="dim")
        if gaps:
            con.print(f" [magenta]{'gap':<9}[/] {'':11} ", end="", highlight=False)
            con.print(_first_sentence(gaps[0]["text"]) + (f" (+{len(gaps) - 1} more)" if len(gaps) > 1 else ""),
                      highlight=False, markup=False)

    if rep["pivots"]:
        shown = [p for p in rep["pivots"] if p["kind"] in ("relay", "server", "tenant", "account", "remote id",
                                                           "instance id", "service name", "sha1", "ip", "email",
                                                           "domain", "product")][:10]
        if shown:
            con.print("\n[bold]IOCs / Pivots[/bold]  " + " | ".join(f"{p['kind']} {p['value']}" for p in shown),
                      highlight=False)
    pb = rep["playbook"]
    first = [s for s in pb.get("preserve", [])[1:3]] + [s for s in pb.get("contain", [])[:2]]
    if first:
        con.print("\n[bold]Immediate Actions[/bold]")
        for n, s in enumerate(first, 1):
            con.print(f" {n}. {s['text']}", highlight=False, markup=False)
            ps = (s.get("commands") or {}).get("powershell")
            if ps:
                con.print(f"    PS> {ps}", style="cyan", highlight=False, markup=False)

    gaps = [r for r in rep["coverage"]["logs"] if r["status"] != "present"
            and r["log"] in ("System", "Security", "Application", "Microsoft-Windows-Sysmon/Operational")]
    if gaps and inst:
        con.print("\n[bold]Evidence Gaps[/bold]  " +", ".join(f"{g['log']} {g['status']}" for g in gaps),
                  style="magenta", highlight=False)
    if rep["warnings"]:
        con.print(f"\n[yellow]Warnings ({len(rep['warnings'])})[/yellow]")
        for w in rep["warnings"][:5]:
            con.print(f"  - {w}", highlight=False, markup=False)
        if len(rep["warnings"]) > 5:
            con.print(f"  ... {len(rep['warnings']) - 5} more in the report", style="dim")
    render_key_summary(rep, con)
    con.print("\nReport: " + "  ".join(files.values()), highlight=False)
