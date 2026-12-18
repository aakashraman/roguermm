"""Smoke-test a built RogueRMM (the standalone exe, or a wheel install) the way a responder would run it.

    python scripts\\smoke_test.py --roguermm build\\release\\unzipped\\roguermm-1.0.0-windows-x64\\roguermm.exe ^
        --demo build\\release\\unzipped\\roguermm-1.0.0-windows-x64\\examples\\FIN-WS11 --version 1.0.0

Runs every command from a scratch folder outside the repository (so nothing is imported from the source tree) and
checks exit codes, the documented results and the output files. Exit code 0 only if every check passes. It only runs
roguermm itself: no shell, no playbook command is ever executed.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

FILES = ["fleet-hunts.md", "pivots.csv", "report.html", "report.json", "report.md", "summary.txt", "timeline.csv"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--roguermm", required=True, help="the roguermm executable to test")
    ap.add_argument("--demo", required=True, help="the demo evidence folder (scripts/make_demo.py)")
    ap.add_argument("--version", help="expected version (default: any)")
    args = ap.parse_args(argv)

    exe = str(Path(args.roguermm).resolve())
    demo = str(Path(args.demo).resolve())
    work = Path(tempfile.mkdtemp(prefix="roguermm-smoke-"))
    failures: list[str] = []

    def run(name, argv, expect=(), code=0, banner=False):
        env = {**os.environ, "COLUMNS": "160", "PYTHONIOENCODING": "utf-8"}
        env.pop("ROGUERMM_NO_BANNER", None)
        if not banner:
            env["ROGUERMM_NO_BANNER"] = "1"
        p = subprocess.run([exe, *argv], cwd=work, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", env=env, timeout=600)
        text = p.stdout + p.stderr
        missing = [e for e in expect if e not in text]
        ok = p.returncode == code and not missing
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")
        if not ok:
            failures.append(name)
            print(f"       exit {p.returncode} (want {code}); missing {missing}\n       {text[-1500:]}")
        return p

    print(f"smoke test: {exe}\n  scratch folder: {work}")
    run("--version", ["--version"], [f"RogueRMM {args.version}" if args.version else "RogueRMM ", "ATT&CK 20.1"])
    run("help with banner", [], ["/____/", "RMM threat hunting & incident response", "triage"], banner=True)
    run("triage -h", ["triage", "-h"], ["--ez-csv", "--summary", "--fail-on", "exit codes"])
    run("kb validate", ["kb", "validate"], ["knowledge base OK: 12 entries"])
    run("catalog info", ["catalog", "info"], ["358 tools", "full 12"])
    run("catalog search", ["catalog", "search", "rustdesk"], ["RustDesk"])
    run("attack lookup", ["attack", "T1219.002"], ["Remote Desktop Software"])
    run("attack revoked id", ["attack", "T1562.001"], code=1)

    out = work / "out"
    run("triage demo host", ["triage", "--root", demo, "--out", str(out), "-q", "--no-color"],
        ["ROGUE RMM", "FIN-WS11", "Key Summary", "MeshAgent", "WinUpdateSvc", "MITRE ATT&CK Mapping"])
    got = sorted(p.name for p in out.iterdir()) if out.is_dir() else []
    if got != FILES:
        failures.append("output files")
        print(f"  FAIL output files: {got}")
    else:
        rep = json.loads((out / "report.json").read_text(encoding="utf-8"))
        ok = (rep["schema"] == "roguermm.report/0.3" and rep["verdict"]["label"] == "ROGUE RMM"
              and len(rep["rmm_instances"]) == 5 and rep["fleet_hunts"] and "<script" not in
              (out / "report.html").read_text(encoding="utf-8").split("</style>", 1)[1])
        print(f"  {'ok  ' if ok else 'FAIL'} report contents (schema, verdict, 5 tools, fleet hunts, no scripts)")
        if not ok:
            failures.append("report contents")
    run("--summary", ["triage", "--root", demo, "--out", str(work / "o2"), "-q", "--no-color", "--summary"],
        ["Key Summary", "Block", "mesh.example.test:4443"])
    run("--fail-on rogue", ["triage", "--root", demo, "--out", str(work / "o3"), "-q", "--fail-on", "rogue",
                            "--formats", "txt"], code=3)
    run("bad --formats", ["triage", "--root", demo, "--formats", "pdf"], ["unknown pdf"], code=2)
    run("missing evidence", ["triage", "--root", str(work / "nothing-here")], code=2)

    print(f"{'all passed' if not failures else f'{len(failures)} FAILED: ' + ', '.join(failures)}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
