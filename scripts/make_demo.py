"""Write the fictional demo host FIN-WS11 (the evidence behind the README's sample output) to a folder.

    python scripts\\make_demo.py examples\\FIN-WS11

The registry hives, event log and vendor files are WRITTEN by tests/builders/top10_host.py, never copied from a
machine: SimpleHelp, a NetSupport RAT kit, RustDesk on a self-hosted server, a renamed MeshAgent and Action1, with
documentation-range IPs and example.* host names. No executable is written, not even a plain-text placeholder:
Defender quarantines those on name and folder alone. The demo shows the tools through the registry, logs and vendor
files. Then:

    roguermm triage --root examples\\FIN-WS11 --summary
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tests.builders.top10_host import HOST, build_top10_host  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out", help="folder to write the demo evidence to (created; must be empty or missing)")
    args = ap.parse_args(argv)
    out = Path(args.out)
    if out.exists() and any(out.iterdir()):
        print(f"error: {out} is not empty", file=sys.stderr)
        return 2
    sysroot = build_top10_host(out)
    print(f"demo host {HOST} written to {sysroot}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
