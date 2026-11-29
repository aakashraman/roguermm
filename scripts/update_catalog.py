"""Build src/roguermm/catalog/lolrmm.json from the LOLRMM catalog (https://lolrmm.io, Apache-2.0).

    python scripts/update_catalog.py                    # download https://lolrmm.io/api/rmm_tools.json
    python scripts/update_catalog.py --json rmm_tools.json

The output keeps only what RogueRMM uses, normalized:
  executables (file names and globs), install paths, disk artifacts (logs and configs), registry paths, event log
  entries, service names, domains and ports, capabilities, references.
LOLRMM data quality varies (PEMetadata is an object or a list, ports are int or str, domains contain placeholders
such as user_managed, some InstallationPaths are bare file names): all of that is handled here, once.
The derived data stays under Apache-2.0: LICENSE-LOLRMM ships next to it and the report credits LOLRMM.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import urllib.request
from datetime import datetime, timezone

URL = "https://lolrmm.io/api/rmm_tools.json"
OUT = os.path.join(os.path.dirname(__file__), "..", "src", "roguermm", "catalog", "lolrmm.json")
PLACEHOLDER_DOMAINS = {"user_managed", "n/a", "na", "none", "", "*"}


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def _list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _clean(s, limit: int | None = None) -> str:
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    if s.upper() in ("N/A", "NA", "NONE"):
        return ""
    return s[:limit] if limit else s


def _is_path(s: str) -> bool:
    return "\\" in s or "/" in s or ":" in s


def normalize(tool: dict) -> dict | None:
    name = _clean(tool.get("Name"))
    if not name:
        return None
    det = tool.get("Details") or {}
    art = tool.get("Artifacts") or {}
    exes, paths = set(), set()
    for pem in _list(det.get("PEMetadata")):
        if isinstance(pem, dict):
            for k in ("Filename", "OriginalFileName"):
                v = _clean(pem.get(k))
                if v and not _is_path(v):
                    exes.add(v)
    for p in _list(det.get("InstallationPaths")):
        p = _clean(p)
        if not p:
            continue
        if _is_path(p):
            paths.add(p)
            base = re.split(r"[\\/]", p)[-1]
            if base.lower().endswith(".exe") and "*" not in base:
                exes.add(base)
        elif p.lower().endswith((".exe", ".msi", ".dll")) or "*" in p:
            exes.add(p)
    disk = []
    for d in _list(art.get("Disk")):
        if isinstance(d, dict) and _clean(d.get("File")) and str(d.get("OS") or "Windows").lower().startswith("win"):
            disk.append({"file": _clean(d["File"]), "description": _clean(d.get("Description"), 240)})
    registry = sorted({_clean(r.get("Path")) for r in _list(art.get("Registry")) if isinstance(r, dict) and _clean(r.get("Path"))})
    events, services = [], set()
    for e in _list(art.get("EventLog")):
        if not isinstance(e, dict):
            continue
        ev = {k: _clean(e.get(src), 300) for k, src in (("provider", "ProviderName"), ("log", "LogFile"),
                                                         ("service_name", "ServiceName"), ("image_path", "ImagePath"),
                                                         ("command_line", "CommandLine"), ("description", "Description"))}
        try:
            ev["event_id"] = int(e.get("EventID"))
        except (TypeError, ValueError):
            ev["event_id"] = None
        events.append({k: v for k, v in ev.items() if v not in ("", None)})
        if ev.get("service_name"):
            services.add(ev["service_name"])
    for o in _list(art.get("Other")):
        if isinstance(o, dict) and str(o.get("Type", "")).lower() == "windowsservicename" and _clean(o.get("Value")):
            services.add(_clean(o["Value"]))
    domains, ports = set(), set()
    for n in _list(art.get("Network")):
        if not isinstance(n, dict):
            continue
        for d in _list(n.get("Domains")):
            d = _clean(d).lower()
            if d not in PLACEHOLDER_DOMAINS and " " not in d:
                domains.add(d)
        for p in _list(n.get("Ports")):
            try:
                ports.add(int(p))
            except (TypeError, ValueError):
                pass
    refs = [r for r in _list(tool.get("References")) if isinstance(r, str) and r.startswith("http")][:5]
    return {
        "id": slug(name), "name": name, "category": _clean(tool.get("Category")) or "RMM",
        "website": _clean(det.get("Website")), "description": _clean(tool.get("Description"), 300),
        "executables": sorted(exes, key=str.lower), "paths": sorted(paths, key=str.lower), "disk": disk,
        "registry": registry, "event_logs": events, "service_names": sorted(services, key=str.lower),
        "domains": sorted(domains), "ports": sorted(ports),
        "capabilities": [c for c in (_clean(x) for x in _list(det.get("Capabilities"))) if c],
        "references": refs,
    }


def build(raw: list) -> dict:
    tools, seen = [], {}
    for t in raw:
        n = normalize(t)
        if n is None:
            continue
        if n["id"] in seen:                       # duplicate names: keep both, make the id unique
            seen[n["id"]] += 1
            n["id"] = f"{n['id']}_{seen[n['id']]}"
        else:
            seen[n["id"]] = 1
        tools.append(n)
    tools.sort(key=lambda x: x["id"])
    return {"source": URL, "license": "Apache-2.0 (LOLRMM, https://github.com/magicsword-io/LOLRMM); "
                                      "derived and modified by RogueRMM, see LICENSE-LOLRMM",
            "snapshot": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "count": len(tools), "tools": tools}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", help="local rmm_tools.json (default: download)")
    ap.add_argument("--out", default=OUT)
    args = ap.parse_args(argv)
    if args.json:
        with open(args.json, encoding="utf-8") as fh:
            raw = json.load(fh)
    else:
        req = urllib.request.Request(URL, headers={"User-Agent": "RogueRMM-catalog-update"})
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = json.loads(r.read())
    data = build(raw)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print(f"LOLRMM snapshot {data['snapshot']}: {data['count']} tools -> {os.path.abspath(args.out)}")
    return data


if __name__ == "__main__":
    main()
