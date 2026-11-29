"""Regenerate src/roguermm/attack/enterprise-attack.json from MITRE's official STIX bundle.

    python scripts/update_attack.py                      # downloads enterprise-attack.json from mitre-attack/attack-stix-data
    python scripts/update_attack.py --stix path\\to\\enterprise-attack.json

The output is small (id, name, tactics, url for every current technique, the tactic order, and a map of revoked or
deprecated IDs to their replacement) so the tool works offline and every mapping can be validated in a unit test.
Run it when MITRE publishes a new ATT&CK version, then run pytest: tests fail if any knowledge-base or hunt mapping
uses an ID that is no longer current.
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.request

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUT = os.path.join(os.path.dirname(__file__), "..", "src", "roguermm", "attack", "enterprise-attack.json")
# Enterprise tactic order as shown on the ATT&CK matrix (v20.1 added TA0112 Defense Impairment, TA0005 = Stealth)
TACTIC_ORDER = ["TA0043", "TA0042", "TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0112", "TA0006",
                "TA0007", "TA0008", "TA0009", "TA0011", "TA0010", "TA0040"]


def _ext_id(obj) -> str | None:
    return next((r.get("external_id") for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), None)


def build(bundle: dict) -> dict:
    objs = bundle["objects"]
    by_id = {o["id"]: o for o in objs}
    version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), None)
    tactics = {}
    for o in objs:
        if o["type"] == "x-mitre-tactic" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            tactics[o["x_mitre_shortname"]] = {"id": _ext_id(o), "name": o["name"]}
    techniques, retired = {}, {}
    revoked_by = {r["source_ref"]: r["target_ref"] for r in objs
                  if r["type"] == "relationship" and r.get("relationship_type") == "revoked-by"}
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        tid = _ext_id(o)
        if not tid:
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            target = by_id.get(revoked_by.get(o["id"], ""))
            retired[tid] = {"name": o.get("name"), "replaced_by": _ext_id(target) if target else None,
                            "status": "revoked" if o.get("revoked") else "deprecated"}
            continue
        phases = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
        url = next((r.get("url") for r in o["external_references"] if r.get("source_name") == "mitre-attack"), None)
        techniques[tid] = {"name": o["name"], "tactics": [tactics[p]["id"] for p in phases if p in tactics], "url": url}
    tactic_list = sorted(({"id": t["id"], "name": t["name"], "shortname": s} for s, t in tactics.items()),
                         key=lambda t: TACTIC_ORDER.index(t["id"]) if t["id"] in TACTIC_ORDER else 99)
    return {"attack_version": version, "source": URL, "tactics": tactic_list,
            "techniques": dict(sorted(techniques.items())), "retired": dict(sorted(retired.items()))}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--stix", help="local enterprise-attack.json (default: download)")
    args = ap.parse_args(argv)
    if args.stix:
        with open(args.stix, encoding="utf-8") as fh:
            bundle = json.load(fh)
    else:
        with urllib.request.urlopen(URL, timeout=120) as r:
            bundle = json.loads(r.read())
    data = build(bundle)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print(f"ATT&CK {data['attack_version']}: {len(data['techniques'])} techniques, {len(data['tactics'])} tactics, "
          f"{len(data['retired'])} retired IDs -> {os.path.abspath(OUT)}")


if __name__ == "__main__":
    main()
