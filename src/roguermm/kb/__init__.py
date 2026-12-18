"""The curated RMM knowledge base: one YAML file per tool in kb/rmm/ (schema in docs/KNOWLEDGE-BASE.md).

Curated entries are the "Full" depth. In phase 1 the LOLRMM catalog supplies every other tool, and a curated entry
overrides and extends the LOLRMM entry with the same name. `validate_entry()` is what the unit tests run over every
file: required fields, compilable regexes, current ATT&CK IDs, known artifact status.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

import yaml

from .. import attack

DEPTHS = ("full", "standard", "generic")
ARTIFACT_KINDS = ("registry", "file", "evtx", "network", "process")
STATUSES = ("verified", "unverified", "lab")
DETECT_REGEX_KEYS = ("service_names", "image_paths", "uninstall_names", "event_providers", "products")
DETECT_KEYS = DETECT_REGEX_KEYS + ("executables", "paths", "domains", "artifact_names")
PLAYBOOK_STAGES = ("preserve", "contain", "eradicate", "recover")


class KnowledgeBaseError(ValueError):
    pass


@dataclass
class RmmEntry:
    id: str
    name: str
    depth: str
    aliases: list[str] = field(default_factory=list)
    vendor: str | None = None
    lolrmm: str | None = None
    attack_software: str | None = None
    detect: dict[str, list[str]] = field(default_factory=dict)
    artifacts: list[dict] = field(default_factory=list)
    capabilities: list[dict] = field(default_factory=list)
    remediation: dict[str, list[str]] = field(default_factory=dict)

    def regexes(self, kind: str) -> list[re.Pattern]:
        return [re.compile(p, re.I) for p in self.detect.get(kind, [])]


def validate_entry(raw: dict, origin: str = "?") -> list[str]:
    """Problems with one knowledge-base entry (empty list = valid)."""
    p = []
    if not isinstance(raw, dict):
        return [f"{origin}: not a mapping"]
    for k in ("id", "name", "depth", "detect"):
        if not raw.get(k):
            p.append(f"{origin}: missing '{k}'")
    if raw.get("id") and not re.fullmatch(r"[a-z0-9_]+", str(raw["id"])):
        p.append(f"{origin}: id must be lowercase letters, digits and _")
    if raw.get("depth") and raw["depth"] not in DEPTHS:
        p.append(f"{origin}: depth must be one of {DEPTHS}")
    detect = raw.get("detect") or {}
    for k, vals in detect.items():
        if k not in DETECT_KEYS:
            p.append(f"{origin}: unknown detect key '{k}'")
            continue
        if not isinstance(vals, list) or not all(isinstance(v, str) and v for v in vals):
            p.append(f"{origin}: detect.{k} must be a list of strings")
            continue
        if k in DETECT_REGEX_KEYS:
            for v in vals:
                try:
                    re.compile(v, re.I)
                except re.error as exc:
                    p.append(f"{origin}: detect.{k} regex {v!r}: {exc}")
    if detect and not any(detect.get(k) for k in ("service_names", "image_paths", "executables", "uninstall_names")):
        p.append(f"{origin}: detect needs at least one of service_names, image_paths, executables, uninstall_names")
    seen = set()
    for a in raw.get("artifacts") or []:
        aid = a.get("id")
        if not aid or aid in seen:
            p.append(f"{origin}: artifact id missing or duplicated ({aid!r})")
        seen.add(aid)
        if a.get("kind") not in ARTIFACT_KINDS:
            p.append(f"{origin}: artifact {aid}: kind must be one of {ARTIFACT_KINDS}")
        if a.get("status") not in STATUSES:
            p.append(f"{origin}: artifact {aid}: status must be one of {STATUSES}")
        for k in ("path", "what"):
            if not a.get(k):
                p.append(f"{origin}: artifact {aid}: missing '{k}'")
    for c in raw.get("capabilities") or []:
        tid = c.get("technique")
        if not tid:
            p.append(f"{origin}: capability without technique")
            continue
        p.extend(f"{origin}: capability {c.get('what', '?')}: {msg}" for msg in attack.validate([tid]))
        if not c.get("look_for"):
            p.append(f"{origin}: capability {tid}: missing look_for")
    for stage, steps in (raw.get("remediation") or {}).items():
        if stage not in PLAYBOOK_STAGES:
            p.append(f"{origin}: remediation stage '{stage}' must be one of {PLAYBOOK_STAGES}")
        elif not isinstance(steps, list) or not all(isinstance(s, str) and s for s in steps):
            p.append(f"{origin}: remediation.{stage} must be a list of strings")
    return p


def _to_entry(raw: dict) -> RmmEntry:
    return RmmEntry(id=raw["id"], name=raw["name"], depth=raw["depth"], aliases=list(raw.get("aliases") or []),
                    vendor=raw.get("vendor"), lolrmm=raw.get("lolrmm"), attack_software=raw.get("attack_software"),
                    detect={k: list(v) for k, v in (raw.get("detect") or {}).items()},
                    artifacts=list(raw.get("artifacts") or []), capabilities=list(raw.get("capabilities") or []),
                    remediation={k: list(v) for k, v in (raw.get("remediation") or {}).items()})


def raw_entries() -> list[tuple[str, dict]]:
    """(file name, parsed YAML) for every bundled entry."""
    folder = resources.files(__package__).joinpath("rmm")
    out = []
    for f in sorted(folder.iterdir(), key=lambda x: x.name):
        if f.name.endswith(".yml"):
            with f.open(encoding="utf-8") as fh:
                out.append((f.name, yaml.safe_load(fh)))
    return out


@lru_cache(maxsize=1)
def load() -> tuple[RmmEntry, ...]:
    """All curated entries. Raises KnowledgeBaseError listing every problem if any entry is invalid."""
    problems, entries, ids = [], [], set()
    for name, raw in raw_entries():
        problems += validate_entry(raw, name)
        if isinstance(raw, dict) and raw.get("id") in ids:
            problems.append(f"{name}: duplicate id {raw['id']}")
        if isinstance(raw, dict):
            ids.add(raw.get("id"))
    if problems:
        raise KnowledgeBaseError("invalid knowledge base:\n  " + "\n  ".join(problems))
    for _name, raw in raw_entries():
        entries.append(_to_entry(raw))
    return tuple(entries)
