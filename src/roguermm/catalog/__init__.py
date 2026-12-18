"""The tool catalog: every RMM RogueRMM can recognise, as ToolSpec objects.

Sources, merged on load:
  1. catalog/lolrmm.json   LOLRMM snapshot (Apache-2.0, scripts/update_catalog.py), about 358 tools
  2. catalog/overrides.yml corrections to LOLRMM data (mis-attributed names, generic names)
  3. kb/rmm/*.yml          curated entries: they extend the LOLRMM entry named in `lolrmm`, or add a tool

Depth: "full" for curated entries, "standard" when LOLRMM lists log/config files, registry keys or event logs to
mine, "generic" otherwise. Every tool, whatever its depth, goes through the same detection, hunts, ATT&CK mapping
and playbook.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

import yaml

from .. import attack, kb

# Free-text LOLRMM capabilities -> ATT&CK (keyword, technique). First match per keyword wins; all are validated.
CAPABILITY_TECHNIQUES = [
    (r"file (transfer|management|manager|sharing|system access)|upload|download", "T1105"),
    (r"remote (control|desktop|access|support|view)|screen ?shar|unattended|desktop control|gui support", "T1219.002"),
    (r"command|terminal|shell|cli\b|console", "T1059"),
    (r"powershell", "T1059.001"),
    (r"script", "T1059"),
    (r"software (deployment|distribution)|patch|deploy", "T1072"),
    (r"network (discovery|scan)", "T1046"),
    (r"(start|stop).{0,10}service|service management", "T1489"),
    (r"registry", "T1112"),
    (r"keylog", "T1056.001"),
    (r"clipboard", "T1115"),
    (r"(sound|audio|microphone)", "T1123"),
    (r"(webcam|camera|video capture)", "T1125"),
    (r"screenshot|screen capture|screen recording", "T1113"),
    (r"(process|task) manag", "T1057"),
    (r"wake.?on.?lan", "T1219"),
]

# Path segments that say nothing about a vendor: a glob made only of these is too broad to identify a tool.
_GENERIC_SEGMENTS = {"c:", "program files", "program files (x86)", "programdata", "users", "appdata", "local",
                     "roaming", "locallow", "windows", "system32", "syswow64", "temp", "microsoft", "start menu",
                     "programs", "startup", "%programdata%", "%appdata%", "%localappdata%", "%temp%", "%programfiles%",
                     "%programfiles(x86)%", "%userprofile%", "%windir%", "%systemroot%", "desktop", "downloads",
                     "documents", "<username>", "<user>", "username", "public", "apps", "2.0", ""}


@dataclass
class ToolSpec:
    id: str
    name: str
    category: str                                  # RMM or RAT
    depth: str                                     # full | standard | generic
    sources: list[str] = field(default_factory=list)
    website: str = ""
    description: str = ""
    exe_names: set[str] = field(default_factory=set)          # lower-case exact names
    exe_globs: list[str] = field(default_factory=list)        # lower-case fnmatch patterns
    artifact_globs: list[str] = field(default_factory=list)   # config files that identify the tool anywhere
    weak_exes: set[str] = field(default_factory=set)          # generic names: corroboration needed
    path_globs: list[str] = field(default_factory=list)       # normalized, lower-case, vendor-specific only
    service_exact: set[str] = field(default_factory=set)      # lower-case
    service_globs: list[str] = field(default_factory=list)    # lower-case fnmatch (from <placeholders> / *)
    service_regexes: list[re.Pattern] = field(default_factory=list)
    image_regexes: list[re.Pattern] = field(default_factory=list)
    uninstall_regexes: list[re.Pattern] = field(default_factory=list)
    provider_regexes: list[re.Pattern] = field(default_factory=list)
    product_regexes: list[re.Pattern] = field(default_factory=list)  # PE Product: survives renaming
    domains: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    disk: list[dict] = field(default_factory=list)            # log / config files to collect and mine
    registry: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)     # free text (LOLRMM)
    capability_techniques: list[dict] = field(default_factory=list)  # [{technique, what, look_for}]
    remediation: dict[str, list[str]] = field(default_factory=dict)
    references: list[str] = field(default_factory=list)
    kb_entry: kb.RmmEntry | None = None

    # ------------------------------------------------------------------ matching
    def match_exe(self, name: str | None) -> str | None:
        """'strong' / 'weak' / None for a file name (no path)."""
        if not name:
            return None
        n = name.lower()
        if n in self.weak_exes:
            return "weak"
        if n in self.exe_names or any(fnmatch.fnmatchcase(n, g) for g in self.exe_globs):
            return "strong"
        return None

    def match_path(self, path: str | None) -> bool:
        """True if the path is one of the tool's install paths, or inside one of its install folders."""
        if not path:
            return False
        p = normalize_path(path)
        return any(glob_regex(g).match(p) for g in self.path_globs)

    def match_service(self, name: str | None) -> re.Match | bool | None:
        if not name:
            return None
        n = name.lower()
        for rx in self.service_regexes:
            m = rx.search(name)
            if m:
                return m
        if n in self.service_exact or any(fnmatch.fnmatchcase(n, g) for g in self.service_globs):
            return True
        return None

    def match_image(self, command: str | None) -> re.Match | None:
        if not command:
            return None
        for rx in self.image_regexes:
            m = rx.search(command)
            if m:
                return m
        return None

    def match_uninstall(self, display_name: str | None) -> bool:
        if not display_name:
            return False
        if any(rx.search(display_name) for rx in self.uninstall_regexes):
            return True
        dn = display_name.strip().lower()
        nm = self.name.lower()
        # exact product name, or "<name> <version/edition>" for distinctive names only
        return dn == nm or (len(nm) >= 6 and nm not in _AMBIGUOUS_NAMES and re.match(re.escape(nm) + r"\b", dn) is not None)

    def match_product(self, product: str | None) -> bool:
        return bool(product) and any(rx.search(product) for rx in self.product_regexes)

    def match_provider(self, provider: str | None) -> bool:
        return bool(provider) and any(rx.search(provider) for rx in self.provider_regexes)

    def match_domain(self, host: str | None) -> bool:
        if not host:
            return False
        h = host.lower().rstrip(".")
        return any(fnmatch.fnmatchcase(h, d) or (d.startswith("*.") and h == d[2:]) for d in self.domains)


# Product names that are ordinary words or other products' prefixes ("Remote Desktop" would match Microsoft's)
_AMBIGUOUS_NAMES = {"remote desktop", "remote access", "remote support", "remote control", "remote help",
                    "level", "support", "assist", "connect", "control", "monitor", "agent"}


def normalize_path(path: str) -> str:
    """Lower-case Windows path, backslashes, no quotes, no \\??\\ or \\Device\\HarddiskVolumeN prefix, %VARS% kept."""
    p = path.strip().strip('"').replace("/", "\\")
    if p.startswith("\\??\\"):
        p = p[4:]
    p = re.sub(r"^\\device\\harddiskvolume\d+", "c:", p, flags=re.I)
    return p.lower()


_ENV_GLOBS = {
    "%programfiles%": "c:\\program files", "%programfiles(x86)%": "c:\\program files (x86)",
    "%programdata%": "c:\\programdata", "%windir%": "c:\\windows", "%systemroot%": "c:\\windows",
    "%appdata%": "c:\\users\\*\\appdata\\roaming", "%localappdata%": "c:\\users\\*\\appdata\\local",
    "%temp%": "c:\\users\\*\\appdata\\local\\temp", "%userprofile%": "c:\\users\\*",
    "<username>": "*", "<user>": "*", "<thumbprint>": "*", "<id>": "*", "<version>": "*", "<ver>": "*",
}


@lru_cache(maxsize=None)
def glob_regex(glob: str) -> re.Pattern:
    """Windows path glob -> regex. Unlike fnmatch, '*' never crosses a folder boundary (fnmatch let
    'c:\\windows\\*.exe' match C:\\Windows\\System32\\svchost.exe: a real false positive). A leading '*\\' means
    "any parent folders", and the glob also matches anything inside the folder it names."""
    g = glob.rstrip("\\")
    lead = g.startswith("*\\")
    if lead:
        g = g[2:]
    body = "".join("[^\\\\]*" if ch == "*" else "[^\\\\]" if ch == "?" else re.escape(ch) for ch in g)
    return re.compile(("(?:.*\\\\)?" if lead else "") + body + r"(?:\\.*)?$", re.I)


def _specific(segment: str) -> bool:
    """A path segment that names a vendor: at least 3 letters/digits once wildcards and the extension are gone,
    and not a generic Windows folder."""
    s = segment.strip()
    if s in _GENERIC_SEGMENTS:
        return False
    core = re.sub(r"\.[a-z0-9]{1,4}$", "", s)
    core = re.sub(r"[*?<>]|random", "", core)
    return len(re.sub(r"[^a-z0-9]", "", core)) >= 3 and core.strip() not in _GENERIC_SEGMENTS


def path_glob(raw: str) -> str | None:
    """A LOLRMM / KB path -> a lower-case glob usable against normalized evidence paths. None if too generic."""
    g = normalize_path(raw)
    for var, repl in _ENV_GLOBS.items():
        g = g.replace(var, repl)
    g = re.sub(r"<[^>]+>", "*", g)
    if g.startswith("*\\") is False and not re.match(r"^[a-z]:\\", g) and "\\" in g:
        g = "*\\" + g.lstrip("\\")                   # relative path fragment: anywhere on the drive
    if not any(_specific(s) for s in g.split("\\")):
        return None                                   # e.g. C:\Windows\<random>.exe: matches every system binary
    return g


def _service_pattern(raw: str) -> tuple[str | None, str | None]:
    """'ScreenConnect Client (<thumbprint>)' -> glob; plain names -> exact. Returns (exact, glob)."""
    s = raw.strip().lower()
    if "<" in s or "*" in s:
        return None, re.sub(r"<[^>]+>", "*", s)
    return s, None


@lru_cache(maxsize=1)
def _snapshot() -> dict:
    with resources.files(__package__).joinpath("lolrmm.json").open(encoding="utf-8") as fh:
        return json.load(fh)


@lru_cache(maxsize=1)
def _overrides() -> dict:
    with resources.files(__package__).joinpath("overrides.yml").open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def snapshot_info() -> dict:
    s = _snapshot()
    return {"source": s["source"], "snapshot": s["snapshot"], "count": s["count"], "license": s["license"]}


def _capability_techniques(caps: list[str]) -> list[dict]:
    """Keyword-mapped techniques; every RMM at least gives remote access (T1219) even when LOLRMM lists nothing."""
    out, seen = [{"technique": "T1219", "what": "Remote access to the host", "look_for": []}], {"T1219"}
    for cap in caps:
        low = cap.lower()
        for rx, tid in CAPABILITY_TECHNIQUES:
            if tid not in seen and re.search(rx, low):
                seen.add(tid)
                out.append({"technique": tid, "what": cap, "look_for": []})
    return out


def _from_lolrmm(t: dict, ov: dict, generic: set[str]) -> ToolSpec:
    drop_exe = {x.lower() for x in ov.get("drop_executables", [])}
    drop_svc = {x.lower() for x in ov.get("drop_service_names", [])}
    spec = ToolSpec(id=t["id"], name=t["name"], category=t.get("category") or "RMM", depth="generic",
                    sources=["lolrmm"], website=t.get("website", ""), description=t.get("description", ""))
    for e in t.get("executables", []):
        n = e.lower()
        if n in drop_exe or "<" in n:
            continue
        if n in generic:
            spec.weak_exes.add(n)
        elif "*" in n or "?" in n:
            spec.exe_globs.append(n)
        else:
            spec.exe_names.add(n)
    for p in t.get("paths", []):
        g = path_glob(p)
        if g:
            spec.path_globs.append(g)
    for s in t.get("service_names", []):
        if s.lower() in drop_svc:
            continue
        exact, glob = _service_pattern(s)
        if exact:
            spec.service_exact.add(exact)
        if glob:
            spec.service_globs.append(glob)
    for ev in t.get("event_logs", []):
        prov = ev.get("provider", "")
        if prov and prov.lower() not in ("service control manager", "microsoft-windows-security-auditing",
                                         "msiinstaller", "microsoft-windows-sysmon", "security"):
            spec.provider_regexes.append(re.compile("^" + re.escape(prov), re.I))
    spec.domains = [d.lower() for d in t.get("domains", [])]
    spec.ports = list(t.get("ports", []))
    spec.disk = list(t.get("disk", []))
    spec.registry = list(t.get("registry", []))
    spec.capabilities = list(t.get("capabilities", []))
    spec.capability_techniques = _capability_techniques(spec.capabilities)
    spec.references = list(t.get("references", []))
    if spec.disk or spec.registry or t.get("event_logs"):
        spec.depth = "standard"
    return spec


def _apply_kb(spec: ToolSpec | None, e: kb.RmmEntry, generic: set[str]) -> ToolSpec:
    if spec is None:
        spec = ToolSpec(id=e.id, name=e.name, category="RMM", depth=e.depth)
    spec.sources.append("kb")
    spec.kb_entry = e
    spec.depth = e.depth
    spec.name = e.name
    d = e.detect
    spec.service_regexes += [re.compile(p, re.I) for p in d.get("service_names", [])]
    spec.image_regexes += [re.compile(p, re.I) for p in d.get("image_paths", [])]
    spec.uninstall_regexes += [re.compile(p, re.I) for p in d.get("uninstall_names", [])]
    spec.provider_regexes += [re.compile(p, re.I) for p in d.get("event_providers", [])]
    spec.product_regexes += [re.compile(p, re.I) for p in d.get("products", [])]
    for x in d.get("executables", []):
        n = x.lower()
        if "*" in n or "?" in n:
            spec.exe_globs.append(n)
        else:
            (spec.weak_exes if n in generic else spec.exe_names).add(n)
    spec.artifact_globs += [x.lower() for x in d.get("artifact_names", [])]
    for p in d.get("paths", []):
        g = path_glob(p)
        if g and g not in spec.path_globs:
            spec.path_globs.append(g)
    spec.domains = sorted(set(spec.domains) | {x.lower() for x in d.get("domains", [])})
    if e.capabilities:                                # curated capabilities replace the keyword-derived ones
        spec.capability_techniques = [dict(c) for c in e.capabilities]
    spec.remediation = {k: list(v) for k, v in e.remediation.items()}
    return spec


@lru_cache(maxsize=1)
def tools() -> tuple[ToolSpec, ...]:
    """Every tool, LOLRMM merged with overrides and the curated knowledge base."""
    ov = _overrides()
    generic = {x.lower() for x in ov.get("generic_executables", [])}
    specs: dict[str, ToolSpec] = {}
    by_name: dict[str, str] = {}
    excluded = {x.lower() for x in ov.get("exclude_tools", [])}
    for t in _snapshot()["tools"]:
        if t["id"] in excluded:
            continue
        s = _from_lolrmm(t, ov.get(t["id"], {}) or {}, generic)
        specs[s.id] = s
        by_name[t["name"].lower()] = s.id
    for e in kb.load():
        target = by_name.get((e.lolrmm or "").lower()) if e.lolrmm else None
        merged = _apply_kb(specs.pop(target) if target else specs.pop(e.id, None), e, generic)
        merged.id = e.id
        specs[e.id] = merged
    # names shared by several tools identify none of them alone
    owners: dict[str, list[str]] = {}
    for s in specs.values():
        for n in s.exe_names:
            owners.setdefault(n, []).append(s.id)
    for n, ids in owners.items():
        if len(ids) > 1:
            for i in ids:
                specs[i].exe_names.discard(n)
                specs[i].weak_exes.add(n)
    return tuple(sorted(specs.values(), key=lambda s: s.id))


def validate() -> list[str]:
    """Problems in the merged catalog (invalid capability techniques). Must be empty."""
    problems = []
    for s in tools():
        problems += [f"{s.id}: {p}" for p in attack.validate(c["technique"] for c in s.capability_techniques)]
    return problems


def host_detectable(s: ToolSpec) -> bool:
    """False for tools LOLRMM only describes by domain (web consoles, macOS-only apps): found through DNS only."""
    return bool(s.exe_names or s.exe_globs or s.path_globs or s.service_exact or s.service_globs
                or s.service_regexes or s.image_regexes or s.uninstall_regexes or s.weak_exes)
