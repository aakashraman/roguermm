"""Detection: every artifact is matched against every tool in the catalog; matches (Hits) become RMM instances.

Strength rules (false positives are worse than a quiet miss in a triage tool):
  * strong: service name / ImagePath regex, a vendor-specific install path, an exact specific executable name,
    an uninstall product name, a vendor event provider, a DNS query to the vendor's domains.
  * weak:   a generic executable name (setup.exe, agent.exe, a name several tools share). Weak hits only attach to an
    instance that a strong hit already created.
An instance is one tool (plus an instance ID where the tool has one, e.g. ScreenConnect's 16-hex thumbprint).
When two catalog entries matched exactly the same artifacts (LOLRMM lists some tools twice), the smaller one is
folded into the bigger as an alias.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from datetime import datetime

from .. import catalog
from ..catalog import ToolSpec
from ..model import EventRecord, Evidence, ServiceEntry, SourceRef
from ..util import (basename, exe_from_command, is_user_writable, normalise_win_path, redact_secrets, to_utc,
                    unix_to_dt)

# when a hit says the tool was installed / first appeared, as opposed to last used
INSTALL_KINDS = {"service_install", "msi_install", "file", "amcache", "uninstall", "service"}
MSI_PRODUCT_RE = re.compile(r"Product:\s*(.*?)\s*--", re.I)
# Windows' own binaries that show up next to RMM evidence (uninstall strings, parents): never the RMM itself
WINDOWS_BINARIES = {"msiexec.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "svchost.exe",
                    "explorer.exe", "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "dllhost.exe",
                    "conhost.exe", "services.exe", "taskhostw.exe", "sc.exe", "reg.exe"}


@dataclass
class Hit:
    tool_id: str
    kind: str                 # service, service_install, uninstall, run, task, bam, amcache, prefetch, file, process,
                              # msi_install, vendor_event, dns
    strength: str             # strong | weak
    ts: datetime | None
    summary: str
    source: SourceRef
    path: str | None = None
    instance_id: str | None = None
    record: object = None


@dataclass
class RmmInstance:
    key: str
    tool: ToolSpec
    instance_id: str | None
    hits: list[Hit] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    authorized: bool | None = None          # None = no allowlist given
    allow_reason: str | None = None
    detail: object = None                   # parsers.ToolDetail when the tool has a dedicated parser

    @property
    def name(self) -> str:
        return self.tool.name + (f" ({self.instance_id})" if self.instance_id else "")

    def by_kind(self, *kinds: str) -> list[Hit]:
        return [h for h in self.hits if h.kind in kinds]

    @property
    def services(self) -> list[ServiceEntry]:
        seen, out = set(), []
        for h in self.by_kind("service"):
            if h.record.name not in seen:
                seen.add(h.record.name)
                out.append(h.record)
        return out

    @property
    def exe_paths(self) -> list[str]:
        """The tool's own executables and installers, one entry per path (case-insensitive), never Windows' own
        binaries (msiexec.exe in an uninstall string is not the RMM: blocking or hunting it would be harmful)."""
        best: dict[str, str] = {}
        for h in self.hits:
            p = normalise_win_path(h.path) if h.path else None
            if not p or not p.lower().endswith((".exe", ".msi", ".scr")) or "\\" not in p:
                continue
            if (basename(p) or "").lower() in WINDOWS_BINARIES:
                continue
            low = p.lower()
            # keep the most readable spelling: mixed case beats ALL-CAPS (Prefetch) and all-lowercase (Amcache)
            if low not in best or (best[low] in (low, low.upper()) and p not in (low, low.upper())):
                best[low] = p
        return sorted(best.values(), key=str.lower)

    @property
    def modes(self) -> list[str]:
        m = []
        if self.by_kind("service", "service_install"):
            m.append("service")
        if any(is_user_writable(p) for p in self.exe_paths) and not self.by_kind("service"):
            m.append("portable")
        if self.by_kind("run"):
            m.append("run key")
        if self.by_kind("task"):
            m.append("task")
        if not m and self.by_kind("dns"):
            m.append("network only")
        if not m and self.by_kind("uninstall", "msi_install"):
            m.append("installed")
        return m or ["present"]

    def _dated(self) -> list[Hit]:
        """Hits whose time says when the tool was on this host. A file the installer stamped with the vendor's time
        (created == modified, whole seconds: RustDesk 1.5.3's drivers carry 2021-09-09, lab round 3) says when it was
        built, not installed: such files are left out when they are more than a day older than everything else."""
        from datetime import timedelta
        hits = [h for h in self.hits if h.ts]
        real = [h for h in hits if not stamped(h)]
        if not real:
            return hits
        floor = min(h.ts for h in real) - timedelta(days=1)
        return real + [h for h in hits if stamped(h) and h.ts >= floor]

    @property
    def first_seen(self) -> datetime | None:
        dated = self._dated()
        ts = [h.ts for h in dated if h.kind in INSTALL_KINDS] or [h.ts for h in dated]
        return min(ts) if ts else None

    @property
    def install_time(self) -> datetime | None:
        """Earliest time from an artifact that records installation or first appearance (service key, 7045, MSI,
        file creation, Amcache, Uninstall). None when only use-times (BAM, Run key edits) are known."""
        ts = [h.ts for h in self._dated() if h.kind in INSTALL_KINDS]
        return min(ts) if ts else None

    @property
    def last_seen(self) -> datetime | None:
        """Latest detection hit, or the latest session, transfer or command the tool's own logs record (lab round 3:
        the hits stopped at 21:08 while the RustDesk session ran until 21:37)."""
        ts = [h.ts for h in self.hits if h.ts]
        d = self.detail
        if d is not None:
            ts += [t for s in d.sessions for t in (s.start, s.end) if t]
            ts += [x.ts for x in list(d.transfers) + list(d.commands) if x.ts]
            ts += [t for x in getattr(d, "deployments", []) for t in (x.started, x.finished) if t]
        return max(ts) if ts else None

    @property
    def sha1s(self) -> list[str]:
        return sorted({h.record.sha1 for h in self.by_kind("amcache") if getattr(h.record, "sha1", None)})

    @property
    def users(self) -> list[str]:
        out = set()
        for h in self.hits:
            u = getattr(h.record, "user", None)
            if u and u.lower() not in ("localservice", "networkservice", "systemprofile"):
                out.add(u)
            m = re.search(r"\\users\\([^\\]+)\\", (h.path or "").lower())
            if m and m.group(1) not in ("public", "default", "default user", "all users", "localservice",
                                         "networkservice", "systemprofile"):
                out.add(m.group(1))
            if h.kind == "run" and h.record.scope.startswith("HKCU\\"):
                out.add(h.record.scope[5:])
        return sorted(out)


def edata(e: EventRecord, *names: str):
    """First present EventData field (case-insensitive)."""
    for n in names:
        if n in e.data:
            return e.data[n]
        low = n.lower()
        for k, v in e.data.items():
            if k.lower() == low:
                return v
    return None


def classic_data(e: EventRecord) -> list[str]:
    """Unnamed <Data> strings of classic events (MsiInstaller...)."""
    d = e.data.get("Data")
    if isinstance(d, dict):
        d = d.get("#text")
    if isinstance(d, list):
        return [str(x) for x in d if x is not None]
    return [str(d)] if d else []


# --------------------------------------------------------------------------- per-artifact matchers
def _exe_strength(tool: ToolSpec, path: str | None) -> str | None:
    """Strength of an executable path for a tool: path glob or specific name = strong, generic name = weak."""
    if not path:
        return None
    if tool.match_path(path):
        return "strong"
    return tool.match_exe(basename(path))


def _hits_for_path(tool, kind, path, ts, summary, source, record, command=None) -> Hit | None:
    m = tool.match_image(command or path) if (command or path) else None
    if m:
        iid = m.group(1) if m.groups() and m.group(1) and re.fullmatch(r"[\w.-]+", m.group(1)) else None
        return Hit(tool.id, kind, "strong", ts, summary, source, path, iid, record)
    s = _exe_strength(tool, path)
    if s:
        return Hit(tool.id, kind, s, ts, summary, source, path, None, record)
    return None


def evidence_end(ev: Evidence) -> datetime | None:
    """The latest time the host itself recorded (events, Prefetch runs): a file created after it was created by the
    collection or the copy, not on the host."""
    ts = [e.ts for e in ev.events if e.ts] + [p.last_runs[0] for p in ev.prefetch if p.last_runs]
    return max(ts) if ts else None


def file_time(f, horizon: datetime | None) -> datetime | None:
    """When a file appeared on this host. An installed or copied file keeps the vendor's modified time (TeamViewer
    15.84: four days before the install, lab round 2) and gets a new created time: use the created time when it falls
    inside the host's own timeline. A created time after everything the host recorded is the collection copy's (a zip
    keeps none): then the earlier of the two."""
    c, m = f.created, f.modified
    if c and m and m < c and horizon and c <= horizon:
        return c
    return min((x for x in (c, m) if x), default=None)


def stamped(h) -> bool:
    """A file hit whose created and modified times are identical to the second, with no fraction: set by the
    installer (or an archive) to the vendor's time, not written on this host (NTFS keeps 100 ns)."""
    f = h.record if h.kind == "file" else None
    c, m = getattr(f, "created", None), getattr(f, "modified", None)
    return bool(c and m and c == m and c.microsecond == 0)


def find_hits(ev: Evidence, tools: tuple[ToolSpec, ...] | None = None) -> list[Hit]:
    tools = tools or catalog.tools()
    hits: list[Hit] = []
    add = hits.append
    horizon = evidence_end(ev)

    for t in tools:
        # services: name, ImagePath regex, exe path / name
        for s in ev.services:
            m = t.match_service(s.name)
            if m:
                iid = m.group(1) if isinstance(m, re.Match) and m.groups() else None
                add(Hit(t.id, "service", "strong", s.last_write,
                        f"service {s.name} ({s.start_label}) -> {redact_secrets(s.image_path)}",
                        s.source, s.exe, iid, s))
                continue
            h = _hits_for_path(t, "service", s.exe, s.last_write,
                               f"service {s.name} ({s.start_label}) -> {redact_secrets(s.image_path)}", s.source, s,
                               s.image_path)
            if h:
                add(h)
        for u in ev.uninstall:
            loc = u.install_location
            un_exe = exe_from_command(u.uninstall_string)
            if t.match_uninstall(u.display_name) or (loc and t.match_path(loc.rstrip("\\") + "\\x.exe")) or \
                    (un_exe and basename(un_exe).lower() not in ("msiexec.exe",) and _exe_strength(t, un_exe) == "strong"):
                ts = u.last_write or _install_date(u.install_date)    # key time is precise; InstallDate is a day
                hidden = " [hidden: SystemComponent=1]" if u.system_component else ""
                add(Hit(t.id, "uninstall", "strong", ts,
                        f"installed program '{u.display_name}' {u.display_version or ''} ({u.scope}){hidden}".strip(),
                        u.source, loc or (un_exe if (basename(un_exe) or "").lower() not in WINDOWS_BINARIES else None),
                        _iid_from_text(t, u.display_name), u))
        for r in ev.run_keys:
            h = _hits_for_path(t, "run", r.exe, r.last_write, f"{r.scope}\\{r.key} '{r.name}' = {redact_secrets(r.command)}",
                               r.source, r, r.command)
            if h:
                add(h)
        for task in ev.tasks:
            cmd = f"{task.command or ''} {task.arguments or ''}".strip()
            h = _hits_for_path(t, "task", task.exe, task.file_modified, f"scheduled task {task.name} -> {redact_secrets(cmd)}",
                               task.source, task, cmd)
            if h:
                add(h)
        for b in ev.bam:
            h = _hits_for_path(t, "bam", normalise_win_path(b.path), b.last_run,
                               f"BAM: {b.user or b.sid} ran {normalise_win_path(b.path)}", b.source, b)
            if h:
                add(h)
        for a in ev.amcache:
            h = _hits_for_path(t, "amcache", a.path, a.last_write,
                               f"Amcache: {a.path} (SHA-1 {a.sha1 or '?'})", a.source, a)
            if h is None and a.original_name and t.match_exe(a.original_name) == "strong":
                h = Hit(t.id, "amcache", "strong", a.last_write,
                        f"Amcache: {a.path} has OriginalFileName {a.original_name} (renamed?)", a.source, a.path, None, a)
            if h is None and t.match_product(a.product):
                h = Hit(t.id, "amcache", "strong", a.last_write,
                        f"Amcache: {a.path} has Product '{a.product}' (renamed?)", a.source, a.path, None, a)
            if h:
                add(h)
        for p in ev.prefetch:
            path = p.path or p.exe
            h = _hits_for_path(t, "prefetch", path, p.last_runs[0] if p.last_runs else None,
                               f"Prefetch: {p.exe} ran {p.run_count} time(s), last {p.last_runs[0] if p.last_runs else '?'}",
                               p.source, p)
            if h:
                add(h)
        for f in ev.files:
            fts = file_time(f, horizon)
            if t.artifact_globs and any(fnmatch.fnmatchcase(basename(f.path).lower(), g) for g in t.artifact_globs):
                add(Hit(t.id, "file", "strong", fts, f"{t.name} config file {f.path}", f.source, f.path, None, f))
                continue
            if t.match_path(f.path):
                add(Hit(t.id, "file", "strong", fts, f"file {f.path}", f.source, f.path, _iid_from_text(t, f.path), f))
            else:
                s = t.match_exe(basename(f.path)) if f.path.lower().endswith((".exe", ".msi", ".scr")) else None
                if s:
                    add(Hit(t.id, "file", s, fts, f"file {f.path}", f.source, f.path, None, f))
        for e in ev.events:
            h = _event_hit(t, e)
            if h:
                add(h)
    return hits


def _install_date(text: str | None) -> datetime | None:
    if text and re.fullmatch(r"\d{8}", text.strip()):
        return to_utc(f"{text[:4]}-{text[4:6]}-{text[6:8]}T00:00:00Z")
    return unix_to_dt(text) if text and text.isdigit() else None


def _iid_from_text(t: ToolSpec, text: str | None) -> str | None:
    if not text:
        return None
    for rx in t.service_regexes + t.image_regexes:
        m = rx.search(text)
        if m and m.groups() and m.group(1) and re.fullmatch(r"[\w.-]+", m.group(1)):   # an ID, not " Service"
            return m.group(1)
    m = re.search(r"\(([0-9a-f]{16})\)", text, re.I) if t.service_regexes else None
    return m.group(1).lower() if m else None


def _event_hit(t: ToolSpec, e: EventRecord) -> Hit | None:
    prov, eid = e.provider.lower(), e.event_id
    if prov == "service control manager" and eid == 7045:
        name, image = edata(e, "ServiceName"), edata(e, "ImagePath")
        m = t.match_service(name)
        iid = m.group(1) if isinstance(m, re.Match) and m.groups() else None
        if m or t.match_image(image) or _exe_strength(t, exe_from_command(image)) == "strong":
            iid = iid or _iid_from_text(t, image)
            return Hit(t.id, "service_install", "strong", e.ts, f"7045 service installed: {name} -> {redact_secrets(image)}",
                       e.source, exe_from_command(image), iid, e)
        return None
    if prov == "microsoft-windows-security-auditing" and eid == 4697:
        name, image = edata(e, "ServiceName"), edata(e, "ServiceFileName")
        if t.match_service(name) or t.match_image(image) or _exe_strength(t, exe_from_command(image)) == "strong":
            return Hit(t.id, "service_install", "strong", e.ts, f"4697 service installed: {name} -> {redact_secrets(image)}",
                       e.source, exe_from_command(image), _iid_from_text(t, f"{name} {image}"), e)
        return None
    if (prov == "microsoft-windows-security-auditing" and eid == 4688) or (prov == "microsoft-windows-sysmon" and eid == 1):
        image = edata(e, "NewProcessName", "Image")
        cmd = edata(e, "CommandLine")
        orig = edata(e, "OriginalFileName")
        s = _exe_strength(t, image)
        if not s and orig and t.match_exe(orig) == "strong":
            s = "strong"
        if not s and t.match_image(cmd):
            s = "strong"
        if not s and t.match_product(edata(e, "Product")):          # Sysmon 1: the PE Product survives renaming
            s = "strong"
        if s:
            return Hit(t.id, "process", s, e.ts, f"{eid} process {image} {('[' + redact_secrets(cmd) + ']') if cmd else ''}".strip(),
                       e.source, image, _iid_from_text(t, cmd), e)
        return None
    if prov == "msiinstaller" and eid in (1033, 11707, 1040, 1042, 11724):
        data = classic_data(e)
        product = data[0] if data else None
        if product and eid in (11707, 11724):
            m = MSI_PRODUCT_RE.search(product)
            product = m.group(1) if m else product
        if product and t.match_uninstall(product):
            verb = {1033: "installed", 11707: "installed", 1040: "install started", 1042: "install ended",
                    11724: "removed"}[eid]
            return Hit(t.id, "msi_install", "strong", e.ts, f"MSI {verb}: {product}", e.source, None,
                       _iid_from_text(t, product), e)
        return None
    if prov == "microsoft-windows-sysmon" and eid == 22:
        q = edata(e, "QueryName")
        if t.match_domain(q):
            return Hit(t.id, "dns", "strong", e.ts, f"DNS query {q} by {edata(e, 'Image')}", e.source,
                       edata(e, "Image"), None, e)
        return None
    if prov == "microsoft-windows-sysmon" and eid == 3:
        host = edata(e, "DestinationHostname")
        if t.match_domain(host):
            return Hit(t.id, "dns", "strong", e.ts, f"connection to {host}:{edata(e, 'DestinationPort')} by "
                       f"{edata(e, 'Image')}", e.source, edata(e, "Image"), None, e)
        return None
    if t.provider_regexes and t.match_provider(e.provider):
        return Hit(t.id, "vendor_event", "strong", e.ts, f"{e.provider} event {eid}", e.source, None,
                   _iid_from_text(t, e.provider), e)
    return None


# --------------------------------------------------------------------------- grouping
def build_instances(hits: list[Hit], tools: tuple[ToolSpec, ...] | None = None) -> list[RmmInstance]:
    tools = tools or catalog.tools()
    by_id = {t.id: t for t in tools}
    per_tool: dict[str, list[Hit]] = {}
    for h in hits:
        per_tool.setdefault(h.tool_id, []).append(h)
    instances: list[RmmInstance] = []
    for tid, th in per_tool.items():
        if not any(h.strength == "strong" for h in th):
            continue                                   # weak hits alone never make an instance
        keyed: dict[str, list[Hit]] = {}
        loose: list[Hit] = []
        for h in th:
            (keyed.setdefault(h.instance_id.lower(), []) if h.instance_id else loose).append(h)
        if keyed:
            # hits without an instance ID (a lure installer, a Prefetch entry) belong to the best-evidenced instance;
            # a second instance seen only in a stray event must not split them off into a third, unkeyed one
            k = max(keyed, key=lambda x: (sum(h.strength == "strong" and h.kind != "vendor_event" for h in keyed[x]),
                                          len(keyed[x])))
            keyed[k].extend(loose)
            loose = []
        for k, hs in keyed.items():
            instances.append(RmmInstance(key=f"{tid}:{k}", tool=by_id[tid], instance_id=k, hits=hs))
        if loose and any(h.strength == "strong" for h in loose):
            instances.append(RmmInstance(key=tid, tool=by_id[tid], instance_id=None, hits=loose))
    return _fold_duplicates(instances)


def _sources(i: RmmInstance) -> frozenset:
    return frozenset((h.source.path, h.source.locator, h.kind) for h in i.hits if h.strength == "strong")


def _fold_duplicates(instances: list[RmmInstance]) -> list[RmmInstance]:
    """LOLRMM lists some tools twice (NinjaRMM / NinjaOne...). An instance whose strong evidence is a subset of
    another's is the same software seen through a second catalog entry: keep the richer one, note the alias."""
    # The most specific catalog entry claims the evidence first: curated (full) before LOLRMM, then the instance with
    # the most evidence. A broader entry keeps only what nobody claimed (lab-found: LOLRMM's generic "ConnectWise"
    # entry matches every ScreenConnect client and swallowed a second ScreenConnect instance).
    rank = {"full": 0, "standard": 1, "generic": 2}
    order = sorted(instances, key=lambda i: (rank.get(i.tool.depth, 3), -len(_sources(i)), i.key))
    kept: list[RmmInstance] = []
    owner: dict = {}                      # source -> kept instance that claimed it
    for inst in order:
        src = _sources(inst)
        if not src:
            continue                      # no strong evidence: never an instance, never an alias
        taken = src & owner.keys()
        if taken == src:                  # everything already explained by a more specific instance
            host = owner[next(iter(sorted(taken)))]
            if inst.tool.name not in host.aliases and inst.tool.id != host.tool.id:
                host.aliases.append(inst.tool.name)
            continue
        if taken:                         # keep only the evidence nobody more specific claimed
            inst.hits = [h for h in inst.hits if (h.source.path, h.source.locator, h.kind) not in taken]
            src = _sources(inst)
        kept.append(inst)
        for s in src:
            owner.setdefault(s, inst)
    return sorted(kept, key=lambda i: (i.first_seen is None, i.first_seen.isoformat() if i.first_seen else "", i.key))


def detect(ev: Evidence) -> list[RmmInstance]:
    return build_instances(find_hits(ev))


__all__ = ["Hit", "RmmInstance", "detect", "find_hits", "build_instances", "edata", "classic_data"]
