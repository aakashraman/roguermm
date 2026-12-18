"""The normalized evidence model every parser writes into and every hunt reads from.

Boundaries (same rule as USBHawk): parsers never judge, hunts never parse. A parser turns one artifact into
records; the correlation engine (phase 1) builds RMM instances from records; hunts turn instances into findings.

Every record carries a SourceRef so a responder can open the exact artifact behind any line of the report.
All timestamps are aware UTC datetimes.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields, is_dataclass
from datetime import datetime
from typing import Any

from .util import iso

SERVICE_START = {0: "boot", 1: "system", 2: "auto", 3: "demand", 4: "disabled"}


@dataclass
class SourceRef:
    """Where a record came from: the file (relative to the evidence root when possible) and a locator inside it
    (registry key path, event record ID, line number...)."""
    path: str
    locator: str = ""

    def __str__(self) -> str:
        return f"{self.path} [{self.locator}]" if self.locator else self.path


@dataclass
class HostInfo:
    hostname: str | None = None
    domain: str | None = None
    os_product: str | None = None
    os_build: str | None = None
    os_display_version: str | None = None
    os_install_time: datetime | None = None
    timezone_key: str | None = None
    control_set: str | None = None


@dataclass
class UserProfile:
    name: str
    sid: str | None = None
    profile_path: str | None = None        # as recorded in ProfileList (C:\Users\x)
    profile_dir: str | None = None         # where it is inside the evidence
    ntuser: str | None = None
    usrclass: str | None = None


@dataclass
class ServiceEntry:
    name: str
    display_name: str | None
    image_path: str | None
    exe: str | None
    start: int | None
    service_type: int | None
    account: str | None
    description: str | None
    last_write: datetime | None
    source: SourceRef

    @property
    def start_label(self) -> str:
        return SERVICE_START.get(self.start, str(self.start)) if self.start is not None else "?"


@dataclass
class UninstallEntry:
    key_name: str
    display_name: str | None
    display_version: str | None
    publisher: str | None
    install_date: str | None               # as written (YYYYMMDD usually)
    install_location: str | None
    uninstall_string: str | None
    system_component: bool                 # SystemComponent=1 hides the entry from Programs and Features
    scope: str                             # HKLM, HKLM (WOW64), HKCU\<user>
    last_write: datetime | None
    source: SourceRef


@dataclass
class RunEntry:
    scope: str                             # HKLM, HKLM (WOW64), HKCU\<user>
    key: str                               # Run, RunOnce
    name: str
    command: str | None
    exe: str | None
    last_write: datetime | None
    source: SourceRef


@dataclass
class BamEntry:
    sid: str
    user: str | None
    path: str
    last_run: datetime | None
    source: SourceRef


@dataclass
class AmcacheEntry:
    """Root\\InventoryApplicationFile: a program Windows inventoried (present or executed), with its SHA-1."""
    path: str
    name: str | None
    original_name: str | None             # OriginalFileName from the PE version info: survives renaming
    product: str | None
    publisher: str | None
    version: str | None
    sha1: str | None
    size: int | None
    link_date: str | None
    last_write: datetime | None           # key last write: close to first execution / install
    source: SourceRef


@dataclass
class PrefetchEntry:
    exe: str
    path: str | None                      # full path from the file-name strings, when present
    run_count: int | None
    last_runs: list[datetime]             # newest first, up to 8
    files_loaded: int
    source: SourceRef


@dataclass
class TaskEntry:
    name: str                             # \Folder\TaskName
    command: str | None
    arguments: str | None
    exe: str | None
    author: str | None
    run_as: str | None
    hidden: bool
    registered: str | None                # RegistrationInfo/Date as written (local time, no zone)
    file_modified: datetime | None
    source: SourceRef


@dataclass
class FileEntry:
    path: str                             # Windows-style path on the evidence (C:\...)
    size: int | None
    created: datetime | None
    modified: datetime | None
    zone_url: str | None                  # Zone.Identifier HostUrl / ReferrerUrl when the ADS survived
    source: SourceRef


@dataclass
class EventRecord:
    """One event log record, normalized. `data` is EventData/UserData flattened to name -> value."""
    channel: str
    provider: str
    event_id: int
    ts: datetime | None
    computer: str | None
    record_id: int | None
    data: dict[str, Any]
    source: SourceRef


@dataclass
class LogInventory:
    """What an event log file holds: used for the coverage report (absence of evidence vs evidence of absence)."""
    path: str
    channel: str | None
    records: int
    first: datetime | None
    last: datetime | None
    damaged_records: int = 0
    error: str | None = None


@dataclass
class Evidence:
    root: str
    windows_root: str | None = None
    host: HostInfo = field(default_factory=HostInfo)
    users: list[UserProfile] = field(default_factory=list)
    sid_profiles: dict[str, str] = field(default_factory=dict)        # SID -> ProfileImagePath (SOFTWARE)
    services: list[ServiceEntry] = field(default_factory=list)
    uninstall: list[UninstallEntry] = field(default_factory=list)
    run_keys: list[RunEntry] = field(default_factory=list)
    bam: list[BamEntry] = field(default_factory=list)
    amcache: list[AmcacheEntry] = field(default_factory=list)
    # extra persistence spots: (mode, service name, source) / (package, source) / (clsid, name, source)
    safeboot: list[tuple[str, str, SourceRef]] = field(default_factory=list)
    lsa_packages: list[tuple[str, SourceRef]] = field(default_factory=list)
    credential_providers: list[tuple[str, str, SourceRef]] = field(default_factory=list)
    firewall_rules: list[tuple[dict, SourceRef]] = field(default_factory=list)   # rules naming a program (App=)
    prefetch: list[PrefetchEntry] = field(default_factory=list)
    tasks: list[TaskEntry] = field(default_factory=list)
    files: list[FileEntry] = field(default_factory=list)
    logs: list[LogInventory] = field(default_factory=list)
    events: list[EventRecord] = field(default_factory=list)          # only the records a run asked for
    sources: dict[str, str | None] = field(default_factory=dict)     # artifact kind -> path used (None = missing)
    warnings: list[str] = field(default_factory=list)


def to_jsonable(obj) -> Any:
    """Dataclasses, datetimes and containers -> plain JSON types (datetimes as ISO-8601 UTC with Z)."""
    if isinstance(obj, datetime):
        return iso(obj)
    if is_dataclass(obj) and not isinstance(obj, type):
        out = {f.name: to_jsonable(getattr(obj, f.name)) for f in fields(obj)}
        if isinstance(obj, ServiceEntry):
            out["start_label"] = obj.start_label
        return out
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [to_jsonable(v) for v in obj]
    return obj


__all__ = [n for n in dir() if not n.startswith("_")] + ["asdict"]
