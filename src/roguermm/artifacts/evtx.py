"""Windows event logs: one pass per file that both inventories the log (coverage report) and yields the records a
caller asked for, normalized to EventRecord.

Damaged chunks and records are skipped and counted instead of failing the file (USBHawk lab lesson: a KAPE copy of a
live Security.evtx with one zeroed chunk lost the whole log).

`want(event_id, provider)` decides which records are decoded; the cheap regex pre-filter means a 1 GB Security log
is not fully JSON-decoded just to find a handful of 7045s.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterable

from evtx import PyEvtxParser

from ..model import EventRecord, LogInventory, SourceRef
from ..util import to_utc

# EventID is either a number or {"#attributes": {"Qualifiers": 16384}, "#text": 7045} (classic providers: Service
# Control Manager, MsiInstaller, PowerShell...). The nested braces must be skipped: an earlier pattern stopped at the
# inner "}" and silently dropped 45% of a real System log, every 7045 included.
EID_RE = re.compile(r'"EventID":\s*(?:\{(?:[^{}]|\{[^{}]*\})*?"#text":\s*)?"?(\d+)')
PROVIDER_RE = re.compile(r'"Provider":\s*\{\s*"#attributes":\s*\{[^}]*?"Name":\s*"([^"]*)"')
CHANNEL_RE = re.compile(r'"Channel":\s*"([^"]*)"')
MAX_BAD_RECORDS = 5000

Want = Callable[[int, str], bool]


def iter_records(path: str, damage: dict):
    """Every readable record (dict with event_record_id, timestamp, data) of an .evtx file."""
    it = iter(PyEvtxParser(path).records_json())      # not an evtx at all: raises here
    bad = 0
    while True:
        try:
            rec = next(it)
        except StopIteration:
            break
        except Exception as exc:                       # damaged chunk/record/template: skip it
            bad += 1
            damage.setdefault("first_error", f"{type(exc).__name__}: {exc}")
            if bad >= MAX_BAD_RECORDS:
                break
            continue
        if isinstance(rec, dict) and isinstance(rec.get("data"), str):
            yield rec
        else:
            bad += 1
    damage["skipped"] = bad


def _flatten(section) -> dict:
    """EventData / UserData -> {name: value}. Classic events carry an unnamed Data list: kept as data['Data']."""
    if not isinstance(section, dict):
        return {}
    out: dict = {}
    for k, v in section.items():
        if k == "#attributes":
            continue
        if isinstance(v, dict) and "#text" in v:
            v = v["#text"]
        out[k] = v
    # UserData wraps everything in one child element: <UserData><EventXML>...</EventXML></UserData>
    if len(out) == 1:
        only = next(iter(out.values()))
        if isinstance(only, dict):
            return _flatten(only)
    return out


def _normalize(rec: dict, rel: str) -> EventRecord | None:
    try:
        event = json.loads(rec["data"]).get("Event", {})
    except (ValueError, AttributeError):
        return None
    system = event.get("System", {}) or {}
    eid = system.get("EventID")
    if isinstance(eid, dict):
        eid = eid.get("#text")
    try:
        eid = int(eid)
    except (TypeError, ValueError):
        return None
    prov = (system.get("Provider") or {}).get("#attributes", {}) or {}
    time_created = ((system.get("TimeCreated") or {}).get("#attributes") or {}).get("SystemTime")
    data = _flatten(event.get("EventData")) or _flatten(event.get("UserData"))
    rid = rec.get("event_record_id")
    return EventRecord(
        channel=str(system.get("Channel") or ""),
        provider=str(prov.get("Name") or prov.get("EventSourceName") or ""),
        event_id=eid,
        ts=to_utc(time_created) or to_utc(rec.get("timestamp")),
        computer=system.get("Computer"),
        record_id=rid,
        data=data,
        source=SourceRef(rel, f"record {rid}"),
    )


def scan(path: str, rel: str, want: Want | None = None) -> tuple[LogInventory, list[EventRecord]]:
    """Inventory one log and return the wanted records. Never raises for a damaged or unreadable file."""
    inv = LogInventory(path=rel, channel=None, records=0, first=None, last=None)
    out: list[EventRecord] = []
    damage: dict = {}
    try:
        for rec in iter_records(path, damage):
            inv.records += 1
            ts = to_utc(rec.get("timestamp"))
            if ts:
                inv.first = ts if inv.first is None or ts < inv.first else inv.first
                inv.last = ts if inv.last is None or ts > inv.last else inv.last
            data = rec["data"]
            if inv.channel is None:
                m = CHANNEL_RE.search(data)
                inv.channel = m.group(1) if m else None
            if want is None:
                continue
            m = EID_RE.search(data)
            if not m:
                continue
            p = PROVIDER_RE.search(data)
            if not want(int(m.group(1)), p.group(1) if p else ""):
                continue
            ev = _normalize(rec, rel)
            if ev is not None:
                out.append(ev)
    except Exception as exc:
        inv.error = f"{type(exc).__name__}: {exc}"
    inv.damaged_records = damage.get("skipped", 0)
    if inv.channel is None:
        inv.channel = channel_from_filename(path)
    return inv, out


def channel_from_filename(path: str) -> str:
    """'Microsoft-Windows-PowerShell%4Operational.evtx' -> 'Microsoft-Windows-PowerShell/Operational'."""
    return os.path.basename(path)[:-5].replace("%4", "/")


def scan_all(paths: Iterable[tuple[str, str]], want: Want | None = None):
    """(path, rel) pairs -> (inventories, records). Empty logs are inventoried too: an empty Security log on a
    workstation is itself a finding (cleared or never audited)."""
    invs, recs = [], []
    for path, rel in paths:
        inv, out = scan(path, rel, want)
        invs.append(inv)
        recs.extend(out)
    return invs, recs
