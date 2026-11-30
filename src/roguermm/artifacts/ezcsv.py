"""--ez-csv: use Eric Zimmerman tool CSV output when the raw artifacts are not in the collection.

Recognised by header, any file name, any depth under the folder:

  EvtxECmd       RecordNumber, EventRecordId, TimeCreated, EventId, Provider, Channel, Computer, ..., Payload
                 (Payload holds the EventData / UserData JSON; verified against EvtxECmd 1.5 output)
  PECmd          SourceFilename, ExecutableName, RunCount, LastRun, PreviousRun0-6, FilesLoaded   (*_PECmd_Output.csv)
  AmcacheParser  FullPath, Name, SHA1, FileKeyLastWriteTimestamp, ProductName, Version, ...
                 (*_Amcache_UnassociatedFileEntries.csv / *_AssociatedFileEntries.csv)

Raw artifacts win: a channel already read from its .evtx, or a Prefetch file already parsed, is not added twice.
EZ timestamps are UTC. Amcache CSVs carry no OriginalFileName, so the renamed-binary check needs the hive.
"""

from __future__ import annotations

import csv
import json
import os
import sys
from datetime import datetime, timezone

from ..model import AmcacheEntry, EventRecord, Evidence, LogInventory, PrefetchEntry, SourceRef
from ..util import normalise_win_path

EVTX_COLS = {"EventRecordId", "TimeCreated", "EventId", "Provider", "Channel", "Payload"}
PECMD_COLS = {"ExecutableName", "RunCount", "LastRun", "FilesLoaded"}
AMCACHE_COLS = {"FullPath", "SHA1", "FileKeyLastWriteTimestamp"}


def _ts(text: str | None) -> datetime | None:
    """'2026-08-13 20:46:46.9564091' (UTC, up to 7 fraction digits) -> aware datetime."""
    t = (text or "").strip()
    if not t:
        return None
    main, _, frac = t.replace("T", " ").rstrip("Z").partition(".")
    try:
        dt = datetime.strptime(main, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    micro = int((frac + "000000")[:6]) if frac.isdigit() else 0
    return dt.replace(microsecond=micro, tzinfo=timezone.utc)


def _int(text) -> int | None:
    try:
        return int(str(text).strip())
    except (TypeError, ValueError):
        return None


def _text(v):
    if isinstance(v, dict):
        return v.get("#text")
    return v


def payload_data(payload: str) -> dict:
    """EvtxECmd Payload JSON -> the same {name: value} dict the .evtx reader builds."""
    try:
        doc = json.loads(payload or "{}")
    except ValueError:
        return {}
    if not isinstance(doc, dict):
        return {}
    ed = doc.get("EventData")
    if isinstance(ed, dict):
        out: dict = {}
        unnamed = []
        data = ed.get("Data")
        for item in data if isinstance(data, list) else ([data] if data is not None else []):
            if isinstance(item, dict) and "@Name" in item:
                out[item["@Name"]] = item.get("#text", "")     # empty <Data Name="x"/>: "" like the raw reader
            else:
                t = _text(item)
                if t not in (None, ""):
                    unnamed.append(str(t))
        for k, v in ed.items():                     # Binary and other siblings of Data
            if k != "Data" and not k.startswith("@"):
                out[k] = _text(v)
        if unnamed:
            out["Data"] = unnamed
        return out
    ud = doc.get("UserData")
    while isinstance(ud, dict) and len([k for k in ud if not k.startswith("@")]) == 1:
        only = next(v for k, v in ud.items() if not k.startswith("@"))
        if not isinstance(only, dict):
            break
        ud = only                                   # <UserData><EventXML>...</EventXML></UserData>
    if isinstance(ud, dict):
        return {k: _text(v) for k, v in ud.items() if not k.startswith("@")}
    return {}


def _csvs(folder: str):
    for base, _dirs, names in os.walk(folder):
        for n in sorted(names):
            if n.lower().endswith(".csv"):
                yield os.path.join(base, n)


def _rel(path: str, folder: str) -> str:
    return "ez-csv\\" + os.path.relpath(path, folder)


def _evtx_rows(ev: Evidence, path: str, rel: str, reader, want, have: set[str]) -> int:
    by_channel: dict[str, LogInventory] = {}
    n = 0
    for row in reader:
        channel = (row.get("Channel") or "").strip()
        if channel.lower() in have:                 # the raw .evtx was read: it wins
            continue
        eid, provider = _int(row.get("EventId")), (row.get("Provider") or "").strip()
        ts = _ts(row.get("TimeCreated"))
        inv = by_channel.get(channel.lower())
        if inv is None:
            inv = by_channel[channel.lower()] = LogInventory(path=rel, channel=channel, records=0, first=None,
                                                            last=None)
        inv.records += 1
        if ts:
            inv.first = ts if inv.first is None or ts < inv.first else inv.first
            inv.last = ts if inv.last is None or ts > inv.last else inv.last
        if eid is None or (want is not None and not want(eid, provider)):
            continue
        # RecordNumber is the record header number, the one pyevtx (the raw reader) reports; EventRecordId is the
        # System/EventRecordID value, which can differ after a log is recreated
        rid = _int(row.get("RecordNumber"))
        if rid is None:
            rid = _int(row.get("EventRecordId"))
        src = os.path.basename((row.get("SourceFile") or "").replace("\\", "/")) or channel
        ev.events.append(EventRecord(channel=channel, provider=provider, event_id=eid, ts=ts,
                                     computer=row.get("Computer") or None, record_id=rid,
                                     data=payload_data(row.get("Payload")),
                                     source=SourceRef(rel, f"record {rid} of {src} (EventRecordId "
                                                           f"{row.get('EventRecordId') or '?'})")))
        n += 1
    ev.logs.extend(by_channel.values())
    return n


def _pecmd_rows(ev: Evidence, rel: str, reader) -> int:
    have = {os.path.basename(str(p.source.path)).lower() for p in ev.prefetch}
    n = 0
    for row in reader:
        pf = os.path.basename((row.get("SourceFilename") or "").replace("\\", "/")) or None
        exe = (row.get("ExecutableName") or "").strip()
        if not exe or (pf and pf.lower() in have):
            continue
        loaded = [x.strip() for x in (row.get("FilesLoaded") or "").split(",") if x.strip()]
        full = next((normalise_win_path(x) for x in loaded if x.lower().endswith("\\" + exe.lower())), None)
        runs = [t for t in (_ts(row.get("LastRun")), *(_ts(row.get(f"PreviousRun{i}")) for i in range(7))) if t]
        ev.prefetch.append(PrefetchEntry(exe=exe.upper(), path=full, run_count=_int(row.get("RunCount")),
                                         last_runs=sorted(runs, reverse=True)[:8], files_loaded=len(loaded),
                                         source=SourceRef(rel, pf or exe)))
        n += 1
    return n


def _amcache_rows(ev: Evidence, rel: str, reader) -> int:
    have = {(a.path or "").lower() for a in ev.amcache}
    n = 0
    for row in reader:
        path = normalise_win_path((row.get("FullPath") or "").strip())
        if not path or path.lower() in have:
            continue
        have.add(path.lower())
        sha1 = (row.get("SHA1") or "").strip().lower()
        ev.amcache.append(AmcacheEntry(
            path=path, name=row.get("Name") or os.path.basename(path.replace("\\", "/")), original_name=None,
            product=row.get("ProductName") or None, publisher=row.get("Publisher") or None,
            version=row.get("Version") or row.get("BinFileVersion") or None,
            sha1=sha1[4:] if len(sha1) == 44 and sha1.startswith("0000") else (sha1 or None),
            size=_int(row.get("Size")), link_date=row.get("LinkDate") or None,
            last_write=_ts(row.get("FileKeyLastWriteTimestamp")), source=SourceRef(rel, row.get("FullPath") or "")))
        n += 1
    return n


def load_ez_csv(ev: Evidence, folder: str, want=None) -> int:
    """Add EvtxECmd / PECmd / AmcacheParser rows to the evidence. Returns the number of records added."""
    csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))   # Payload cells can be large
    have = {inv.channel.lower() for inv in ev.logs if inv.channel and inv.records}
    total, used = 0, []
    for path in _csvs(folder):
        rel = _rel(path, folder)
        try:
            with open(path, encoding="utf-8-sig", newline="", errors="replace") as fh:
                reader = csv.DictReader(fh)
                cols = set(reader.fieldnames or [])
                if EVTX_COLS <= cols:
                    n = _evtx_rows(ev, path, rel, reader, want, have)
                elif PECMD_COLS <= cols:
                    n = _pecmd_rows(ev, rel, reader)
                elif AMCACHE_COLS <= cols:
                    n = _amcache_rows(ev, rel, reader)
                else:
                    continue
        except (OSError, csv.Error) as exc:
            ev.warnings.append(f"--ez-csv: could not read {rel}: {exc}")
            continue
        used.append(rel)
        total += n
    ev.sources["ez_csv"] = folder if used else None
    if not used:
        ev.warnings.append(f"--ez-csv: no EvtxECmd, PECmd or AmcacheParser CSV found under {folder}")
    return total
