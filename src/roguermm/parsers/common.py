"""Helpers shared by the tool parsers: evidence files, event text, registry keys, IP / e-mail / time parsing."""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone

from ..artifacts import registry as reg
from ..model import Evidence, FileEntry
from ..util import clean_reg_string

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FREE_MAIL = {"gmail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "proton.me", "protonmail.com",
             "aol.com", "icloud.com", "gmx.com", "gmx.de", "mail.com", "yandex.ru", "yandex.com", "mail.ru",
             "tutanota.com", "zoho.com", "inbox.ru", "qq.com", "163.com", "msn.com"}


def first_time(f: FileEntry) -> datetime | None:
    """Earliest of created / modified: a copied file keeps its modified time but gets a new created time."""
    return min((x for x in (f.created, f.modified) if x), default=None)


def read_text(ev: Evidence, f: FileEntry, limit: int | None = 8 * 1024 * 1024, tail: bool = True) -> str:
    """A text artifact (UTF-16 with BOM or UTF-8). Big files: the last `limit` bytes (logs append at the end)."""
    path = os.path.join(ev.root, f.source.path)
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            if limit and size > limit and tail:
                fh.seek(size - limit)
            data = fh.read(limit) if limit else fh.read()
    except OSError:
        return ""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or (len(data) > 4 and data[1:4:2] == b"\x00\x00"):
        return data.decode("utf-16", errors="ignore").lstrip("﻿")
    return data.decode("utf-8", errors="ignore").lstrip("﻿")


def files(ev: Evidence, pattern: str) -> list[FileEntry]:
    """Evidence files whose Windows path matches a case-insensitive regex."""
    rx = re.compile(pattern, re.I)
    return [f for f in ev.files if rx.search(f.path)]


def event_text(e) -> str:
    parts = []
    for v in e.data.values():
        if isinstance(v, list):
            parts += [str(x) for x in v if x]
        elif isinstance(v, dict):
            parts += [str(x) for x in v.values() if x]
        elif v not in (None, ""):
            parts.append(str(v))
    return "\n".join(parts)


def events(ev: Evidence, provider_regex: str):
    rx = re.compile(provider_regex, re.I)
    return sorted((e for e in ev.events if rx.search(e.provider)), key=lambda x: (x.ts is None, x.ts))


def emails(text: str) -> list[str]:
    return sorted({m.lower() for m in EMAIL_RE.findall(text or "")})


def ips(text: str) -> list[str]:
    out = []
    for m in IPV4_RE.findall(text or ""):
        parts = [int(p) for p in m.split(".")]
        if all(p <= 255 for p in parts) and m not in out and not m.startswith(("0.", "127.", "255.")):
            out.append(m)
    return out


def free_mail(email: str | None) -> bool:
    return bool(email) and email.rsplit("@", 1)[-1].lower() in FREE_MAIL


def utc(year, month, day, hour=0, minute=0, second=0) -> datetime | None:
    try:
        return datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- registry (parsers re-open hives)
_HIVES: dict = {}


def hive_values(ev: Evidence, hive: str, key_path: str) -> dict[str, object] | None:
    """Values of one key in the evidence's SYSTEM or SOFTWARE hive (None if the hive or key is missing).
    Parsers read their vendor keys here; the generic layer only reads what every tool needs."""
    rel = ev.sources.get(hive)
    if not rel:
        return None
    path = os.path.join(ev.root, rel)
    cache_key = (path, os.path.getmtime(path) if os.path.exists(path) else 0)
    h = _HIVES.get(cache_key)
    if h is None:
        from regipy.registry import RegistryHive
        try:
            h = RegistryHive(reg.readable_path(path))
        except Exception:
            return None
        _HIVES.clear()
        _HIVES[cache_key] = h
    k = reg.key(h, "\\" + key_path.strip("\\"))
    if k is None:
        return None
    return {name: (clean_reg_string(v) if isinstance(v, (str, bytes, list)) else v) for name, v in reg.values(k).items()}


def first_value(ev: Evidence, hive: str, paths: list[str]) -> tuple[str, dict] | tuple[None, None]:
    """The first key that exists among alternative paths (64-bit / WOW6432Node views)."""
    for p in paths:
        v = hive_values(ev, hive, p)
        if v is not None:
            return p, v
    return None, None
