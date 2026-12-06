"""Generic log miner: the "Standard" depth for tools without a dedicated parser.

For every log or config file LOLRMM (or the knowledge base) lists for a detected tool, find it in the evidence,
read it (UTF-16 or UTF-8, tail only for big files) and keep the lines an analyst would read first: connections,
sessions, logons, authentication, transfers, with any IP address, e-mail or ID on them. Indicators found this way
(IPs, e-mails) become pivots. Dedicated parsers (phase 2+) replace this with exact session records.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field

from ..catalog import glob_regex, path_glob
from ..model import Evidence, SourceRef
from .detect import RmmInstance

MAX_FILES_PER_TOOL = 12
MAX_BYTES = 4 * 1024 * 1024               # read at most the last 4 MB of a log
MAX_LINES_PER_FILE = 25

KEYWORDS = re.compile(r"incoming|outgoing|connect|session|logon|login|log in|authenticat|passw|token|accept|reject|"
                      r"transfer|upload|download|file ?(sent|received|copy)|remote (id|address|host|ip)|relay|"
                      r"client id|partner|peer|operator|technician|command|execut|install|tenant|account|e-?mail", re.I)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
OWN_ADDRESS = re.compile(r"External address:", re.I)     # AnyDesk ad_svc.trace: the endpoint's own public IP
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
TS = re.compile(r"\d{4}[-/.]\d{2}[-/.]\d{2}[ T]\d{2}:\d{2}(:\d{2})?")


@dataclass
class MinedFile:
    path: str                               # Windows path on the host
    source: SourceRef
    description: str
    size: int | None
    lines: list[tuple[int, str]] = field(default_factory=list)     # (line number, text)
    ips: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    error: str | None = None


_LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


def _public_ip(text: str) -> bool:
    """An address worth pivoting on: not loopback, LAN (RFC 1918 / CGNAT), link-local, multicast or 0.0.0.0."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local
                or any(ip in n for n in _LAN) or str(ip).startswith("255."))


def _decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or (len(data) > 4 and data[1:4:2] == b"\x00\x00"):
        return data.decode("utf-16", errors="ignore")
    return data.decode("utf-8", errors="ignore")


def mine_file(real_path: str, win_path: str, source: SourceRef, description: str) -> MinedFile:
    mf = MinedFile(path=win_path, source=source, description=description, size=None)
    try:
        size = os.path.getsize(real_path)
        mf.size = size
        with open(real_path, "rb") as fh:
            if size > MAX_BYTES:
                fh.seek(size - MAX_BYTES)
            text = _decode(fh.read())
    except OSError as exc:
        mf.error = str(exc)
        return mf
    if "<html" in text[:2000].lower():
        text = re.sub(r"<[^>]+>", " ", text)            # Remote Utilities rut_log_*.html and friends
    ips, emails, scored = set(), set(), []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or len(line) > 2000:
            continue
        found_ips = [i for i in IPV4.findall(line) if _public_ip(i)]
        if OWN_ADDRESS.search(line):          # the host's own public address, not a remote party (lab: AnyDesk)
            found_ips = []
        found_mail = EMAIL.findall(line)
        kw = KEYWORDS.search(line)
        if kw or found_ips or found_mail:
            ips.update(found_ips)
            emails.update(found_mail)
            score = (2 if found_ips or found_mail else 0) + (1 if kw else 0) + (1 if TS.search(line) else 0)
            scored.append((score, n, line[:400]))
    keep = sorted(scored, key=lambda x: (-x[0], x[1]))[:MAX_LINES_PER_FILE]
    mf.lines = sorted((n, line) for _s, n, line in keep)
    mf.ips, mf.emails = sorted(ips), sorted(emails)
    return mf


def mine(ev: Evidence, inst: RmmInstance) -> list[MinedFile]:
    """Find and mine the tool's known log/config files among the indexed evidence files."""
    specs = [(d.get("file", ""), d.get("description", "")) for d in inst.tool.disk]
    if inst.tool.kb_entry:
        specs += [(a["path"], a["what"]) for a in inst.tool.kb_entry.artifacts if a.get("kind") == "file"]
    globs = []
    for raw, desc in specs:
        for part in re.split(r",\s*", raw):
            g = path_glob(part.strip())
            if g and not g.endswith((".exe", ".dll", ".msi")):
                globs.append((g, desc))
    out, seen = [], set()
    for f in ev.files:
        if len(out) >= MAX_FILES_PER_TOOL:
            break
        low = f.path.lower()
        if low.endswith((".exe", ".dll", ".msi", ".scr", ".lnk", ".zip", ".pf")):
            continue
        for g, desc in globs:
            if glob_regex(g).match(low) and low not in seen:
                seen.add(low)
                real = os.path.join(ev.root, f.source.path)
                out.append(mine_file(real, f.path, f.source, desc or "listed by LOLRMM"))
                break
    return out
