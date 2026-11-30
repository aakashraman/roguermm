"""ConnectWise ScreenConnect (formerly ConnectWise Control), client side. Sources: docs/RMM-ARTIFACTS.md#screenconnect.

What it extracts, and from where:
  controller   service ImagePath / 7045 ImagePath / system.config: h= relay, p= port, e= Access|Support, s= session,
               k= server key, c= Company/Site/... ; cloud (instance-xxxxxx-relay.screenconnect.com) vs self-hosted
  settings     app.config hiding flags; user.config HostToAddressMap (relay IP) and SendFilesDirectory
  commands     C:\\Windows\\(System)Temp\\ScreenConnect\\<ver>\\*run.cmd|*.ps1 (the text) and Application event
               "Executed command of length: N" (the length only)
  sessions     Application events "<operator> Connected" / "<operator> Disconnected"
  transfers    Application event "Transferred files with action '<Run|RunElevated|Transfer|...>'", files in
               Documents\\ConnectWiseControl\\Files and the ScreenConnect Temp folders
  persistence  SafeBoot\\Network\\ScreenConnect Client (<id>), LSA package, credential provider
The event provider name and IDs changed across versions (older clients log everything as ID 0), so events are
matched on the provider prefix "ScreenConnect" and on the message text, never on the ID alone.
"""

from __future__ import annotations

import os
import re
from urllib.parse import parse_qs, unquote

from ..model import Evidence
from ..util import normalise_win_path, to_utc
from . import Command, Controller, Session, ToolDetail, Transfer

QUERY_RE = re.compile(r"\?([^\"\s]*(?:&[^\"\s]*)*)")
CLOUD_RE = re.compile(r"^(instance-[a-z0-9]+-relay|server-nix[0-9a-f]+-relay)\.screenconnect\.com$", re.I)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
SETTING_RE = re.compile(r'<setting\s+name="([^"]+)"[^>]*>\s*<value>(.*?)</value>', re.I | re.S)
HOSTMAP_RE = re.compile(r"([A-Za-z0-9.-]+)=(\d{1,3}(?:\.\d{1,3}){3})(?:-(\d+))?")
SCRIPT_RE = re.compile(r"\\windows\\(?:system)?temp\\screenconnect\\([0-9.]+)\\(?:.*\\)?[^\\]*\.(cmd|ps1|bat|vbs)$", re.I)
TEMP_DIR_RE = re.compile(r"\\windows\\(?:system)?temp\\screenconnect\\([0-9.]+)\\", re.I)
FILES_DIR_RE = re.compile(r"\\documents\\connectwisecontrol\\(files|temp)\\", re.I)
CONNECT_RE = re.compile(r"^(?P<op>.+?)\s+(?P<what>Connected|Disconnected)\b", re.I | re.M)
EXEC_RE = re.compile(r"Executed command of length:\s*(\d+)", re.I)
XFER_RE = re.compile(r"Transferred files with action '([^']+)':\s*(.*)", re.I | re.S)
VERSION_RE = re.compile(r"Version:\s*([0-9.]+)", re.I)
HIDE_FLAGS = ("AccessShowSystemTrayIcon", "AccessShowBalloonOnConnect", "AccessShowUnderControlBanner",
              "SupportShowSystemTrayIcon", "SupportShowBalloonOnConnect", "SupportShowUnderControlBanner")
CRED_PROVIDER_CLSID = "{6ff59a85-bc37-4cd4-c175-070cc4814204}"
MAX_SCRIPT = 4096


def parse_query(text: str | None) -> dict[str, list[str]] | None:
    """'"...ClientService.exe" "?e=Access&y=Guest&h=relay&p=443&c=A&c=B"' -> {'e': ['Access'], ..., 'c': ['A', 'B']}"""
    if not text:
        return None
    m = QUERY_RE.search(text)
    if not m:
        return None
    q = parse_qs(m.group(1), keep_blank_values=True)
    return q if "h" in q else None


def hosting(host: str, port: int | None) -> str:
    return "cloud" if CLOUD_RE.match(host or "") or (host or "").lower().endswith(".screenconnect.com") \
        else "self-hosted"


def controller_from_query(q: dict, source) -> Controller:
    host = (q.get("h") or [""])[0].strip().lower()
    port = q.get("p", [None])[0]
    port = int(port) if port and port.isdigit() else None
    company = [unquote(c) for c in q.get("c", [])]
    extra = {
        "session_type": (q.get("e") or [None])[0],             # Access = persistent unattended, Support = ad hoc
        "role": (q.get("y") or [None])[0],                     # Guest on endpoints
        "session_guid": (q.get("s") or [None])[0],
        "server_key_prefix": ((q.get("k") or [""])[0][:24] or None),
        "company": company[0] if company and company[0] else None,
        "custom_properties": [c for c in company if c],
        "bare_ip": bool(IP_RE.match(host)),
    }
    return Controller(kind="relay", value=host, port=port, hosting=hosting(host, port), extra=extra, source=source)


def _read(ev: Evidence, rel: str, limit: int | None = None) -> str | None:
    try:
        with open(os.path.join(ev.root, rel), "rb") as fh:
            data = fh.read(limit) if limit else fh.read()
    except OSError:
        return None
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="ignore")
    return data.decode("utf-8", errors="ignore").lstrip("\ufeff")


def _first(f):
    """Earliest of created / modified: a copied file keeps its modified time but gets a new created time."""
    return min((x for x in (f.created, f.modified) if x), default=None)


def _settings(text: str) -> dict[str, str]:
    return {name: re.sub(r"\s+", " ", val).strip() for name, val in SETTING_RE.findall(text or "")}


def _event_text(e) -> str:
    parts = []
    for v in e.data.values():
        if isinstance(v, list):
            parts += [str(x) for x in v if x]
        elif isinstance(v, dict):
            parts += [str(x) for x in v.values() if x]
        elif v:
            parts.append(str(v))
    return "\n".join(parts)


def _iid(text: str | None) -> str | None:
    m = re.search(r"\(([0-9a-f]{16})\)", text or "", re.I)
    return m.group(1).lower() if m else None


def parse(ev: Evidence, inst) -> ToolDetail:
    d = ToolDetail()
    iid = (inst.instance_id or "").lower() or None

    # ------------------------------------------------------------------ controller (ImagePath, 7045, system.config)
    seen: dict = {}

    def add_controller(text, source):
        """One controller per relay:port. Sources describe the same relay with different detail (system.config has
        no e= or c=): fill the gaps instead of adding a second controller."""
        q = parse_query(text)
        if not q:
            return
        c = controller_from_query(q, source)
        key = (c.value, c.port or 443)
        old = seen.get(key)
        if old is None:
            seen[key] = c
            d.controllers.append(c)
            return
        for k, v in c.extra.items():
            if v and not old.extra.get(k):
                old.extra[k] = v
        old.extra.setdefault("also_in", []).append(str(source))

    for s in inst.services:
        add_controller(s.image_path, s.source)
    for h in inst.by_kind("service_install"):
        image = h.record.data.get("ImagePath") or h.record.data.get("ServiceFileName")
        add_controller(image, h.source)
    installs = inst.by_kind("service_install")
    if len(installs) >= 2:
        d.notes.append(f"{len(installs)} service installs (7045/4697): a Support session turned into a permanent "
                       "Access client, or the client was reinstalled.")

    # ------------------------------------------------------------------ files: configs, scripts, pushed files
    install_dirs = {os.path.dirname(normalise_win_path(s.exe) or "").lower() for s in inst.services if s.exe}
    for f in ev.files:
        low = f.path.lower()
        name = low.rsplit("\\", 1)[-1]
        in_instance = (iid and f"({iid})" in low) or any(low.startswith(dr + "\\") for dr in install_dirs if dr)
        if name == "system.config" and in_instance:
            text = (_read(ev, f.source.path, 256 * 1024) or "").replace("&amp;", "&")
            # format not fully documented: take the setting if present, else any ?h=... query in the file
            st = {k.lower(): v for k, v in _settings(text).items()}
            add_controller(st.get("clientlaunchparametersconstraint") or text, f.source)
        elif name == "app.config" and in_instance:
            st = _settings(_read(ev, f.source.path, 256 * 1024))
            for flag in HIDE_FLAGS:
                if st.get(flag, "").lower() == "false":
                    d.settings[flag] = "false"
        elif name == "user.config" and ("screenconnect client (" in low) and (not iid or f"({iid})" in low):
            st = _settings(_read(ev, f.source.path, 256 * 1024))
            if st.get("HostToAddressMap"):
                d.settings["HostToAddressMap"] = st["HostToAddressMap"][:300]
                for host, ip, stamp in HOSTMAP_RE.findall(st["HostToAddressMap"]):
                    d.controllers.append(Controller(kind="relay-ip", value=ip, hosting=None,
                                                    extra={"host": host, "stamp": stamp or None}, source=f.source))
            if st.get("SendFilesDirectory"):
                d.settings["SendFilesDirectory"] = st["SendFilesDirectory"][:300]
        m = SCRIPT_RE.search(low)
        if m:
            text = (_read(ev, f.source.path, MAX_SCRIPT) or "").strip()
            d.commands.append(Command(ts=_first(f), text=text or None, via="run script",
                                      source=f.source))
            if m.group(1) not in d.versions:
                d.versions.append(m.group(1))
            continue
        tm = TEMP_DIR_RE.search(low)
        if tm and not low.endswith((".cmd", ".ps1", ".bat", ".vbs")):
            d.transfers.append(Transfer(ts=_first(f), action="dropped in ScreenConnect Temp",
                                        files=[f.path], direction="to_endpoint", source=f.source))
            if tm.group(1) not in d.versions:
                d.versions.append(tm.group(1))
        elif FILES_DIR_RE.search(low):
            d.transfers.append(Transfer(ts=_first(f), action="pushed by operator",
                                        files=[f.path], direction="to_endpoint", source=f.source))

    # ------------------------------------------------------------------ Application log (ScreenConnect provider)
    open_sessions: dict[str, Session] = {}
    for e in sorted((e for e in ev.events if e.provider.lower().startswith("screenconnect")),
                    key=lambda x: (x.ts is None, x.ts)):
        e_iid = _iid(e.provider)
        if iid and e_iid and e_iid != iid:
            continue
        text = _event_text(e)
        v = VERSION_RE.search(text)
        if v and v.group(1) not in d.versions:
            d.versions.append(v.group(1))
        x = XFER_RE.search(text)
        if x:
            files = [ln.strip() for ln in re.split(r"[\r\n]+", x.group(2)) if ln.strip()
                     and not ln.strip().lower().startswith(("version:", "executable path:"))]
            d.transfers.append(Transfer(ts=e.ts, action=x.group(1), files=files, direction="to_endpoint",
                                        source=e.source))
            continue
        c = EXEC_RE.search(text)
        if c:
            d.commands.append(Command(ts=e.ts, text=None, via=f"event {e.event_id}", length=int(c.group(1)),
                                      source=e.source))
            continue
        s = CONNECT_RE.search(text)
        if s:
            op = s.group("op").strip()
            if s.group("what").lower() == "connected":
                open_sessions[op] = Session(start=e.ts, end=None, operator=op, source=e.source)
                d.sessions.append(open_sessions[op])
            elif op in open_sessions:
                open_sessions.pop(op).end = e.ts
            else:
                d.sessions.append(Session(start=None, end=e.ts, operator=op, source=e.source))

    # ------------------------------------------------------------------ extra persistence
    names = {s.name.lower() for s in inst.services} | ({f"screenconnect client ({iid})"} if iid else set())
    for mode, svc, src in ev.safeboot:
        if svc.lower() in names:
            d.persistence.append((f"SafeBoot\\{mode}\\{svc}: keeps running in Safe Mode"
                                  + (" with Networking" if mode == "Network" else ""), src))
    for pkg, src in ev.lsa_packages:
        if "screenconnect" in pkg.lower():
            d.persistence.append((f"LSA package {pkg}: loaded into lsass at boot", src))
    for clsid, name, src in ev.credential_providers:
        if clsid.lower() == CRED_PROVIDER_CLSID or "screenconnect" in name.lower():
            odd = "" if "screenconnect" in name.lower() else " (renamed: not the default ScreenConnect name)"
            d.persistence.append((f"credential provider {clsid} '{name}'{odd}", src))
    d.commands.sort(key=lambda c: (c.ts is None, c.ts))
    d.transfers.sort(key=lambda t: (t.ts is None, t.ts))
    return d


__all__ = ["parse", "parse_query", "controller_from_query", "hosting", "to_utc"]
