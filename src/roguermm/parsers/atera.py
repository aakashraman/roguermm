"""Atera. Sources: docs/RMM-ARTIFACTS.md#atera.

  C:\\Windows\\Temp\\AteraSetupLog.txt        install time, tenant AccountId, tenant e-mail
  HKLM\\SOFTWARE\\ATERA Networks\\AlphaAgent  AccountId, IntegratorLogin (tenant e-mail), AgentId, CompanyId
  ...\\AgentPackageRunCommandInteractive\\log.txt   commands from the Atera console, with output
Atera pushes Splashtop or AnyDesk for the desktop session: their parsers / the daisy-chain hunt cover that part.
"""

from __future__ import annotations

import re

from . import Command, Controller, ToolDetail
from .common import emails, files, first_time, first_value, read_text

ACCOUNT_RE = re.compile(r"AccountId\W{1,4}([A-Za-z0-9-]{6,})", re.I)
MAX_LOG = 16 * 1024


def parse(ev, inst) -> ToolDetail:
    d = ToolDetail()
    tenants: dict[str, Controller] = {}

    def tenant(account, email, source):
        key = (account or email or "").lower()
        if not key:
            return
        c = tenants.get(key)
        if c is None:
            c = tenants[key] = Controller(kind="tenant", value=account or email, extra={}, source=source)
        if email:
            c.extra["email"] = email
        if account:
            c.extra["account_id"] = account

    for f in files(ev, r"\\windows\\temp\\aterasetuplog\.txt$"):
        text = read_text(ev, f)
        m = ACCOUNT_RE.search(text)
        mails = emails(text)
        tenant(m.group(1) if m else None, mails[0] if mails else None, f.source)
        d.settings["setup_log"] = f.path
    path, vals = first_value(ev, "SOFTWARE", ["ATERA Networks\\AlphaAgent", "Wow6432Node\\ATERA Networks\\AlphaAgent"])
    if vals:
        get = {k.lower(): v for k, v in vals.items()}
        tenant(str(get.get("accountid") or "") or None, str(get.get("integratorlogin") or "") or None, None)
        for k in ("agentid", "companyid"):
            if get.get(k):
                d.settings[k] = str(get[k])
    d.controllers.extend(tenants.values())
    for c in d.controllers:
        if c.extra.get("email"):
            d.controllers.append(Controller(kind="account", value=c.extra["email"],
                                            extra={"what": "Atera tenant e-mail"}, source=c.source))
            break
    for f in files(ev, r"\\agentpackageruncommandinteractive\\log\.txt$"):
        text = read_text(ev, f, MAX_LOG).strip()
        if text:
            d.commands.append(Command(ts=first_time(f), text=text, via="Atera interactive console log",
                                      source=f.source))
    return d
