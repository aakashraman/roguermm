"""Amcache.hve: Root\\InventoryApplicationFile (Windows 10 / 11).

Each subkey is a program file Windows inventoried. For RMM hunting it gives three things other artifacts lack:
the SHA-1 (fleet pivot), the OriginalFileName from the PE version info (a renamed AnyDesk.exe still says
AnyDesk.exe here) and the path of portable tools that never installed a service.
"""

from __future__ import annotations

from ..model import AmcacheEntry, Evidence, SourceRef
from ..util import as_int, clean_reg_string
from . import registry as reg

BASE = "\\Root\\InventoryApplicationFile"


def parse_amcache(path: str, ev: Evidence, rel: str) -> int:
    hive = reg.open_hive(path, "Amcache.hve", ev)
    if hive is None:
        return 0
    n = 0
    for sk in reg.subkeys(hive, BASE):
        v = reg.values(sk)
        p = clean_reg_string(reg.ci_get(v, "LowerCaseLongPath"))
        if not p:
            continue
        file_id = clean_reg_string(reg.ci_get(v, "FileId"))
        sha1 = file_id[4:].lower() if file_id and len(file_id) == 44 and file_id.startswith("0000") else None
        ev.amcache.append(AmcacheEntry(
            path=p, name=clean_reg_string(reg.ci_get(v, "Name")),
            original_name=clean_reg_string(reg.ci_get(v, "OriginalFileName")),
            product=clean_reg_string(reg.ci_get(v, "ProductName")),
            publisher=clean_reg_string(reg.ci_get(v, "Publisher")),
            version=clean_reg_string(reg.ci_get(v, "Version")),
            sha1=sha1, size=as_int(reg.ci_get(v, "Size")),
            link_date=clean_reg_string(reg.ci_get(v, "LinkDate")),
            last_write=reg.last_write(sk),
            source=SourceRef(rel, f"Root\\InventoryApplicationFile\\{sk.name}"),
        ))
        n += 1
    return n
