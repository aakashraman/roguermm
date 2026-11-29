"""Write REAL Windows artifacts for tests: registry hives (regf) and empty event logs (evtx).

Copied from USBHawk (tests/hunt_usb_tamper/wiped_host_builder.py, same author, MIT): a small, deterministic regf
writer (one tree of keys and values, 4 KB hive bins, 'lh' subkey lists, one shared security descriptor, ASCII
names, no big-data cells). Scenario hosts are built on top of it in tests/builders/hosts.py.
"""
from __future__ import annotations

import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------- value types
REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11
DEVPROP_FILETIME, DEVPROP_STRING = 0xFFFF0010, 0xFFFF0012       # device property values under Properties\{...}

_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def utc(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def filetime(dt: datetime) -> int:
    d = dt - _EPOCH
    return (d.days * 86400 + d.seconds) * 10**7 + d.microseconds * 10


def _sz(text: str) -> bytes:
    return (text + "\0").encode("utf-16-le")


class Key:
    """A registry key: name, last-write time, values (name, type, raw bytes) and subkeys."""

    def __init__(self, name: str, last_write: datetime):
        self.name, self.last_write = name, last_write
        self.values: list[tuple[str, int, bytes]] = []
        self.subkeys: dict[str, Key] = {}

    def key(self, path: str, last_write: datetime | None = None) -> "Key":
        """Get or create a descendant; new keys get `last_write` (default: this key's)."""
        k = self
        for part in path.split("\\"):
            if part.upper() not in k.subkeys:
                k.subkeys[part.upper()] = Key(part, last_write or k.last_write)
            k = k.subkeys[part.upper()]
        if last_write:
            k.last_write = last_write
        return k

    def sz(self, name, text, expand=False):
        self.values.append((name, REG_EXPAND_SZ if expand else REG_SZ, _sz(text)))
        return self

    def dword(self, name, n):
        self.values.append((name, REG_DWORD, struct.pack("<I", n)))
        return self

    def qword(self, name, n):
        self.values.append((name, REG_QWORD, struct.pack("<Q", n)))
        return self

    def binary(self, name, data: bytes):
        self.values.append((name, REG_BINARY, data))
        return self

    def multi_sz(self, name, items):
        self.values.append((name, REG_MULTI_SZ, b"".join(_sz(x) for x in items) + b"\0\0"))
        return self

    def prop_time(self, dt: datetime):
        self.values.append(("", DEVPROP_FILETIME, struct.pack("<Q", filetime(dt))))
        return self

    def prop_string(self, text):
        self.values.append(("", DEVPROP_STRING, _sz(text)))
        return self


# --------------------------------------------------------------------------- regf writer
_BIN = 4096


class _Cells:
    """Hive-bin storage: allocated cells (negative size), never crossing a 4 KB bin boundary."""

    def __init__(self, stamp: int):
        self.buf = bytearray()
        self.bin_end = 0
        self.stamp = stamp

    def alloc(self, payload: bytes) -> int:
        size = (4 + len(payload) + 7) & ~7
        if self.bin_end - len(self.buf) < size:
            self._new_bin(size)
        off = len(self.buf)
        self.buf += struct.pack("<i", -size) + payload + bytes(size - 4 - len(payload))
        return off

    def patch(self, off: int, fmt: str, rel: int, *vals):
        struct.pack_into(fmt, self.buf, off + 4 + rel, *vals)

    def _close_bin(self):
        rest = self.bin_end - len(self.buf)
        if rest:
            self.buf += struct.pack("<i", rest) + bytes(rest - 4)     # free cell up to the bin's end

    def _new_bin(self, need: int):
        if self.buf:
            self._close_bin()
        start = len(self.buf)
        size = max(_BIN, -(-(need + 32) // _BIN) * _BIN)
        self.buf += b"hbin" + struct.pack("<IIIIQI", start, size, 0, 0, self.stamp if not start else 0, 0)
        self.bin_end = start + size

    def finish(self) -> bytes:
        self._close_bin()
        return bytes(self.buf)


def _sid(text: str) -> bytes:
    parts = [int(x) for x in text.split("-")[2:]]
    return struct.pack("<BB", 1, len(parts) - 1) + parts[0].to_bytes(6, "big") + b"".join(
        struct.pack("<I", p) for p in parts[1:])


def _security_descriptor() -> bytes:
    """Self-relative SD: owner Administrators, group SYSTEM, DACL granting Everyone full control (inherited)."""
    owner, group, everyone = _sid("S-1-5-32-544"), _sid("S-1-5-18"), _sid("S-1-1-0")
    ace = struct.pack("<BBHI", 0, 0x02, 8 + len(everyone), 0x000F003F) + everyone
    acl = struct.pack("<BBHHH", 2, 0, 8 + len(ace), 1, 0) + ace
    o = 20
    g = o + len(owner)
    d = g + len(group)
    return struct.pack("<BBHIIII", 1, 0, 0x8004, o, g, 0, d) + owner + group + acl


def _lh_hash(name: str) -> int:
    h = 0
    for ch in name.upper():
        h = (h * 37 + ord(ch)) & 0xFFFFFFFF
    return h


def write_hive(root: Key, path: Path, file_name: str, stamp: datetime) -> None:
    ts = filetime(stamp)
    cells = _Cells(ts)
    keys = [0]

    def nk(key: Key, parent: int, is_root: bool) -> int:
        keys[0] += 1
        name = key.name.encode("ascii")
        off = cells.alloc(b"nk" + bytes(74) + name)
        if is_root:
            sk_holder.append(cells.alloc(b"sk" + bytes(18) + sd))
        # values: data cells (data > 4 bytes) -> vk cells -> value list
        vks = []
        for vname, vtype, data in key.values:
            assert len(data) <= 16344, "big-data values are not supported by this writer"
            if len(data) <= 4:
                size, doff = len(data) | 0x80000000, int.from_bytes(data.ljust(4, b"\0"), "little")
            else:
                size, doff = len(data), cells.alloc(data)
            n = vname.encode("ascii")
            vks.append(cells.alloc(b"vk" + struct.pack("<HIIIHH", len(n), size, doff, vtype, 1 if n else 0, 0) + n))
        vlist = cells.alloc(b"".join(struct.pack("<I", v) for v in vks)) if vks else 0xFFFFFFFF
        subs = sorted(key.subkeys.values(), key=lambda k: k.name.upper())
        children = [(nk(s, off, False), _lh_hash(s.name)) for s in subs]
        slist = (cells.alloc(b"lh" + struct.pack("<H", len(children)) +
                             b"".join(struct.pack("<II", o, h) for o, h in children)) if children else 0xFFFFFFFF)
        flags = 0x2C if is_root else 0x20               # KEY_HIVE_ENTRY | KEY_NO_DELETE | KEY_COMP_NAME
        cells.patch(off, "<2sHQ4sIIIIIIIIIIIIIIHH", 0, b"nk", flags, filetime(key.last_write), bytes(4),
                    parent, len(children), 0, slist, 0xFFFFFFFF, len(vks), vlist, sk_holder[0], 0xFFFFFFFF,
                    max((len(s.name) * 2 for s in subs), default=0), 0,
                    max((len(v[0]) * 2 for v in key.values), default=0),
                    max((len(v[2]) for v in key.values), default=0), 0, len(name), 0)
        return off

    sd = _security_descriptor()
    sk_holder: list[int] = []
    root_off = nk(root, 0, True)
    sk = sk_holder[0]
    cells.patch(sk, "<2sHIIII", 0, b"sk", 0, sk, sk, keys[0], len(sd))
    body = cells.finish()

    head = bytearray(4096)
    struct.pack_into("<4sIIQIIIIIII", head, 0, b"regf", 1, 1, ts, 1, 5, 0, 1, root_off, len(body), 1)
    head[48:48 + 64] = file_name[-31:].encode("utf-16-le").ljust(64, b"\0")
    check = 0
    for (dw,) in struct.iter_unpack("<I", bytes(head[:508])):
        check ^= dw
    check = 1 if check == 0 else 0xFFFFFFFE if check == 0xFFFFFFFF else check
    struct.pack_into("<I", head, 508, check)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(head) + body)


def write_empty_evtx(path: Path) -> None:
    """An event log file with a valid header and no records (what a wiped log looks like to a parser)."""
    head = bytearray(4096)
    struct.pack_into("<8sQQQIHHHH", head, 0, b"ElfFile\0", 0, 0, 1, 128, 1, 3, 4096, 0)
    struct.pack_into("<I", head, 120, 0)                                  # flags: clean
    struct.pack_into("<I", head, 124, zlib.crc32(bytes(head[:120])))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(head))


