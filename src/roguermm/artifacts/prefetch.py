"""Windows Prefetch (.pf): which program ran, how often, its last 8 run times, and the files it loaded.

Formats: version 17 (XP), 23 (Vista/7), 26 (8.1), 30/31 (10/11). Windows 10+ files are compressed ("MAM\\x04",
Xpress Huffman); they are decompressed with ntdll's RtlDecompressBufferEx on Windows. Elsewhere compressed files
are skipped with a warning (an uncompressed copy, e.g. from PECmd, still parses).
Layout per libscca's documentation (github.com/libyal/libscca/blob/main/documentation).
"""

from __future__ import annotations

import os
import struct
import sys

from ..model import Evidence, PrefetchEntry, SourceRef
from ..util import filetime_to_dt

COMPRESSION_XPRESS_HUFF = 4


class PrefetchError(ValueError):
    pass


def decompress_mam(data: bytes) -> bytes:
    """Windows 10+ prefetch: 'MAM' + format byte, uncompressed size, Xpress Huffman payload."""
    if sys.platform != "win32":
        raise PrefetchError("compressed (Windows 10+) prefetch needs Windows to decompress")
    import ctypes

    sig, size = struct.unpack_from("<II", data, 0)
    fmt = (sig >> 24) & 0x0F
    payload = data[8:]
    ntdll = ctypes.WinDLL("ntdll")
    ws_size, frag = ctypes.c_ulong(), ctypes.c_ulong()
    ntdll.RtlGetCompressionWorkSpaceSize(ctypes.c_uint16(fmt), ctypes.byref(ws_size), ctypes.byref(frag))
    workspace = ctypes.create_string_buffer(ws_size.value)
    out = ctypes.create_string_buffer(size)
    final = ctypes.c_ulong()
    status = ntdll.RtlDecompressBufferEx(ctypes.c_uint16(fmt), out, ctypes.c_ulong(size), ctypes.c_char_p(payload),
                                         ctypes.c_ulong(len(payload)), ctypes.byref(final), workspace)
    if status != 0:
        raise PrefetchError(f"RtlDecompressBufferEx failed (NTSTATUS 0x{status & 0xFFFFFFFF:08x})")
    return out.raw[: final.value]


def parse_bytes(data: bytes) -> dict:
    if data[:3] == b"MAM":
        data = decompress_mam(data)
    if len(data) < 84 or data[4:8] != b"SCCA":
        raise PrefetchError("not a prefetch file")
    version = struct.unpack_from("<I", data, 0)[0]
    exe = data[16:76].decode("utf-16le", errors="ignore").split("\x00", 1)[0]
    (metrics_off, _metrics_n, _trace_off, _trace_n, names_off, names_size) = struct.unpack_from("<IIIIII", data, 84)
    if version == 17:
        times = [struct.unpack_from("<Q", data, 120)[0]]
        run_count = struct.unpack_from("<I", data, 144)[0]
    elif version == 23:
        times = [struct.unpack_from("<Q", data, 128)[0]]
        run_count = struct.unpack_from("<I", data, 152)[0]
    elif version in (26, 30, 31):
        times = list(struct.unpack_from("<8Q", data, 128))
        # v30 "variant 2" has a 212-byte file information block (metrics start at 0x128): run count moves up 8
        run_count = struct.unpack_from("<I", data, 200 if (version >= 30 and metrics_off == 0x128) else 208)[0]
    else:
        raise PrefetchError(f"unsupported prefetch version {version}")
    names = data[names_off: names_off + names_size].decode("utf-16le", errors="ignore").split("\x00")
    names = [n for n in names if n]
    full = next((n for n in names if n.upper().endswith("\\" + exe.upper())), None)
    return {"version": version, "exe": exe, "path": full, "run_count": run_count,
            "last_runs": sorted((t for t in (filetime_to_dt(x) for x in times if x) if t), reverse=True),
            "files_loaded": len(names)}


def parse_prefetch_dir(folder: str, ev: Evidence, rel_of) -> int:
    n, skipped = 0, []
    for name in sorted(os.listdir(folder)):
        if not name.lower().endswith(".pf"):
            continue
        p = os.path.join(folder, name)
        try:
            with open(p, "rb") as fh:
                info = parse_bytes(fh.read())
        except (OSError, PrefetchError, struct.error) as exc:
            skipped.append(f"{name}: {exc}")
            continue
        ev.prefetch.append(PrefetchEntry(exe=info["exe"], path=info["path"], run_count=info["run_count"],
                                         last_runs=info["last_runs"], files_loaded=info["files_loaded"],
                                         source=SourceRef(rel_of(p))))
        n += 1
    if skipped:
        ev.warnings.append(f"Prefetch: {len(skipped)} file(s) not parsed (first: {skipped[0]})")
    return n
