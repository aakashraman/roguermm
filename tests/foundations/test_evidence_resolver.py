"""--root can be a mounted image, a KAPE or Velociraptor collection, or loose files; RogueRMM finds the host."""

import os

import pytest

from roguermm.resolver import EvidenceError, resolve
from tests.builders.hive_writer import Key, utc, write_hive
from tests.builders.hosts import build_host


@pytest.mark.parametrize("layout,sysroot_tail", [("kape", "C"), ("image", None), ("velociraptor", "C%3A")])
def test_finds_the_system_root_in_every_collection_layout(tmp_path, layout, sysroot_tail):
    build_host(tmp_path, layout=layout)
    ep = resolve(str(tmp_path))
    assert ep.mode == "windows-tree"
    expected = tmp_path if sysroot_tail is None else next(p for p in tmp_path.rglob(sysroot_tail) if p.is_dir())
    assert os.path.samefile(ep.system_root, expected)
    assert ep.system_hive and ep.software_hive
    assert [u.name for u in ep.users] == ["j.rivera"] and ep.users[0].ntuser
    assert sorted(os.path.basename(p) for p in ep.evtx) == ["Security.evtx", "System.evtx"]


def test_windows_old_and_regback_are_listed_as_skipped_never_used(tmp_path):
    build_host(tmp_path, layout="image")
    old_cfg = tmp_path / "Windows.old" / "Windows" / "System32" / "config"
    write_hive(Key("ROOT", utc("2024-01-01T00:00:00Z")), old_cfg / "SYSTEM", "SYSTEM", utc("2024-01-01T00:00:00Z"))
    regback = tmp_path / "Windows" / "System32" / "config" / "RegBack"
    regback.mkdir()
    (regback / "SYSTEM").write_bytes(b"")
    ep = resolve(str(tmp_path))
    assert os.path.samefile(ep.system_root, tmp_path)
    reasons = " | ".join(why for _p, why in ep.skipped)
    assert "Windows.old" in reasons and "RegBack" in reasons


def test_two_hosts_under_one_root_is_an_error_that_lists_both(tmp_path):
    build_host(tmp_path / "HOST-A", layout="kape")
    build_host(tmp_path / "HOST-B", layout="kape")
    with pytest.raises(EvidenceError) as exc:
        resolve(str(tmp_path))
    assert "HOST-A" in str(exc.value) and "HOST-B" in str(exc.value)


def test_names_are_matched_case_insensitively(tmp_path):
    """A Linux-mounted image or a hand-made copy may have lower-case folder names."""
    cfg = tmp_path / "c" / "windows" / "system32" / "config"
    write_hive(Key("ROOT", utc("2026-01-01T00:00:00Z")), cfg / "system", "SYSTEM", utc("2026-01-01T00:00:00Z"))
    ep = resolve(str(tmp_path))
    assert ep.mode == "windows-tree" and os.path.isfile(ep.system_hive)
    assert ep.system_hive.lower().endswith(os.path.join("config", "system"))


def test_flat_folder_of_loose_files(tmp_path):
    write_hive(Key("ROOT", utc("2026-01-01T00:00:00Z")), tmp_path / "SYSTEM", "SYSTEM", utc("2026-01-01T00:00:00Z"))
    (tmp_path / "bob").mkdir()
    write_hive(Key("ROOT", utc("2026-01-01T00:00:00Z")), tmp_path / "bob" / "NTUSER.DAT", "NTUSER.DAT",
               utc("2026-01-01T00:00:00Z"))
    ep = resolve(str(tmp_path))
    assert ep.mode == "flat" and ep.system_hive and [u.name for u in ep.users] == ["bob"]


def test_no_evidence_is_a_clear_error(tmp_path):
    (tmp_path / "notes.txt").write_text("nothing here")
    with pytest.raises(EvidenceError, match="no Windows evidence"):
        resolve(str(tmp_path))
    with pytest.raises(EvidenceError, match="not a folder"):
        resolve(str(tmp_path / "missing"))


def test_paths_in_the_report_are_relative_to_root(kape_host):
    ep = resolve(str(kape_host))
    assert ep.rel(ep.system_hive) == os.path.join("C", "Windows", "System32", "config", "SYSTEM")
