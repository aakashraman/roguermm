"""The generic registry layer reads what every RMM analysis needs, exactly as written in the hive."""

from datetime import datetime, timezone

import pytest

from roguermm.artifacts import registry
from roguermm.loader import load
from roguermm.model import Evidence
from tests.builders import hosts
from tests.conftest import sample


@pytest.fixture
def ev(kape_host):
    evidence, _paths = load(str(kape_host))
    return evidence


def test_host_identity(ev):
    h = ev.host
    assert (h.hostname, h.domain, h.timezone_key, h.control_set) == (
        hosts.HOST, hosts.DOMAIN, "Eastern Standard Time", "ControlSet001")
    assert h.os_product == "Windows 11 Pro"          # build 22631 still says "Windows 10" in ProductName
    assert (h.os_build, h.os_display_version) == ("22631.4890", "23H2")
    assert h.os_install_time == hosts.OS_INSTALL


def test_service_imagepath_is_kept_whole_with_the_exe_split_out(ev):
    sc = next(s for s in ev.services if s.name == hosts.SC_SERVICE)
    assert sc.image_path == hosts.SC_IMAGEPATH                     # the full ScreenConnect query string survives
    assert sc.exe == hosts.SC_EXE
    assert (sc.start, sc.start_label, sc.service_type, sc.account) == (2, "auto", 0x10, "LocalSystem")
    assert sc.last_write == hosts.SC_INSTALL
    assert sc.source.locator == f"ControlSet001\\Services\\{hosts.SC_SERVICE}"
    ad = next(s for s in ev.services if s.name == "AnyDesk")
    assert ad.exe == "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe"
    assert next(s for s in ev.services if s.name == "disk").start_label == "boot"


def test_uninstall_entries_both_views_and_hidden_flag(ev):
    by_name = {u.display_name: u for u in ev.uninstall}
    sc = by_name[hosts.SC_SERVICE]
    assert sc.system_component is True and sc.scope == "HKLM (WOW64)"     # hidden from Programs and Features
    assert (sc.display_version, sc.publisher, sc.install_date) == ("25.2.4.9229", "ScreenConnect Software", "20260304")
    assert by_name["AnyDesk"].system_component is False
    assert by_name["7-Zip 24.08 (x64)"].scope == "HKLM"


def test_run_keys_machine_and_per_user(ev):
    user_run = next(r for r in ev.run_keys if r.scope == f"HKCU\\{hosts.USER}")
    assert (user_run.key, user_run.name, user_run.command) == ("Run", "Support", hosts.RUSTDESK_RUN)
    assert user_run.exe == f"C:\\Users\\{hosts.USER}\\AppData\\Roaming\\rd\\rustdesk.exe"
    assert any(r.scope == "HKLM" and r.name == "SecurityHealth" for r in ev.run_keys)


def test_bam_entries_are_named_by_profile_list(ev):
    runs = {b.path.rsplit("\\", 1)[-1]: b for b in ev.bam}
    assert runs["AnyDesk.exe"].user == hosts.USER and runs["AnyDesk.exe"].last_run == hosts.ANYDESK_RUN
    assert runs["msiexec.exe"].last_run == hosts.MSIEXEC_RUN


def test_users_are_linked_to_their_sid(ev):
    (u,) = ev.users
    assert (u.name, u.sid, u.profile_path) == (hosts.USER, hosts.SID, f"C:\\Users\\{hosts.USER}")


def test_a_dirty_hive_is_reported_not_silently_used(kape_host):
    """Changes still in .LOG1/.LOG2 are invisible: often exactly the RMM installed just before collection."""
    hive = kape_host / "C" / "Windows" / "System32" / "config" / "SYSTEM"
    data = bytearray(hive.read_bytes())
    data[4:8] = (2).to_bytes(4, "little")                # primary sequence number != secondary
    hive.write_bytes(bytes(data))
    evidence, _ = load(str(kape_host))
    assert any("SYSTEM hive" in w and "dirty" in w and "rla.exe" in w for w in evidence.warnings)


def test_an_unreadable_hive_becomes_a_warning(tmp_path):
    bad = tmp_path / "SYSTEM"
    bad.write_bytes(b"not a hive" * 100)
    ev = Evidence(root=str(tmp_path))
    assert registry.parse_system(str(bad), ev, "SYSTEM") == 0
    assert any("cannot be opened" in w for w in ev.warnings)


def test_public_sample_system_hive():
    """regipy's public SYSTEM sample (MIT): hundreds of real services, nothing crashes."""
    ev = Evidence(root=".")
    n = registry.parse_system(str(sample("SYSTEM")), ev, "SYSTEM")
    assert n > 300 and ev.host.hostname
    assert all(s.source.locator.startswith(ev.host.control_set) for s in ev.services)
    assert all(isinstance(s.last_write, datetime) and s.last_write.tzinfo is timezone.utc for s in ev.services
               if s.last_write)


def test_public_sample_software_hive():
    ev = Evidence(root=".")
    registry.parse_software(str(sample("SOFTWARE")), ev, "SOFTWARE")
    assert ev.host.os_product and ev.uninstall and ev.sid_profiles


def test_regipy_resident_value_fix_changes_speed_not_values(kape_host):
    """regipy 6.5 read the rest of the hive for every value of 4 bytes or less (122 s vs 0.6 s on a real
    collection, identical output). The fix must return exactly what regipy's own decoding returns."""
    from regipy.registry import NKRecord, RegistryHive

    def dump(path):
        hive = RegistryHive(str(path))
        out = {}
        for sk in hive.recurse_subkeys(as_json=False):
            for v in sk.values or []:
                out[(sk.path, v.name)] = (v.value_type, v.value)
        return out

    system = kape_host / "C" / "Windows" / "System32" / "config" / "SYSTEM"
    fixed = dump(system)
    NKRecord.read_value = staticmethod(registry._regipy_read_value)
    try:
        original = dump(system)
    finally:
        NKRecord.read_value = staticmethod(registry._read_value_resident_aware)
    assert fixed == original and any(t == "REG_DWORD" for t, _v in fixed.values())
