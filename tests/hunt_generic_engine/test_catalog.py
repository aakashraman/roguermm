"""The merged tool catalog: LOLRMM + overrides + knowledge base, and the false-positive guards."""

import pytest

from roguermm import attack, catalog
from roguermm.catalog import glob_regex, path_glob


def tool(tid):
    return next(t for t in catalog.tools() if t.id == tid)


def test_catalog_loads_every_lolrmm_tool_minus_exclusions():
    ts = catalog.tools()
    assert len(ts) >= 350 and catalog.snapshot_info()["count"] >= 350
    assert not any(t.id.startswith("mstsc_exe") for t in ts)          # built-in RDP client excluded, with a reason
    assert catalog.validate() == []                                     # every capability technique is current


def test_curated_entry_merges_with_its_lolrmm_entry():
    sc = tool("screenconnect")
    assert sc.sources == ["lolrmm", "kb"] and sc.depth == "full" and sc.kb_entry is not None
    assert sc.match_exe("invitation_cp.ClientSetup.msi") == "strong"     # renamed lure installers keep the suffix
    assert sc.match_service("ScreenConnect Client (0123456789abcdef)").group(1) == "0123456789abcdef"


@pytest.mark.parametrize("name", ["svchost.exe", "setup.exe", "agent.exe", "msiexec.exe", "dwm.exe"])
def test_generic_and_windows_names_never_identify_a_tool_alone(name):
    assert not any(t.match_exe(name) == "strong" for t in catalog.tools()), name


def test_overrides_remove_misattributed_names():
    atera = tool("atera")
    assert atera.match_exe("syncrosetup.exe") is None and "winring0_1_2_0" not in atera.service_exact


@pytest.mark.parametrize("path", [
    "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\explorer.exe", "C:\\Windows\\System32\\mstsc.exe",
    "C:\\Windows\\SysWOW64\\msiexec.exe", "C:\\Program Files\\Common Files\\microsoft shared\\ClickToRun\\x.exe",
    "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\mscorsvw.exe", "C:\\Windows\\System32\\drivers\\disk.sys",
    "C:\\Program Files\\WindowsApps\\Microsoft.WindowsTerminal\\wt.exe", "C:\\Users\\bob\\AppData\\Local\\Temp\\x.tmp",
])
def test_no_tool_claims_ordinary_windows_paths(path):
    """Lab-found: LOLRMM's 'C:\\Windows\\<random>.exe' (Rodex RMM) matched every service via fnmatch."""
    claimed = [t.id for t in catalog.tools() if t.match_path(path)]
    assert claimed == [], f"{path} claimed by {claimed}"


def test_path_globs_are_rejected_when_not_vendor_specific():
    assert path_glob("C:\\Windows\\<random>.exe") is None
    assert path_glob("%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\*") is None
    assert path_glob("C:\\Program Files (x86)\\AnyDesk\\*") == "c:\\program files (x86)\\anydesk\\*"


def test_glob_star_stays_inside_one_folder():
    rx = glob_regex("c:\\windows\\*.exe")
    assert rx.match("c:\\windows\\notepad.exe") and not rx.match("c:\\windows\\system32\\svchost.exe")
    lead = glob_regex("*\\appdata\\local\\megasync\\*")
    assert lead.match("c:\\users\\bob\\appdata\\local\\megasync\\megasync.exe")
    folder = glob_regex("c:\\program files\\teamviewer\\")
    assert folder.match("c:\\program files\\teamviewer\\teamviewer_service.exe")
    assert not folder.match("c:\\program files\\teamviewerx\\a.exe")


def test_every_tool_has_remote_access_as_a_baseline_capability():
    for t in catalog.tools():
        assert any(c["technique"].startswith("T1219") for c in t.capability_techniques), t.id
        assert attack.validate(c["technique"] for c in t.capability_techniques) == []
