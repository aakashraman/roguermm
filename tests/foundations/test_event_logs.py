"""Event logs: inventoried for coverage, wanted records normalized, damage never kills the run."""

from roguermm.artifacts import evtx
from roguermm.loader import coverage, load
from tests.builders.hive_writer import write_empty_evtx
from tests.conftest import sample

P4D = "Microsoft-Windows-Partition%4Diagnostic.evtx"


def test_inventory_of_a_real_log():
    inv, recs = evtx.scan(str(sample(P4D)), P4D)
    assert inv.channel == "Microsoft-Windows-Partition/Diagnostic"
    assert inv.records > 0 and inv.first <= inv.last and not inv.error
    assert recs == []                                          # nothing wanted, nothing decoded


def test_wanted_records_are_normalized():
    inv, recs = evtx.scan(str(sample(P4D)), P4D, want=lambda eid, prov: eid == 1006)
    assert recs and len(recs) <= inv.records
    r = recs[0]
    assert r.event_id == 1006 and r.provider == "Microsoft-Windows-Partition"
    assert r.channel == "Microsoft-Windows-Partition/Diagnostic"
    assert r.ts is not None and r.ts.tzinfo is not None and r.record_id is not None
    assert "DiskNumber" in r.data                              # EventData flattened to name -> value
    assert r.source.path == P4D and r.source.locator == f"record {r.record_id}"


def test_provider_filter_is_applied_before_decoding():
    _inv, recs = evtx.scan(str(sample(P4D)), P4D, want=lambda eid, prov: prov == "ScreenConnect")
    assert recs == []


def test_not_an_evtx_file_is_an_inventory_error_not_a_crash(tmp_path):
    bad = tmp_path / "Application.evtx"
    bad.write_bytes(b"garbage" * 1000)
    inv, recs = evtx.scan(str(bad), "Application.evtx")
    assert inv.error and recs == [] and inv.channel == "Application"


def test_empty_log_is_reported_as_empty(tmp_path):
    p = tmp_path / "Security.evtx"
    write_empty_evtx(p)
    inv, _ = evtx.scan(str(p), "Security.evtx")
    assert inv.records == 0 and not inv.error and inv.channel == "Security"


def test_channel_from_file_name():
    assert evtx.channel_from_filename("x/Microsoft-Windows-PowerShell%4Operational.evtx") == \
        "Microsoft-Windows-PowerShell/Operational"


def test_coverage_states_missing_and_empty_logs(kape_host):
    """Silence must never read as 'nothing happened': every key log gets a status."""
    ev, _ = load(str(kape_host))
    rows = {r["log"]: r for r in coverage(ev)}
    assert rows["Security"]["status"] == "empty" and rows["System"]["status"] == "empty"
    assert rows["Application"]["status"] == "missing"
    assert rows["Microsoft-Windows-Sysmon/Operational"]["status"] == "missing"
    assert all(r["used_for"] for r in rows.values())
