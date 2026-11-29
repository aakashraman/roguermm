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


def test_event_id_prefilter_reads_both_json_shapes():
    """Classic providers wrap EventID with Qualifiers; the pre-filter must read it (real System log: 45% of
    records, every 7045, were silently skipped before this was fixed)."""
    plain = '{"Event":{"System":{"Provider":{"#attributes":{"Name":"X"}},"EventID":4688,"Version":2}}}'
    nested = ('{"Event":{"System":{"Provider":{"#attributes":{"Name":"Service Control Manager"}},'
              '"EventID":{"#attributes":{"Qualifiers":16384},"#text":7045},"Version":0}}}')
    assert evtx.EID_RE.search(plain).group(1) == "4688"
    assert evtx.EID_RE.search(nested).group(1) == "7045"
    assert evtx.PROVIDER_RE.search(nested).group(1) == "Service Control Manager"


def test_event_id_prefilter_matches_a_full_decode_on_a_real_log():
    import json
    from evtx import PyEvtxParser
    p = str(sample(P4D))
    for rec in PyEvtxParser(p).records_json():
        e = json.loads(rec["data"])["Event"]["System"]["EventID"]
        eid = int(e["#text"] if isinstance(e, dict) else e)
        assert int(evtx.EID_RE.search(rec["data"]).group(1)) == eid
