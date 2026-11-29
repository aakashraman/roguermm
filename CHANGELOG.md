# Changelog

## 0.2.0.dev0 (unreleased): phase 1, the generic engine

- **Catalog:** the LOLRMM snapshot (358 tools, Apache-2.0, `scripts/update_catalog.py`) is merged with the
  curated knowledge base and `catalog/overrides.yml`.
  - The overrides cover mis-attributed names, generic and Windows-native file names, and excluded built-ins.
  - `roguermm catalog info|search|update`.
- **New artifacts:** Amcache (SHA-1, OriginalFileName), Prefetch (v17 to v31, Windows 10+ decompression on
  Windows), scheduled tasks, and a bounded file index of program and user folders (with Zone.Identifier).
  More events are read: 7045, 4697, 4688, 4624, 4720/4732, 1102/104, MSI, PowerShell, Sysmon 1/3/11/22,
  Defender, TaskScheduler and vendor providers.
- **Detection:** every artifact is matched against every tool.
  - Strong and weak evidence: a generic name alone never makes a tool.
  - Instances are keyed by instance ID (ScreenConnect thumbprint), and duplicate catalog entries are folded.
- **Hunts:** RR-C01, D01-D03, P01-P04, P06, H01, H04, S01-S04 and I01/I03. Every finding has a severity, a
  confidence, ATT&CK IDs (all validated against 20.1) and its evidence with locators.
- **Story:** what happened, by phase, marked confirmed, likely or possible, with gaps stated.
- **Playbook:** Preserve Evidence, Containment, Eradication and Recovery plus common mistakes. Every command is
  given in PowerShell and CMD and filled with this host's values:
  - robocopy, reg save, wevtutil
  - firewall rules
  - service stop/delete
  - quiet MSI uninstall
  - Run values under `HKU\<SID>`
  - scheduled tasks
  - fleet hunts
  All PowerShell lines are checked with PowerShell's own parser.
- **Outputs:** pivots, ATT&CK matrix (observed vs "look for" capability), verdict (ROGUE RMM, REVIEW,
  AUTHORIZED ONLY, NO RMM), allowlist (`--allow`, tool and instance), log miner for Standard-depth tools.
- **Terminal view:** verdict, RMM Tools, Findings, MITRE ATT&CK Mapping, Activity Summary, IOCs / Pivots,
  Immediate Actions (with the PowerShell line) and Evidence Gaps (DESIGN 8.1). Report headings are kept short.
- **Report:** HTML with every section, plus `timeline.csv` (Timeline Explorer) and `pivots.csv`.
- **Fixed:**
  - The event-ID pre-filter missed every record whose EventID carries Qualifiers: 45% of a real System log,
    including all 7045s.
  - Path globs crossed folder boundaries, and placeholder paths (`C:\Windows\<random>.exe`) matched every
    system binary. Both were found on real data and now have tests.

## 0.1.0.dev0 (unreleased): phase 0, the foundation

- `roguermm triage --root` finds the evidence in a mounted image, a KAPE or Velociraptor collection, or a
  flat folder of loose hives and logs. Names match case-insensitively; Windows.old and RegBack are listed,
  never used; two hosts under one root is a clear error.
- Generic registry layer:
  - Host identity, OS version and install time.
  - Every service, with its full ImagePath.
  - Uninstall entries in both views and per user, with the `SystemComponent` hidden flag.
  - HKLM and HKCU Run / RunOnce.
  - BAM, named by user through ProfileList.
  - Dirty hives are reported.
- Event logs: one pass per file inventories it and returns only the records asked for. Damaged chunks are
  skipped and counted.
- Coverage table: every key log is reported as present, empty, missing or unreadable.
- MITRE ATT&CK Enterprise 20.1 is pinned (`scripts/update_attack.py`). Revoked IDs are rejected with their
  replacement.
- Knowledge-base schema and validator, with ScreenConnect as the reference entry.
- Report contract (JSON), rendered as Markdown and self-contained HTML (light and dark, all evidence escaped).
- Faster registry reads: regipy 6.5 copied the rest of the hive for every value of 4 bytes or less. The fix
  makes a real collection's load 200 times faster (122 s to 0.6 s) with identical output (regression test).
