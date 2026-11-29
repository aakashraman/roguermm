# Changelog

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
