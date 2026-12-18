# CLAUDE.md: RogueRMM (`roguermm`)

**RogueRMM: Threat Hunting & Incident Response for Abused RMM Tools**. Banner line: "RMM threat hunting & incident response" + version (no tagline)
Owner: Aakash (detection engineer, DFIR). Windows dev machine (PowerShell); keep everything cross-platform.
Design: `docs/DESIGN.md`. Artifact research with sources and V/U status: `docs/RMM-ARTIFACTS.md`.
KB schema: `docs/KNOWLEDGE-BASE.md`. Sister project: USBHawk (`Desktop\usbhawk`), whose helpers this one reuses.

## Commands
```powershell
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python scripts\fetch_test_samples.py     # public regipy hives + a Partition/Diagnostic evtx into tests\data (gitignored)
pytest -q                                # must stay green; run after every change
roguermm triage --root <evidence> --out <folder>
roguermm kb validate
python scripts\update_attack.py          # new ATT&CK version -> regenerate attack\enterprise-attack.json, then pytest
python scripts\make_demo.py <folder>     # the fictional demo host FIN-WS11 (README sample output)
pip install -e ".[dev,build]"; powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1
                                         # dist\: roguermm.exe zip + wheel, smoke-tested, SHA256SUMS (-TestWheel downloads deps)
```

## Architecture (keep these boundaries)
```
resolver.py   --root -> EvidencePaths (system root, hives, evtx, users); one host per run
loader.py     runs parsers in order SOFTWARE -> SYSTEM -> NTUSER -> event logs; coverage()
artifacts/    generic parsers: registry.py (services, uninstall, run, BAM, host), evtx.py (inventory + wanted records)
model.py      Evidence and its records; every record has a SourceRef (file + locator)
attack/       pinned ATT&CK (validate every ID; revoked IDs never reach a report)
kb/           curated rmm/<tool>.yml + validator
catalog/      LOLRMM snapshot + overrides.yml + KB merged into ToolSpec (match_exe/path/service/image/uninstall/...)
engine/       detect.py (Hits -> RmmInstances), hunts.py (RR-* findings), logmine.py (Standard depth),
              analysis.py (story, playbook, pivots, verdict, ATT&CK matrix, timeline)
parsers/      dedicated tool parsers -> ToolDetail (controllers, sessions, commands, transfers, settings,
              persistence): screenconnect.py. engine/detail_hunts.py turns any ToolDetail into RR-C02..H06
config.py     allowlist (--allow): tools, instances, controllers
console.py    terminal view (DESIGN 8.1), rendered from the report dict only
report/       report dict (the contract) -> JSON, Markdown, HTML (jinja2, autoescape, self-contained)
cli.py        triage | catalog | kb | attack
```
- Parsers never judge; hunts never parse. One bad artifact never stops a run: it becomes a warning.
- All timestamps are aware UTC datetimes (`util.to_utc`). Report times are ISO-8601 with `Z`.
- Read-only. Remediation is printed, never executed. No network at runtime.
- Evidence is attacker-controlled text: the HTML report escapes everything (test enforces it).

## Gotchas already handled (don't regress)
- regipy trims values to 128 bytes by default: always `iter_values(trim_values=False)` (`registry.values`).
- regipy 6.5 `NKRecord.read_value` read the rest of the hive for every resident (4 bytes or less) value: patched in
  `artifacts/registry.py` (122 s -> 0.6 s on a real collection, identical output, regression test).
- Dirty hives (sequence numbers differ): `registry.open_hive` replays .LOG1/.LOG2 into a temp copy (regipy
  `apply_transaction_logs`; the evidence file is never changed) and warns. Without logs: the rla.exe hint.
- Windows 11 still writes "Windows 10" in ProductName: build >= 22000 is relabelled.
- Path globs never cross folders (`catalog.glob_regex`); placeholder or generic-only paths are dropped (`_specific`).
  Real-data lesson: LOLRMM 'C:\Windows\<random>.exe' (Rodex RMM) matched every service through fnmatch.
- Generic / Windows-native exe names are weak (overrides.yml); weak hits never create an instance or an alias.
- EventID can be {"#attributes": {"Qualifiers": ...}, "#text": N}: EID_RE skips nested braces (7045 was lost).
- A file's own name beats its folder when attributing (MSI dropped in Action1's folder is ScreenConnect's).
- The most specific catalog entry claims evidence first (curated > LOLRMM): LOLRMM's generic "ConnectWise" entry
  matches every ScreenConnect client. Hits without an instance ID join the best-evidenced instance.
- Command lines and ImagePaths go through `util.redact_secrets()` before any output (AnyDesk --set-password
  was printed in clear once; a test now scans every output file for the secret).
- ScreenConnect events: match the provider prefix + message text, never the event ID alone (old clients use ID 0).
- ATT&CK 20.1: TA0005 = Stealth, TA0112 = Defense Impairment; T1562.* revoked -> T1685 / T1686; T1070.001 -> T1685.005.
- Never start PowerShell/cmd with playbook text (reg save, sc delete, firewall block-all) from tests or tools:
  Microsoft Defender flagged that command line as Trojan:Win32/Commando.A!ml (2026-11-29). Check quoting in Python.
- No builder and no demo writes an .exe/.dll/.scr/.msi file, not even plain text. Defender quarantined an
  "MZ fictional" rustdesk.exe (Bearfoos.A!ml, 2026-11-29), then plain-text aaa.exe and action1_agent.exe on name
  and folder alone (Bearfoos.B!ml, 2026-12-06). Executables live in memory (`tests/builders/virtual_files.py`, a
  session conftest hook on `files.index_files`); a test checks every builder and the demo. Never open a suspected
  placeholder to check it: the read itself sets off an alert.
- AnyDesk 9.8.5 (lab round 1): connection_trace.txt and file_transfer_trace.txt are UTF-16LE with NO BOM. Transfer
  lines carry the quoted name only and minutes (`File Manager\t2026-12-06, 03:11\tfinish\tdownload\t'x' (~569 B
  out of 569 B)`); download = into the endpoint. ad_svc.trace "External address" is the ENDPOINT'S OWN public IP,
  never a controller or block target; "Logged in from <ip>" is the participant's.
- TeamViewer 15.84 (lab round 2): transfers are `Receiving file` / `LogReceiveFileFinished` and `Send file <n>
  (<name>)` / `LogSendFileFinished`. IPs on 5938 (`Connecting to endpoint`, KeepAlive, `Router: ...
  IP-address=`) are TEAMVIEWER'S SERVERS, never controllers or block targets. The operator's IP is `punch
  received a=` and may be private (keep it). The Connections_incoming display name can be a real person's name:
  never copy lab values into fixtures.
- RustDesk 1.5.3 (lab round 3): sessions are `#N Connection opened from ip:port` / `#N Connection closed` in
  log\server; transfers are `new write File` (in) / `new read File` (out) in log\cm. `Handle intranet from <ip>`
  is the ENDPOINT'S OWN public IP (operator behind the same router): never a block target. The lab's real public
  IP is in that log: never copy it.
- Action1 6.1 (lab round 4): the agent runs EVERY script (its ~40 built-in inventory queries and the operator's)
  as `powershell ... -Command -` over stdin, so 4688 never shows the script: `hunts.AGENT_RUNNER` folds those into
  one RR-H01 line, judged by the log. The log's `COMMAND_S` JSON has the script text; `"builtin": "yes"` = Action1's
  own. `WOW6432Node\Action1\Agent` holds the agent's PrivateKey next to CustomerId: never read it out.
  `inst_token:<b64>` in the install 4688 is redacted. The lab's org and agent IDs are in the logs: never copy them.
- PDQ Deploy (not lab-tested): Database.db times are the CONSOLE'S LOCAL time (convert with the audit log offset,
  else ActiveTimeBias); open a COPY with its -wal/-shm, never the evidence. Console package commands are
  `kind="package"` (RR-H09), not operator commands (RR-H02); the target's runner children are. 5145 is not loaded.
- MeshCentral shells (lab round 11): \MeshUserTask 4698 UserId S-1-5-18 = Admin Shell, a user SID = User Shell.
  TaskScheduler 106 comes FIRST and its UserContext is the machine account (the registrar): never label from it.
  Commands = the tree under 'MeshAgent.exe -b64exec <win-dispatcher>'; the 5-minute win-deskutils -b64exec is the
  idle poll, not a shell.
- Installer-stamped files (created == modified, whole seconds) more than a day older than every other trace are
  left out of first seen (`detect.stamped`). Last seen includes parser session ends, transfers and commands.
- RR-H08 links Prefetch runs within the session plus 5 s only: the responder's collection can start 10 s after.
- First seen of a file is its created time when modified < created <= the host's last event or Prefetch run
  (installed files keep the vendor's build time). A created time after that comes from the copy: use the earlier
  time (`detect.file_time`).
- `echo <pw> | "<quoted path with spaces>" --set-password` leaked the password once: `_ECHO_PIPE_RE` must allow a
  quoted path. Local `--set-password` runs are `Command(kind="config")` (RR-P05), not operator commands (RR-H02).
- Bash heredocs in this shell halve backslashes (`\\n` arrives as `\n`): write Python patch scripts with the Write
  tool, or use Edit.
- EvtxECmd `RecordNumber` is the record number pyevtx reports; `EventRecordId` can differ (log recreated). Empty
  `<Data Name="x"/>` is "" in both readers. `--ez-csv` was checked 57/57 identical on a real System log.

## Working agreements
- No downloads (pip, curl, gh, web) without the owner's explicit OK for that download.
- Step-by-step phases; demo and explain each phase before any commit; commit only after the owner says OK.
- Commit messages: plain, no emojis, **no AI co-author line**, use cases with sample output (fictional data).
- Never put real case data in tests, examples or docs. The owner's own collections are for local smoke runs only;
  output goes to `cases\` (gitignored).
