# RogueRMM

**RogueRMM: Threat Hunting & Incident Response for Abused RMM Tools**

Point RogueRMM at a Windows host's evidence: a mounted image, a KAPE or Velociraptor triage folder, or loose hives
and event logs. In one run it:

1. **Finds every remote monitoring and management (RMM) tool on the host.** That covers all 358 tools in the
   LOLRMM catalog plus curated entries, installed or portable, running or removed.
2. **Flags the crucial forensic artifacts** for each one, with the exact file, registry key or event record to
   open.
3. **Says what it thinks happened:** delivery, install, persistence, access, hands-on activity, stealth and
   impact. Each line is marked confirmed, likely or possible, and gaps are stated as gaps.
4. **Maps the evidence to MITRE ATT&CK** (pinned to 20.1). It shows what was observed, plus what each tool *can*
   do and where to look for it.
5. **Hands you pivots and a playbook:** fleet-hunting values (instance IDs, service names, hashes, IPs) and a
   Preserve, Contain, Eradicate and Recover plan filled with this host's service names, paths and commands.

It is read-only: RogueRMM never changes the host it analyses. Playbook commands are printed, never run.

> **Status: phase 2.** Every LOLRMM tool gets detection, hunts, story, ATT&CK and playbook. **ScreenConnect** has a
> dedicated parser that reads:
> - who controls it (relay, cloud or self-hosted)
> - operator sessions
> - the exact commands typed
> - pushed files
> - hidden UI and extra persistence
>
> Next: AnyDesk, TeamViewer, LogMeIn, Atera, Splashtop (phase 3).
> Design: [docs/DESIGN.md](docs/DESIGN.md). Artifact research: [docs/RMM-ARTIFACTS.md](docs/RMM-ARTIFACTS.md).

## What it looks at

| Source | Used for |
|---|---|
| SYSTEM, SOFTWARE, NTUSER.DAT | services (ImagePath), Uninstall (incl. hidden `SystemComponent=1`), Run keys, BAM, host |
| Amcache.hve | SHA-1, OriginalFileName (renamed binaries), portable tools |
| Prefetch | run counts and the last 8 run times (Windows 10+ compressed files decoded on Windows) |
| Scheduled tasks | task persistence, hidden tasks |
| Program Files, ProgramData, Windows\Temp, user Downloads, AppData, Documents | installers, lures, vendor logs, dropped tools, Zone.Identifier |
| Event logs | 7045 and 4697 service installs; 4688 and Sysmon process trees; MSI installs; logons; accounts; log clears; Defender changes; Sysmon DNS; vendor providers |
| Vendor log files (from LOLRMM) | interesting lines: connections, sessions, transfers, IPs and e-mails |

## Install (development)

```powershell
cd C:\Tools\roguermm
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python scripts\fetch_test_samples.py
pytest -q
```

## Use

```powershell
roguermm triage --root E:\                                       # mounted image
roguermm triage --root C:\Cases\HOST01\kape                      # KAPE / Velociraptor folder
roguermm triage --root C:\Cases\HOST01 --allow config\allowlist.yml --out C:\Cases\HOST01\roguermm
roguermm triage --root C:\Cases\HOST01 --json                    # report JSON on stdout
roguermm catalog search anydesk                                  # what RogueRMM knows about a tool
roguermm attack T1219.002 T1562.001                              # look up and validate ATT&CK IDs
```

Each run prints the verdict, tools, crucial artifacts, story, pivots and first response steps to the terminal.
It also writes `report.html`, `report.md`, `report.json`, `timeline.csv` (Timeline Explorer) and `pivots.csv`.

**Allowlist:** without `--allow`, RogueRMM judges on behaviour (hidden installs, lures, daisy chains, renamed
binaries, shells spawned by the agent...) and marks authorization as unknown. With it, any tool or ScreenConnect
instance you did not approve is flagged. See `config/allowlist.example.yml`.

## Licence and data

MIT. Tool catalog: LOLRMM (Apache-2.0, https://github.com/magicsword-io/LOLRMM). The snapshot ships in
`src/roguermm/catalog/` with its licence, and `scripts/update_catalog.py` refreshes it. MITRE ATT&CK® data
© The MITRE Corporation, used under its terms of use. KapeFiles (MIT) is cited in `docs/RMM-ARTIFACTS.md`.
