# RogueRMM

```
    ____                         ____  __  _____  ___
   / __ \____  ____ ___  _____  / __ \/  |/  /  |/  /
  / /_/ / __ \/ __ `/ / / / _ \/ /_/ / /|_/ / /|_/ /
 / _, _/ /_/ / /_/ / /_/ /  __/ _, _/ /  / / /  / /
/_/ |_|\____/\__, /\__,_/\___/_/ |_/_/  /_/_/  /_/
            /____/
   RMM threat hunting & incident response
```

**RogueRMM: Threat Hunting & Incident Response for Abused RMM Tools**

Attackers love remote monitoring and management (RMM) tools such as ScreenConnect, AnyDesk, NetSupport and
MeshAgent: they are signed, trusted and give full remote control. RogueRMM takes one Windows host's evidence and
tells you, in one run:

- **Which RMM tools are (or were) on the host**, installed or portable, running or removed. 12 tools are parsed in
  depth; 345 more from the LOLRMM catalog are matched from LOLRMM's own artifact data (see
  [Supported RMM tools](#supported-rmm-tools)).
- **Who controls them:** the relay, server, tenant, account or remote ID behind each tool.
- **What the operator did:** sessions, commands, file transfers, with the exact artifact for each.
- **How it maps to MITRE ATT&CK** (pinned to 20.1).
- **What to do now:** a Preserve, Contain, Eradicate and Recover playbook with ready-made PowerShell and CMD
  commands, plus queries to hunt the rest of your fleet.

It is **read-only**. RogueRMM never changes the evidence, never runs the playbook commands it prints, and makes no
network calls.

How it works, stage by stage, with a worked example: [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

## Demo

A run on the fictional demo host FIN-WS11 that ships with the release (3:46, no audio):

https://github.com/user-attachments/assets/b25fc299-c6e9-4a26-afea-a37e4eb8427d

> **Status: v1.0.0.** Dedicated parsers for the 12 most abused RMMs (list below); every other LOLRMM tool gets the
> generic analysis. Five of the 12 have been checked against real installs in a lab; the rest are built from vendor
> documentation and published research (see [Lab-tested tools](#lab-tested-tools)).

---

## Contents

1. [Quick start](#quick-start)
2. [What you get](#what-you-get)
3. [Reading the verdict](#reading-the-verdict)
4. [Commands and flags](#commands-and-flags)
5. [Recipes](#recipes)
6. [What evidence it reads](#what-evidence-it-reads)
7. [Allowlist: telling RogueRMM what is approved](#allowlist-telling-roguermm-what-is-approved)
8. [Supported RMM tools](#supported-rmm-tools)
9. [Safety](#safety)
10. [Development](#development)
11. [Licence and data](#licence-and-data)

---

## Quick start

**1. Install**, either way:

- **Standalone exe (no Python needed):** unzip `roguermm-<version>-windows-x64.zip` and use `roguermm.exe` from that
  folder. Check the download against `SHA256SUMS.txt` first (`Get-FileHash roguermm-*.zip`).
- **Python package** (Python 3.11 or later):

  ```powershell
  cd C:\Tools\roguermm
  py -3 -m venv .venv
  .\.venv\Scripts\Activate.ps1
  pip install -e .
  ```

**2. Point it at a host's evidence**: a mounted image, a KAPE or Velociraptor collection, or a folder of hives and
event logs.

```powershell
roguermm triage --root C:\Cases\HOST01\kape
```

**3. Read the Key Summary** at the bottom of the terminal output, then open `report.html` for the details.

That's it. Everything else in this README is optional.

**Try it first on the demo host.** The release zip includes `examples\FIN-WS11`, a fictional workstation with
SimpleHelp, a NetSupport RAT kit, RustDesk, a renamed MeshAgent and Action1. Its hives and files are generated, and
its "executables" are text placeholders.

```powershell
.\roguermm.exe triage --root examples\FIN-WS11 --summary
```

From a source checkout, write the same demo host with `python scripts\make_demo.py examples\FIN-WS11`.

---

## What you get

### In the terminal

A short view of the crucial artifacts, ending with the **Key Summary**. The example below is from a fictional
host:

```text
Key Summary
 Verdict    ROGUE RMM: Suspicious RMM activity: Operator ran 2 command script(s) through Action1
 Counts     5 RMM tool(s); findings 5 high, 12 medium, 0 low
 Tools      NetSupport Manager (portable, run key) -> gw.example.org:443 (self-hosted) [allowed ?]
            Action1 (service) -> tenant 7f1c2a3b-0d4e-4f5a-8b6c-1d2e3f4a5b6c [allowed ?]
            MeshAgent (MeshCentral) (service) -> mesh.example.test:4443 (self-hosted) [allowed ?]
 Top risks  HIGH  RR-P04  5 remote-access tools on one host
            HIGH  RR-S02  MeshAgent (MeshCentral): renamed MeshAgent service 'WinUpdateSvc'
 ATT&CK     11 technique(s): Initial Access, Execution, Persistence, Privilege Escalation, Stealth, Command and Control
 Block      gw.example.org:443, 192.0.2.25:80, 203.0.113.120:21116/21117, mesh.example.test:4443
 Hunt for   tenant 7f1c2a3b-...; service name WinUpdateSvc
 Do first   1. Save the registry hives and event logs before changing anything ...
            2. Isolate the host (EDR network isolation or NAC) ...
 Gaps       Security missing, Sysmon missing
```

Above it: the RMM Tools table, operator commands, Findings, MITRE ATT&CK Mapping, Activity Summary, IOCs, the first
response steps and any evidence gaps. Use `--summary` to print only the verdict and the Key Summary.

### Files (in `--out`, default `.\roguermm-out\<host>-<UTC time>`)

| File | What it is | Open it with |
|---|---|---|
| `report.html` | The full report: summary, tools, findings, ATT&CK, IOCs, playbook, fleet hunts, artifacts, timeline, coverage. One file, works offline | A browser |
| `summary.txt` | The Key Summary as plain text, ready to paste into a ticket or chat | Any editor |
| `report.md` | The full report in Markdown | GitHub, Obsidian, an editor |
| `report.json` | Everything, machine-readable (schema `roguermm.report/0.3`) | SIEM, scripts, `jq` |
| `timeline.csv` | Every artifact and finding in time order | Timeline Explorer, Excel |
| `pivots.csv` | IOCs and pivots: servers, IPs, tenants, IDs, service names, paths, hashes | Excel, your TIP |
| `fleet-hunts.md` | Ready-to-paste KQL (Defender XDR / Sentinel) and SPL (Splunk) to find the same tools and controllers elsewhere | Your EDR / SIEM |

Pick only some with `--formats`, for example `--formats html,txt`.

---

## Reading the verdict

| Verdict | Meaning | What to do |
|---|---|---|
| **ROGUE RMM** | At least one high-severity abuse signal: hidden or renamed install, lure, daisy chain, operator commands, exfiltration, a controller that is not yours... | Treat it as an incident: follow the playbook in `report.html` |
| **REVIEW** | RMM tools found, but no high-severity abuse signal | Confirm each tool is approved. Next time, run with `--allow` |
| **AUTHORIZED ONLY** | Only allowlisted tools and controllers, no abuse indicators | Nothing to do for RMM |
| **NO RMM** | No RMM artifacts in the evidence | Check **Evidence Coverage**: missing logs mean "not seen", not "not there" |

Every finding has an ID (`RR-C05`, `RR-S02`...), a severity, a confidence (`confirmed`, `likely`, `possible`), ATT&CK
techniques and the exact evidence: file, registry key or event record. The full hunt catalogue is in
[docs/DESIGN.md](docs/DESIGN.md#6-hunts-initial-catalogue).

---

## Commands and flags

```text
roguermm triage   --root <evidence> [options]   analyse one host
roguermm catalog  [info | search <text> | update]  the RMM tool catalog
roguermm kb       [list | validate]             the curated knowledge base (the 12 deep-parsed tools)
roguermm attack   <technique id>...             look up / validate ATT&CK IDs
roguermm --version | -h
```

### `triage` flags

**Input**

| Flag | What it does |
|---|---|
| `--root DIR` | **Required.** The host's evidence: a mounted image (`E:\`), a KAPE / Velociraptor collection, or a folder of loose hives and `.evtx` files |
| `--allow FILE` | Allowlist of approved tools, instance IDs and controllers ([see below](#allowlist-telling-roguermm-what-is-approved)) |
| `--ez-csv DIR` | A folder of Eric Zimmerman tool CSVs (EvtxECmd, PECmd, AmcacheParser), used when the raw event logs, Prefetch or Amcache are not in `--root`. Raw artifacts win when both exist |

**Output files**

| Flag | What it does |
|---|---|
| `--out DIR` | Where to write the files (default `.\roguermm-out\<host>-<UTC time>`) |
| `--formats LIST` | Comma-separated: `html`, `md`, `json`, `csv` (timeline + pivots), `txt` (summary.txt), `hunts` (fleet-hunts.md). Default: all |
| `--open` | Open `report.html` in your browser when done |

**Terminal view**

| Flag | What it does |
|---|---|
| `--summary` | Print only the verdict and the Key Summary |
| `--min-severity LEVEL` | Hide findings below `high`, `medium`, `low` or `info` in the terminal (the report keeps them all) |
| `--max-findings N` | Number of findings shown in the terminal (default 15; `0` = all) |
| `--json` | Print the report JSON to stdout instead of the terminal view |
| `--no-color` | Plain text, no colours (for logs and tickets) |
| `--no-banner` | Skip the ASCII banner |
| `-q`, `--quiet` | No banner and no progress lines; results are still shown |

**Scripting**

| Flag | What it does |
|---|---|
| `--fail-on rogue` | Exit code 3 when the verdict is ROGUE RMM |
| `--fail-on review` | Exit code 3 when the verdict is ROGUE RMM or REVIEW |

Exit codes: `0` done · `2` bad input (no evidence found, bad allowlist, bad option) · `3` verdict matched `--fail-on`.

Run `roguermm triage -h` for the same list in the terminal.

### Other commands

| Command | What it does |
|---|---|
| `roguermm catalog info` | Catalog size and analysis depth per tool |
| `roguermm catalog search anydesk` | What RogueRMM knows about a tool: executables, services, log files, domains |
| `roguermm catalog update` | Refresh the LOLRMM catalog from GitHub (the only network call RogueRMM can make, and only when you ask) |
| `roguermm kb list` | The curated knowledge base: artifacts and ATT&CK capabilities per tool |
| `roguermm kb validate` | Check the knowledge base and catalog |
| `roguermm attack T1219.002` | Look up an ATT&CK technique in the pinned version |

---

## Recipes

```powershell
# A mounted image (Arsenal Image Mounter, FTK Imager, a VHDX)
roguermm triage --root E:\

# A KAPE collection, with your approved tools allowlisted, report opened when done
roguermm triage --root C:\Cases\HOST01\kape --allow C:\Cases\allowlist.yml --open

# Only the answer, in the terminal
roguermm triage --root C:\Cases\HOST01 --summary

# Just the high-severity findings in the terminal
roguermm triage --root C:\Cases\HOST01 --min-severity high

# You only have EZ tool output (EvtxECmd / PECmd / AmcacheParser CSVs)
roguermm triage --root C:\Cases\HOST01 --ez-csv C:\Cases\HOST01\ez-output

# Sweep many collections; list the ones that need attention
Get-ChildItem C:\Cases -Directory | ForEach-Object {
  roguermm triage --root $_.FullName --out "C:\Cases\_roguermm\$($_.Name)" -q --no-color --summary --fail-on review |
    Out-File "C:\Cases\_roguermm\$($_.Name).txt"
  if ($LASTEXITCODE -eq 3) { "$($_.Name): needs review" }
}

# Feed a SIEM
roguermm triage --root C:\Cases\HOST01 --json -q > HOST01.json
```

Then hunt the rest of the fleet: open `fleet-hunts.md` and paste the KQL into Defender XDR / Sentinel or the SPL into
Splunk.

---

## What evidence it reads

`--root` layouts are detected automatically: a mounted image or drive, KAPE target output (`...\C\Windows\...`), a
Velociraptor collection (`uploads\auto\C%3A\...`), or a flat folder of loose hives and `.evtx` files.

| Source | Used for |
|---|---|
| SYSTEM, SOFTWARE, NTUSER.DAT | services (ImagePath), Uninstall (including hidden `SystemComponent=1`), Run keys, BAM, SafeBoot, LSA, credential providers, host details |
| Amcache.hve | SHA-1, OriginalFileName (renamed binaries), portable tools |
| Prefetch | run counts and the last 8 run times (Windows 10+ compressed files decoded on Windows) |
| Scheduled tasks | task persistence, hidden tasks |
| Program Files, ProgramData, Windows\Temp, service profiles, user Downloads / AppData / Documents | installers, lures, vendor logs and configs, dropped tools, Zone.Identifier download URLs |
| Event logs | 7045 / 4697 service installs, 4688 and Sysmon process trees, MSI installs, logons, accounts, log clears, Defender changes, Sysmon DNS, vendor events |
| Vendor files | each tool's own logs and configs (connection traces, session logs, `.msh`, `client32.ini`, `RustDesk2.toml`...) |
| EZ tool CSVs (`--ez-csv`) | EvtxECmd (all event logs), PECmd (Prefetch), AmcacheParser (Amcache) |

**What to collect** (if you build your own collection): the registry hives (`Windows\System32\config\*`, every
`NTUSER.DAT`), `Windows\appcompat\Programs\Amcache.hve`, `Windows\Prefetch`, `Windows\System32\winevt\Logs`,
`Windows\System32\Tasks`, `ProgramData`, `Program Files*`, `Windows\Temp`, `Windows\ServiceProfiles` and each user's
`AppData`, `Downloads` and `Desktop`. KAPE's `!SANS_Triage` target plus the `RemoteAdmin` targets covers this.

---

## Allowlist: telling RogueRMM what is approved

Without `--allow`, RogueRMM judges on behaviour only and shows authorization as `?`. With an allowlist, anything
you did not approve, including your own tool controlled by someone else's server, is flagged.

```yaml
# allowlist.yml
tools:
  - id: teamviewer                         # this tool is approved, any controller
  - id: screenconnect
    instances: [0123456789abcdef]          # only YOUR ScreenConnect instance ID
    controllers: [support.mymsp.example]   # only your relay; any other relay is not yours
  - id: atera
    controllers: [001Q3000006abcdEFG]      # your Atera tenant ID
```

`controllers` matches relays, servers, tenants, accounts and remote IDs. Find a tool's `id` with
`roguermm catalog search <name>`. Full example: [config/allowlist.example.yml](config/allowlist.example.yml).

---

## Supported RMM tools

| Depth | Tools | What you get |
|---|---|---|
| **Full** (dedicated parser) | ScreenConnect, AnyDesk, TeamViewer, LogMeIn, Atera, Splashtop, SimpleHelp, NetSupport Manager, RustDesk, MeshAgent / MeshCentral, Action1, PDQ Deploy | Everything below, plus the controller, sessions, operator commands, file transfers, hidden-UI settings and extra persistence from each tool's own artifacts |
| **Standard** | LOLRMM tools with known log files | Detection, hunts, story, ATT&CK, playbook, plus the interesting lines mined from the tool's logs (IPs, e-mails, sessions) |
| **Generic** | Every other LOLRMM tool (357 loaded from the 358-entry snapshot; the built-in RDP client is excluded) | Detection from services, installs, executables, Prefetch, Amcache, Run keys, tasks, files and events; all generic hunts; story, ATT&CK and playbook |

How much of this is tested: the 12 Full tools have tool-specific tests on fictional hosts, and 5 of them (AnyDesk,
TeamViewer, RustDesk, Action1, MeshCentral) were validated against real installs in a lab. Standard and Generic
tools are matched with the executable names, install paths, service names and domains that LOLRMM publishes for
them; the matching engine is tested, but these tools are not tested one by one. 321 tools have host artifacts in
LOLRMM; 36 are listed only by domain (web consoles), so they show up only when DNS records (Sysmon 22) are
collected. Run `roguermm catalog info` for the current numbers.

The 12 Full tools are the most abused RMMs in current reporting (Huntress, Red Canary, CISA AA25-163A and
ransomware cases). Per-tool artifact notes: [docs/RMM-ARTIFACTS.md](docs/RMM-ARTIFACTS.md).

### Lab-tested tools

Each Full tool was built from vendor documentation, published DFIR research and fictional test hosts. These were
then installed on a lab VM, used the way an attacker would, collected and triaged, and every gap found was fixed:

| Tool | Version tested | What the lab confirmed |
|---|---|---|
| AnyDesk | 9.8.5 | Service, unattended password, incoming sessions with the operator's IP, file transfers |
| TeamViewer | 15.84.6 | Service, sessions, the operator's IP, file transfers, hands-on commands inside a session |
| RustDesk | 1.5.3 | Service, unattended password, sessions, file transfers |
| Action1 | agent 6.1.728.1 | Agent, tenant, cloud server, install time; the agent's built-in inventory scripts kept apart from operator scripts |
| MeshCentral | agent build 2026-Feb-15 | Self-hosted server (.msh and registry), `-fullinstall` from a staging folder, the installing account, console shells and the commands typed in them, the agent's firewall rule |

Not lab-tested yet: ScreenConnect, LogMeIn, Atera, Splashtop, SimpleHelp, NetSupport Manager and PDQ Deploy. Their
artifact notes say which details come from a source and which are still unverified. Lab rounds for each are in
[docs/LAB-VALIDATION.md](docs/LAB-VALIDATION.md).

---

## Safety

- **Read-only:** RogueRMM only reads the evidence. Playbook commands and fleet queries are printed, never run.
- **No network:** nothing leaves the machine. The one exception is `roguermm catalog update`, and only when you run
  it.
- **Secrets stay out of reports:** passwords and keys on command lines (`--set-password`, `--key`, `/password:`,
  `--token`...) are masked, and stored RMM passwords are reported as "set", never shown.
- **Evidence is treated as hostile:** the HTML report escapes everything taken from the host and loads nothing from
  the internet.

---

## Development

```powershell
pip install -e ".[dev]"
pytest -q
```

Build a release (standalone exe, wheel, smoke test, SHA-256 hashes into `dist\`):

```powershell
pip install -e ".[dev,build]"
powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1
```

`scripts\smoke_test.py` runs the built `roguermm.exe` from the unzipped release against the demo host and checks
every documented result. Add `-TestWheel` to also install the wheel into a fresh virtual environment; that downloads
its dependencies from PyPI.

Tests build fictional hosts (documentation-range IPs, `example.*` domains) with real registry hives and files. Design
and hunt catalogue: [docs/DESIGN.md](docs/DESIGN.md). How the pipeline works: [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md). Knowledge-base format: [docs/KNOWLEDGE-BASE.md](docs/KNOWLEDGE-BASE.md).
Lab validation of the parsers on real installs: [docs/LAB-VALIDATION.md](docs/LAB-VALIDATION.md).
Changes: [CHANGELOG.md](CHANGELOG.md).

---

## Licence and data

MIT. Tool catalog: LOLRMM (Apache-2.0, https://github.com/magicsword-io/LOLRMM). The snapshot ships in
`src/roguermm/catalog/` with its licence, and `scripts/update_catalog.py` refreshes it. MITRE ATT&CK® data
© The MITRE Corporation, used under its terms of use. KapeFiles (MIT) is cited in `docs/RMM-ARTIFACTS.md`.
