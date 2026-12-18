# How RogueRMM works

This document follows one host's evidence through RogueRMM, from the folder you point it at to the verdict and the
playbook. It explains what each stage reads, how it decides, and where to look when you want to check a result.
For the command-line options see the [README](../README.md); for the full hunt catalogue see
[DESIGN.md](DESIGN.md#6-hunts-initial-catalogue); for each tool's artifacts see [RMM-ARTIFACTS.md](RMM-ARTIFACTS.md).

## Contents

1. [The question it answers](#1-the-question-it-answers)
2. [The pipeline at a glance](#2-the-pipeline-at-a-glance)
3. [Stage 1: find the evidence](#3-stage-1-find-the-evidence)
4. [Stage 2: load every artifact into one model](#4-stage-2-load-every-artifact-into-one-model)
5. [Stage 3: know the tools (catalog and knowledge base)](#5-stage-3-know-the-tools)
6. [Stage 4: detect RMM instances](#6-stage-4-detect-rmm-instances)
7. [Stage 5: read each tool's own artifacts](#7-stage-5-read-each-tools-own-artifacts)
8. [Stage 6: hunt](#8-stage-6-hunt)
9. [Stage 7: verdict, story, ATT&CK, pivots, playbook](#9-stage-7-verdict-story-attck-pivots-playbook)
10. [Stage 8: the output](#10-stage-8-the-output)
11. [Worked example: the demo host FIN-WS11](#11-worked-example-the-demo-host-fin-ws11)
12. [Design rules](#12-design-rules)
13. [How it is tested](#13-how-it-is-tested)
14. [Limits](#14-limits)

---

## 1. The question it answers

Attackers use legitimate remote monitoring and management tools (ScreenConnect, AnyDesk, MeshCentral, Action1, PDQ
Deploy...) because they are signed, trusted and give full remote control. An analyst handed a suspect Windows host
needs five answers fast:

| Question | Where RogueRMM answers it |
|---|---|
| Which RMM tools are or were on this host, installed or portable? | RMM Tools table |
| Who controls each one: which server, relay, tenant, account or remote ID? | Controller column, IOCs / Pivots |
| What did the operator do: sessions, commands, file transfers, pushes? | Per-tool activity, Activity Summary |
| Is this abuse or approved IT? | Verdict and Findings (with `--allow`, checked against your allowlist) |
| What do I do now? | Immediate Actions, the playbook in `report.html`, fleet-hunt queries |

RogueRMM is read-only: it never changes the evidence, never runs the commands it prints, and makes no network calls.

## 2. The pipeline at a glance

```mermaid
flowchart LR
    A["--root<br/>image, KAPE, Velociraptor,<br/>loose files"] --> B["1 Resolve<br/>find the Windows folder"]
    B --> C["2 Load<br/>hives, events, Prefetch,<br/>Amcache, tasks, files"]
    K[("3 Catalog<br/>357 LOLRMM tools<br/>+ 12 curated KB entries")] --> D
    C --> D["4 Detect<br/>hits -> instances"]
    D --> E["5 Tool parsers<br/>(Full depth)<br/>or log miner (Standard)"]
    E --> F["6 Hunts<br/>RR-D/P/C/H/S/I"]
    F --> G["7 Analysis<br/>verdict, story, ATT&CK,<br/>pivots, playbook, fleet"]
    G --> H["8 Output<br/>terminal, HTML, MD, JSON,<br/>CSV, summary, fleet hunts"]
```

| Stage | Code | Output |
|---|---|---|
| 1 Resolve | `resolver.py` | where the hives, logs and folders are |
| 2 Load | `loader.py`, `artifacts/*` | one `Evidence` object (`model.py`) |
| 3 Catalog | `catalog/`, `kb/rmm/*.yml` | one `ToolSpec` per tool |
| 4 Detect | `engine/detect.py` | `Hit`s grouped into `RmmInstance`s |
| 5 Parse | `parsers/*`, `engine/logmine.py` | a `ToolDetail` per instance |
| 6 Hunt | `engine/hunts.py`, `engine/detail_hunts.py` | `Finding`s |
| 7 Analyse | `engine/analysis.py`, `engine/fleet.py`, `engine/commands.py` | verdict, story, matrix, pivots, playbook |
| 8 Report | `report/`, `console.py` | the files and the terminal view |

A failure in one artifact or one parser is caught, recorded as a warning in the report, and never stops the run.

## 3. Stage 1: find the evidence

`--root` can point at almost any layout. The resolver looks up to six folders deep for a "system root": the folder
that holds `Windows\System32\config\SYSTEM`.

| Layout | Example |
|---|---|
| Mounted image or live drive | `E:\Windows\System32\config\SYSTEM` |
| KAPE target output | `D:\kape\HOST01\C\Windows\...` |
| Velociraptor collection | `...\uploads\auto\C%3A\Windows\...` |
| RogueRMM / USBHawk collect folder | `...\HOST01\C\Windows\...` |
| Flat folder of loose files | `SYSTEM`, `SOFTWARE`, `NTUSER.DAT`, `*.evtx` side by side |

`Windows.old` and `RegBack` copies are never chosen; they are listed as skipped. Name matching is case-insensitive,
so an image mounted on Linux works too. Evidence from more than one host under one `--root` is refused.

## 4. Stage 2: load every artifact into one model

Every artifact is parsed into one normalized model (`model.py`), so the later stages never care where a fact came
from. Each record keeps a `SourceRef`: the file and the exact locator (registry key and value, event record number,
file path). That is what lets every finding name its evidence.

| Artifact | What is read | Model field |
|---|---|---|
| SYSTEM hive | computer name, time zone, services (name, ImagePath, account, start type), SafeBoot keys, LSA packages, Windows Firewall rules that name a program | `host`, `services`, `safeboot`, `lsa_packages`, `firewall_rules` |
| SOFTWARE hive | OS version, ProfileList (SID to user), Uninstall (64- and 32-bit), HKLM Run / RunOnce, credential providers, vendor keys | `host`, `sid_profiles`, `uninstall`, `run_keys` |
| NTUSER.DAT (every user) | HKCU Run / RunOnce, vendor keys | `run_keys`, per-user values |
| BAM | last run time of each program per user | `bam` |
| Amcache.hve | program path, SHA-1, size, Product and Publisher (dirty hives replayed from `.LOG1` / `.LOG2`) | `amcache` |
| Prefetch | program name, run count, last 8 run times | `prefetch` |
| Scheduled tasks | the task XML files: command, arguments, author, hidden flag | `tasks` |
| File index | a bounded walk of the folders RMM tools live in: Program Files, ProgramData, Windows\Temp, user AppData, Downloads, Desktop, and tool folders such as `C:\Windows\AdminArsenal` | `files` |
| Event logs | only the records the hunts need (below), plus an inventory of every log for the coverage report | `events`, `logs` |

Event IDs kept (everything else is skipped while reading, so large logs stay fast):

| Provider | Event IDs | Used for |
|---|---|---|
| Service Control Manager | 7045, 7036, 7040 | service installs, start / stop (PDQ runner duration) |
| Security | 4688, 4697, 4624, 4720, 4722, 4728, 4732, 4756, 4698, 4699, 5058, 5140 | process tree, logons and source IPs, accounts, scheduled tasks (MeshCentral shells), ADMIN$ access (PDQ) |
| Sysmon | 1, 3, 11, 22 | process tree with hashes and Product, network, files, DNS |
| MsiInstaller | 1033, 11707, 1040, 1042, 11724 | installs and uninstalls with the installer path |
| PowerShell | 400, 403, 600, 4104 | host application, script blocks |
| EventLog | 1102, 104 | logs cleared |
| Windows Defender | 1116, 1117, 5001, 5007 | detections and tampering |
| TaskScheduler | 106, 140, 141, 200 | task registration and runs |
| TerminalServices-LocalSessionManager | 21, 24, 25 | interactive and RDP logons |
| Vendor providers | all | any provider a known RMM writes (ScreenConnect, LogMeIn...) |

Times are converted to UTC at load time. A text log without a zone is read as UTC; logs written in local time are
converted with the host's time zone where the format is known (PDQ Deploy's database is the clearest case).

No raw artifacts? `--ez-csv` reads Eric Zimmerman tool CSVs (EvtxECmd, PECmd, AmcacheParser) instead.

## 5. Stage 3: know the tools

RogueRMM knows tools from two sources, merged into one `ToolSpec` per tool:

- **The LOLRMM catalog** (pinned snapshot of 358 entries, Apache-2.0; 357 loaded, the built-in RDP client excluded): executable names, install paths, service names,
  registry keys, event providers and domains for every tool LOLRMM lists. `roguermm catalog update` refreshes it;
  that is the only network call RogueRMM can make, and only when you run it.
- **The curated knowledge base** (`src/roguermm/kb/rmm/*.yml`, one file per Full-depth tool): sharper detection keys,
  every artifact with its status (`lab`, `verified`, `unverified`), ATT&CK capabilities and remediation steps.
  Schema: [KNOWLEDGE-BASE.md](KNOWLEDGE-BASE.md).

Detection keys and what they are matched against:

| Key | Matched against |
|---|---|
| `service_names` | service key names (a capture group can pull out an instance ID) |
| `image_paths` | service ImagePath, Run commands, any executable path |
| `executables` | Prefetch, Amcache, BAM, 4688 / Sysmon images, files on disk |
| `uninstall_names` | Uninstall DisplayName |
| `paths` | install folders |
| `event_providers` | event log provider names |
| `domains` | DNS and network destinations |
| `artifact_names` | config files that name the tool in any folder (`*.msh`, `client32.ini`): finds renamed agents |
| `products` | the PE Product name in Amcache or Sysmon 1 (`MeshCentral Agent`): finds renamed binaries |

Each tool is analysed at one of three depths:

| Depth | Tools | What it adds |
|---|---|---|
| **Full** | ScreenConnect, AnyDesk, TeamViewer, LogMeIn, Atera, Splashtop, SimpleHelp, NetSupport Manager, RustDesk, MeshAgent / MeshCentral, Action1, PDQ Deploy | a dedicated parser for the tool's own logs and config (stage 5) |
| **Standard** | LOLRMM tools with known log files | a generic log miner pulls IPs, e-mails and session lines from those logs |
| **Generic** | every other LOLRMM tool | detection and every generic hunt |

## 6. Stage 4: detect RMM instances

Every artifact in the model is matched against every tool. A match is a **Hit**:

| Hit kind | From |
|---|---|
| `service`, `service_install` | SYSTEM services, 7045 / 4697 |
| `uninstall`, `msi_install` | Uninstall keys, MsiInstaller events |
| `run`, `task` | Run keys, scheduled tasks |
| `bam`, `amcache`, `prefetch` | execution artifacts |
| `file` | the file index (binaries and config files) |
| `process` | 4688 / Sysmon 1 |
| `vendor_event` | events written by the tool itself |
| `dns` | Sysmon 22 and other network evidence |

Each hit is **strong** (a tool-specific name, path, service, config file or Product) or **weak** (a generic name
such as `client32.exe` with nothing else). Weak hits alone never make a detection.

Hits are then grouped into **instances**. A tool can have more than one instance on a host (two ScreenConnect
instance IDs, two AnyDesk configs); where the tool has an instance ID, hits are grouped by it. Hits without an ID
join the best-evidenced instance of that tool. Tools that LOLRMM lists twice (NinjaRMM and NinjaOne...) are folded
together.

For each instance RogueRMM works out:

- **Mode:** `service`, `installed`, `portable`, `run key`... from the kinds of hits.
- **First seen / last seen:** the earliest and latest hit. Files whose created and modified times are identical
  whole seconds and much older than any other trace are vendor build stamps, not install times, and are skipped
  (lab round 3). Last seen also includes the tool's own sessions, commands and pushes.
- **Users:** from BAM, NTUSER Run keys and user-profile paths.

## 7. Stage 5: read each tool's own artifacts

For Full-depth tools a dedicated parser reads the tool's own config files, logs, registry keys and events. It
returns a `ToolDetail`:

| Field | Meaning |
|---|---|
| `controllers` | who controls it: server / relay (with port and hosting), tenant, account e-mail, remote ID, remote IP |
| `sessions` | start, end, remote ID or IP, operator account, auth type, direction |
| `commands` | what the operator ran: `operator`, `session-program` (seen in Prefetch during a session), `package`, `config` |
| `transfers` | files moved, with direction (to or from the endpoint) |
| `deployments` | pushes made from this host (deployment consoles: PDQ Deploy) |
| `settings` | notable configuration: unattended access, hidden UI, install source, installing account... |
| `persistence` | extra persistence the tool set up |
| `notes` | anything odd the parser noticed (renamed files, staged installs, mismatched servers) |

What each parser reads, in short (the full list with sources is in [RMM-ARTIFACTS.md](RMM-ARTIFACTS.md)):

| Tool | Main sources |
|---|---|
| ScreenConnect | service ImagePath query string (relay host, port, instance key, Company / Site), `user.config` (hidden UI), Application events (session and command lines), Temp folder (pushed files) |
| AnyDesk | `ad_svc.trace` / `ad.trace`, `connection_trace.txt`, `file_transfer_trace.txt`, `system.conf` and `service.conf` (unattended password set, ID) |
| TeamViewer | `Connections_incoming.txt`, `TeamViewer<ver>_Logfile.log` (sessions, transfers, the operator's IP from UDP punch lines), registry (account, unattended) |
| LogMeIn / Atera / Splashtop | host logs, agent logs and registry (account, tenant, sessions) |
| SimpleHelp | `serviceconfig.xml` (`ConnectTo` server), logs |
| NetSupport Manager | `client32.ini` (gateway, `SysTray=0` / `silent=1`), `NSM.LIC` |
| RustDesk | `RustDesk2.toml` (custom ID / relay server), `RustDesk.toml` (password set), logs (sessions, transfers) |
| MeshAgent / MeshCentral | `.msh` (server), `HKLM\SOFTWARE\Open Source\<service>` (MeshServerUrl, IDs), `-fullinstall` (staging folder), `--installedByUser` (installing account), `\MeshUserTask` 4698 (Admin or User Shell), the `-b64exec` helper's process tree (typed commands) |
| Action1 | `HKLM\SOFTWARE\WOW6432Node\Action1` (tenant), agent log (server, version, console scripts vs built-in inventory), `first_install` |
| PDQ Deploy | console: `Database.db` (every push, its targets and status, converted to UTC), audit log (package commands), console summary (license e-mail); target: 7045 `PDQDeployRunner-<n>`, 5140 / 4624 (console IP), the runner's process tree |

Standard-depth tools get the **log miner** instead: it reads the tool's known log files and pulls out IP addresses,
e-mail addresses and session-like lines.

## 8. Stage 6: hunt

Hunts are rules over the instances and the surrounding Windows evidence. Every detected tool, at any depth, gets
every generic hunt; hunts over `ToolDetail` run for any tool whose parser filled one. Each **finding** has:

- an ID (`RR-P01`), a title and a description;
- a **severity** (`high`, `medium`, `low`, `info`) and a **confidence** (`confirmed`, `likely`, `possible`);
- ATT&CK technique IDs (pinned to Enterprise 20.1);
- the exact evidence: file, registry key or event record, for every claim.

| Family | Looks for | Examples |
|---|---|---|
| **D** Delivery | how the tool arrived | installer from Downloads or Temp (RR-D01), lure names like `invitation.ClientSetup.msi` (RR-D02), started by a script host (RR-D03), victim-assisted support session first (RR-D04) |
| **P** Persistence | how it stays | service (RR-P01), portable from a user folder (RR-P02), daisy chain: tool B installed by tool A (RR-P03), several tools on one host (RR-P04), unattended access (RR-P05), Run key or task (RR-P06), inbound firewall rule (RR-P07) |
| **C** Controller | who it answers to | not on your allowlist (RR-C01), trial cloud instance (RR-C02), free-mail account (RR-C03), several tenants (RR-C04), self-hosted server or bare IP (RR-C05) |
| **H** Hands-on | what the operator did | shell spawned by the agent (RR-H01), commands (RR-H02), file pushed then run (RR-H03), attacker tooling (RR-H04), files pulled out (RR-H05), sessions (RR-H06), programs run during a session (RR-H08), pushes from a deployment console (RR-H09), mass push to 10+ hosts in an hour (RR-H10) |
| **S** Stealth | hiding it | hidden from Programs (RR-S01), renamed binary or service (RR-S02), Defender tampering (RR-S03), logs cleared (RR-S04), hidden tray and banner (RR-S06), SafeBoot / LSA persistence (RR-S07), double extensions (RR-S08) |
| **I** Impact | damage | accounts created (RR-I01), security services stopped or recovery blocked (RR-I02), fake credential prompts (RR-I03) |

Hunts are written to avoid the false positives the lab rounds found. Two examples:

- An agent's own inventory scripts are kept apart from console scripts. Action1's built-in queries are one info
  line, not 48 high findings.
- MeshCentral's 5-minute idle-time poll is recognised as background, not as a shell.

## 9. Stage 7: verdict, story, ATT&CK, pivots, playbook

**Verdict** (`build_verdict`):

| Verdict | Rule |
|---|---|
| **ROGUE RMM** | at least one high-severity finding from the abuse signals: not allowlisted (RR-C01), several tenants (RR-C04), lure (RR-D02), script-delivered (RR-D03), hidden or renamed (RR-S01, RR-S02), extra persistence (RR-S07), agent shells and commands (RR-H01, RR-H02), attacker tooling (RR-H04), exfiltration (RR-H05), unattended access (RR-P05), defence tampering and log clearing (RR-S03, RR-S04), accounts or fake prompts (RR-I01, RR-I03) |
| **AUTHORIZED ONLY** | `--allow` was given and every instance and controller is on it, with no abuse signal |
| **REVIEW** | RMM tools found, nothing high-severity |
| **NO RMM** | no instance. Read the Evidence Coverage: a missing log means "not seen", not "not there" |

**Activity Summary (story):** a time-ordered narrative, each line labelled `confirmed`, `likely` or `possible`: when
each tool appeared, who controls it, what the operator ran, possible daisy chains (tool B appearing soon after tool
A), and the **gaps** that limit what can be said (for example "no process creation events").

**ATT&CK mapping:** every technique from every finding plus the remote-access technique of every detected tool,
grouped by tactic.

**IOCs / Pivots:** servers, IPs, tenants, account e-mails, remote IDs, service names, paths, hashes, and, for a
deployment console, every host it pushed to. Written to `pivots.csv` for your threat-intel platform.

**Playbook** (`build_playbook`, commands from `engine/commands.py`): five sections, each step with a reason and
ready-made PowerShell and CMD commands that RogueRMM prints but never runs:

| Section | Examples |
|---|---|
| Preserve | save hives and logs first; copy each tool's folder with `robocopy` keeping times |
| Contain | isolate the host; block each tool's binary outbound; block its controller |
| Eradicate | stop and delete the service, remove Run keys and tasks, uninstall, remove leftovers |
| Recover | reset the passwords of accounts used while the RMM was present; re-image if there was hands-on activity; allow only approved RMM tools from now on |
| Mistakes to avoid | for example, uninstalling first: the agent's logs and config (who controlled it, what they did) disappear |

**Fleet hunts** (`engine/fleet.py`): KQL for Defender XDR / Sentinel and SPL for Splunk, built from this host's
tools, controllers and service names, to find the same thing on other machines.

## 10. Stage 8: the output

**In the terminal**, top to bottom:

1. header: version, ATT&CK and LOLRMM versions, host, OS, time zone;
2. the **verdict** banner;
3. **RMM Tools**: tool, mode, controller, allowed, first / last seen (UTC), users, depth;
4. per-tool activity: sessions, commands, files, pushes;
5. **Findings** (15 by default; `--max-findings 0` shows all);
6. **MITRE ATT&CK Mapping**, **Activity Summary**, **IOCs / Pivots**, **Immediate Actions**, **Evidence Gaps**;
7. the **Key Summary**: one screen to paste into a ticket.

**Files** (in `--out`): `report.html` (everything, one offline file), `report.md`, `report.json` (schema
`roguermm.report/0.3`), `timeline.csv`, `pivots.csv`, `summary.txt`, `fleet-hunts.md`.

## 11. Worked example: the demo host FIN-WS11

The release zip ships a fictional host, `examples\FIN-WS11`. Its hives and files are generated and its
"executables" are text placeholders. The story it encodes: user `k.lee` ran a NetSupport RAT kit from AppData, and
the operator then layered four more RMM tools.

```powershell
.\roguermm.exe triage --root examples\FIN-WS11
```

**Stage 2 (load).** The progress lines show what was found:

```
  parsed SOFTWARE C\Windows\System32\config\SOFTWARE (0 records)
  parsed SYSTEM C\Windows\System32\config\SYSTEM (4 records)
  parsed NTUSER.DAT k.lee (1 records)
  parsed file index (9 records)
  parsed 1 event logs (0 records)
```

**Verdict.** RR-H02 (operator commands) is a high-severity abuse signal, so the host is ROGUE RMM:

```
 ROGUE RMM   Suspicious RMM activity: Operator ran 2 command script(s) through Action1
  Tools: NetSupport Manager, Action1, SimpleHelp, RustDesk, MeshAgent (MeshCentral). High-severity findings: 2.
```

**Stages 4 and 5 (detect and parse).** Five instances, each with its controller from the tool's own config:

| Tool | How it was detected | Controller, from |
|---|---|---|
| NetSupport Manager | `client32.exe` in `AppData\Roaming\WinStore` started by an HKCU Run key: portable, user k.lee | `client32.ini` gateway `gw.example.org:443` |
| Action1 | service `A1Agent` | tenant ID from the Action1 registry key |
| SimpleHelp | service `Remote Access Service` | `serviceconfig.xml` server `192.0.2.25:80` |
| RustDesk | service `RustDesk` | `RustDesk2.toml` custom server `203.0.113.120:21116` |
| MeshAgent | service **`WinUpdateSvc`**: not a Mesh name, but it runs the agent from the folder holding the `.msh` | `.msh` server `mesh.example.test:4443` |

The Action1 parser also found the operator's commands in its scripts folder and log:

```
Action1 sessions 0, commands 2, files 0 (times UTC)
  03-07 09:02  > Start-Process msiexec.exe -ArgumentList "/i C:\Windows\Action1\scripts\invitation.ClientSetup.msi /qn"
  03-07 09:02  > 2026-03-07 09:02:11 Deploying package invitation.ClientSetup.msi (job 42)
```

**Stage 6 (hunt).** 17 findings. The top ones:

```
HIGH | RR-P04 | 5 remote-access tools on one host
HIGH | RR-H02 | Operator ran 2 command script(s) through Action1
HIGH | RR-P01 | SimpleHelp runs as a Windows service
HIGH | RR-P01 | MeshAgent (MeshCentral) runs as a Windows service
HIGH | RR-S02 | MeshAgent (MeshCentral): renamed MeshAgent service 'WinUpdateSvc'
MED  | RR-P02 | NetSupport Manager ran from a user-writable folder (portable)
MED  | RR-P06 | NetSupport Manager starts at logon (Run key)
```

Each finding's Artifact column points at the exact key or file, for example
`C\Windows\System32\config\SYSTEM [ControlSet001\Services\WinUpdateSvc]`.

**Stage 7 (story).** The Activity Summary puts it in order and says how sure each line is:

```
 likely    03-07 08:30 NetSupport Manager present (portable, run key), user(s) k.lee
 confirmed 03-07 08:30 NetSupport Manager is controlled by gw.example.org:443 (self-hosted).
 confirmed 03-07 09:00 Action1 present (service)
 possible  03-07 09:00 Action1 appeared 30 min after NetSupport Manager (possible daisy chain).
 confirmed 03-07 09:02 Operator ran through Action1: Start-Process msiexec.exe ...
 gap                   No process creation events (4688 auditing off or Sysmon absent): which process installed
                       each RMM, and what its operators ran, cannot be shown from logs.
```

The `gap` line matters: this demo has no Security log, so RogueRMM says what it cannot see rather than implying
nothing happened.

**Stage 7 (playbook).** The first Immediate Actions, with commands to copy:

```
 1. Copy the NetSupport Manager folder C:\Users\k.lee\AppData\Roaming\WinStore
    PS> robocopy "C:\Users\k.lee\AppData\Roaming\WinStore" "<EVIDENCE>\WinStore" /E /COPY:DAT /DCOPY:T /R:1 /W:1
 3. Isolate the host (EDR network isolation or NAC).
    PS> Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Block
 4. Block outbound traffic for C:\Users\k.lee\AppData\Roaming\WinStore\client32.exe (abuse indicators)
    PS> New-NetFirewallRule -DisplayName 'RogueRMM block client32.exe' -Direction Outbound -Program '...' -Action Block
```

**Key Summary.** The last screen, also written to `summary.txt`:

```
 Verdict    ROGUE RMM: Suspicious RMM activity: Operator ran 2 command script(s) through Action1
 Counts     5 RMM tool(s); findings 5 high, 12 medium, 0 low
 Block      gw.example.org:443, 192.0.2.25:80, 203.0.113.120:21116/21117, mesh.example.test:4443
 Hunt for   tenant 7f1c2a3b-...; service name A1Agent; service name Remote Access Service; service name WinUpdateSvc
 Do first   1. Save the registry hives and event logs before changing anything ...
 Gaps       System empty, Security missing, Application missing, Microsoft-Windows-Sysmon/Operational missing
```

Open `report.html` for the full findings with evidence, the ATT&CK matrix, the timeline, the playbook in all five
sections and the fleet-hunt queries.

**With an allowlist.** If SimpleHelp at `192.0.2.25` were your IT team's, list it in an allowlist file and run again
with `--allow allowlist.yml`. Its findings then say "allowed", and only the other tools drive the verdict. See the README
section [Allowlist](../README.md#allowlist-telling-roguermm-what-is-approved).

## 12. Design rules

| Rule | Why |
|---|---|
| Read-only, no network | safe on evidence and in air-gapped labs; commands are printed, never run |
| Every claim has evidence | each finding names the file, key or event record so it can be checked by hand |
| Confidence on every story line | `confirmed`, `likely` (for example, Prefetch says when, not who), `possible` |
| Say what is missing | the coverage report and `gap` lines turn "not seen" into a stated limit |
| UTC everywhere | every time in every output is UTC and labelled so |
| Secrets stay out | passwords, keys and install tokens on command lines are masked; stored RMM passwords are reported as "set" |
| Evidence is hostile | the HTML escapes everything from the host and loads nothing from the internet |
| One bad artifact never sinks the run | each parser failure becomes a warning in the report |

## 13. How it is tested

- **234 automated tests** run against fictional hosts built in code (`tests/builders/`). Hives and event logs are
  generated; executables exist only in memory so test data never trips antivirus. Every value is invented: RFC 5737
  documentation IPs, `.test` domains, made-up accounts.
- **Fictional hosts** (all in `tests/builders/`, nothing from a real machine):

  | Host | What it holds | Built in |
  |---|---|---|
  | CTL-FIN-WS07 | ScreenConnect with a lure installer, attacker tooling, a renamed AnyDesk, a hidden task | `hosts.py`, `rich_host.py` |
  | OPS-SRV02 | AnyDesk, TeamViewer, LogMeIn, Atera and Splashtop | `tools_host.py` |
  | FIN-WS11 | SimpleHelp, a NetSupport RAT kit, RustDesk, a renamed MeshAgent, Action1 (the demo host) | `top10_host.py` |
  | LAB-WS01 to LAB-WS04 | AnyDesk, TeamViewer, RustDesk and Action1 files in the exact formats seen in lab rounds 1-4, with invented values | `*_lab_host.py` |
  | MESH-WS05 | MeshCentral install, Admin and User Shells, firewall rule, renamed copy | `mesh_pdq_hosts.py` |
  | PDQ-CON01, PDQ-SRV02 | a PDQ Deploy console with a mass push, and one of its targets | `mesh_pdq_hosts.py` |

  To try one yourself, write the demo host with `python scripts\make_demo.py examples\FIN-WS11` (the release zip
  already includes it).
- **Lab rounds**: each Full tool is installed on a throwaway VM, used the way an attacker would, collected with
  `scripts/lab/collect_lab.ps1`, triaged, and compared line by line with a written journal. Every gap became a fix
  and a test. Done so far: baseline, AnyDesk 9.8.5, TeamViewer 15.84.6, RustDesk 1.5.3, Action1 6.1 and MeshCentral.
  Plans and results: [LAB-VALIDATION.md](LAB-VALIDATION.md).
- **Release smoke test**: `scripts/smoke_test.py` runs 14 checks against `roguermm.exe` from the release zip,
  including a full triage of the demo host.

## 14. Limits

- **Windows hosts only**, one host per run (fleet-wide hunting is done with the generated KQL / SPL).
- **What is not collected cannot be found.** Without Security 4688 or Sysmon, the process tree and what operators
  typed are invisible; RogueRMM says so in the gaps.
- **Seven Full tools are not lab-tested yet** (ScreenConnect, LogMeIn, Atera, Splashtop, SimpleHelp, NetSupport
  Manager, PDQ Deploy). Their artifact notes mark what is still unverified.
- **The 345 Standard and Generic tools are not tested one by one.** They are matched with the executable names,
  paths, services and domains LOLRMM publishes; the matching engine is tested, and a wrong or missing LOLRMM entry
  means a missed or weaker match. 36 of them are listed only by domain, so they are found only in DNS records.
- **Vendor log formats change.** A new agent version can move or reword a log line; detection still works from
  services, files and execution artifacts, but session details may be missed until the parser is updated.
- **Text logs without a zone** are read as UTC.
