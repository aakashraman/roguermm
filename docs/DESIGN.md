# RogueRMM - Design (draft 0.1, 2026-11-29)

**RogueRMM: Threat Hunting & Incident Response for Abused RMM Tools**

> Name confirmed 2026-11-29. Status: phase 0 committed (6e9528b); phase 1 (generic engine) built.
> The package, CLI and repo name is `roguermm`; the full name appears in the README title, the
> CLI banner, `--help` and the report header.

RogueRMM is an open-source DFIR and threat-hunting triage tool for abused Remote Monitoring and
Management (RMM) and remote-access software on Windows. You point it at a live host, a KAPE or
Velociraptor triage folder, or a mounted disk image. It then:

1. Finds every RMM or remote-access tool on the host, installed or portable, running or removed.
2. Parses each tool's own logs and config, not only its presence. It pulls out sessions, remote IDs,
   IPs, accounts, authentication type, file transfers and commands.
3. Names the controller: the tenant, relay, instance, account or ID that owns the agent. It then
   checks that controller against your allowlist of approved MSPs.
4. Correlates the tool with Windows artifacts (event logs, registry, Prefetch, Amcache, browser
   downloads) to rebuild the attack story: delivery, install, persistence, sessions, hands-on
   activity, defence impairment.
5. Maps every finding to MITRE ATT&CK (pinned to v20.1) using the artifact that proves it. It also
   shows which techniques the tool can do but where nothing has been found yet ("look for").
6. Hands the responder a pivot pack (IOCs plus ready-made fleet hunt queries) and an
   evidence-specific Preserve, Contain, Eradicate and Recover playbook.

It ships as a single Windows executable and as a Python package with the same CLI. It is read-only:
it never stops services, uninstalls software or changes the host. Remediation steps are printed as
suggestions only.

---

## 1. Why another tool: prior art and the gap

Researched 2026-11-29.

| Project | What it does | What it leaves open |
|---|---|---|
| **RMM Hunter** (MDP-Studio/rmm-hunter, Apache-2.0, pre-1.0, 0 stars) | Live Windows scanner covering 10 RMMs plus LOTL and Defender health. Gives a clean, needs_review or high_risk verdict. Electron GUI, Watch mode, AI explanations, STIX/MISP export. | Vendor logs are only **listed** (path plus a "connection_log" role from the filename). Their content is never parsed: no sessions, IDs, IPs, transfers, commands, relay or tenant. KAPE import is a keyword match over already-parsed CSVs. ATT&CK is a static tag per rule category (mostly T1219 and T1543.003). No daisy-chain detection, no controller attribution, no IR playbook. Its question is "is something here?" |
| **LOLRMM** (magicsword-io, about 358 tools) | YAML catalog of RMM and RAT tools, with artifacts and generated Sigma rules | Reference data only: no collector or parser. **RogueRMM uses it as its long-tail catalog.** |
| jischell-msft/RemoteManagementMonitoringTools | Artifact notes for 75 RMMs, KQL | Archived (continued at jschell); documentation only |
| Yamato-Security juntei #217 | Proposal to parse AnyDesk, ScreenConnect, RustDesk, Splashtop and Atera logs into session rows | Open backlog issue, not implemented |
| Splunk, Elastic and Sentinel content | Process, named-pipe and DNS rules | Need a SIEM and live telemetry. No offline forensics, no controller attribution |
| Huntress RMM Guard | Commercial managed detection of rogue RMM | Closed source, needs the agent |

**RogueRMM's question is different: who controlled this RMM, what did they do with it, which
ATT&CK techniques does the evidence prove, what should I pivot on, and what do I do now?**

| | RMM Hunter | RogueRMM |
|---|---|---|
| Vendor logs | Existence only | Parsed into sessions, transfers, commands and config changes |
| Controller attribution | No | Per tool: ScreenConnect relay host, port and key; Atera account ID and e-mail; Splashtop team owner; MeshServer; SimpleHelp server; NetSupport gateway; RustDesk relay; AnyDesk and TeamViewer remote IDs |
| Authorized vs rogue | Program Files path means review | Allowlist of *your* MSP identities (relay, tenant, account), so a legitimate tool controlled by someone else is still caught |
| Evidence source | Live PowerShell collector | Offline raw parsing (hives, EVTX, vendor logs) from any root. Live mode collects first, then parses (preserves evidence) |
| ATT&CK | Static per rule | Per finding, evidence-backed, plus a capability "look for" overlay; validated against ATT&CK STIX v20.1 |
| Chains | No | RMM A installs RMM B (daisy chain), lure to installer to service to session to hands-on |
| IR guidance | Generic next steps | Host-specific Preserve, Contain, Eradicate and Recover, with exact service names, paths, firewall rules, tenant revocation and credential-reset scope |
| Fleet scoping | No | Pivot pack plus generated KQL, SPL, ES\|QL and Velociraptor queries |

---

## 2. Inputs

```
roguermm triage --root E:\                      # mounted image (Arsenal, FTK Imager, VHDX)
roguermm triage --root C:\Cases\HOST01\C        # KAPE / Velociraptor / collect.ps1 triage folder
roguermm triage --live --out C:\Cases\HOST01    # collect from this host first (admin), then parse
roguermm triage --root ... --ez-csv C:\Cases\HOST01\ez   # optional: enrich with EZ tools CSV output
roguermm triage --root ... --allow config\allowlist.yml  # approved RMMs and MSP identities
```

* **Root resolver:** finds the Windows root (`Windows\System32\config`), all user profiles and their
  hives, `winevt\Logs`, Prefetch, Amcache, ProgramData, Program Files and Temp. It uses the same
  layout USBHawk already accepts.
* **Live mode:** runs a bundled collector (reg save, wevtutil epl, vendor log copy, hashes) into
  `--out`, then parses that copy. **Evidence preservation comes first**, as the IR guidance says.
* **Allowlist:** `allowlist.yml` lists approved tools and **their legitimate controller identities**,
  for example `screenconnect: relay: [support.mymsp.com]` or `atera: account_id: [...]`. This is the
  quickest way to separate the MSP's ScreenConnect from the attacker's ScreenConnect.

---

## 3. Architecture

```
                ┌───────────── evidence root (live copy / triage / image) ─────────────┐
                │ hives  EVTX  Prefetch  Amcache  ProgramData  Program Files  Users\*  │
                └───────────────────────────────┬──────────────────────────────────────┘
                                                │
        ┌───────────────────────────────────────┼──────────────────────────────────┐
        ▼                                       ▼                                  ▼
 Windows artifact layer                 RMM knowledge base                  Long-tail catalog
 (generic parsers)                      rmm/<tool>.yml (curated)            catalog/lolrmm.json
  services, uninstall, Run,             names, exe, services, paths,        (generated from LOLRMM:
  BAM, UserAssist, ShimCache,           logs + parser, controller fields,    presence only, ~260 RMMs)
  Amcache, Prefetch, tasks,             capabilities -> ATT&CK,
  EVTX (System, Security, App,          remediation hints, LOLRMM ref
  PowerShell, Sysmon, Defender,
  TaskScheduler), browser downloads
        │                                       │
        └──────────────┬────────────────────────┘
                       ▼
          Tool parsers  parsers/rmm/<tool>.py  ->  normalized records:
          Installation, Controller, Session, FileTransfer, Command, ConfigChange
                       ▼
          Correlation engine -> "RMM instance" (tool + controller + mode + first/last seen)
          + attached Windows evidence + merged UTC timeline
                       ▼
          Hunts (rules RR-xxx) -> Findings (severity, confidence, ATT&CK, evidence refs)
                       ▼
          Report: HTML (single file) | Markdown | JSON | CSV timeline | JSONL (SOF-ELK) |
                  pivots.csv | hunt queries | IR playbook
```

**Normalized record model.** Every record carries `tool`, `instance_id`, `ts_utc`, `source`
(file plus line or record ID) and `raw`.

| Record | Key fields |
|---|---|
| Installation | mode (service, portable, ClickOnce), path, version, first_seen, installer path and parent, MSI product, signer, hash |
| Controller | kind (relay, tenant, account, id, server), value, port, extra (ScreenConnect key, company `c=` field), authorized? |
| Session | start, end, direction, remote_id, remote_ip, remote_host, account, auth_type (User, Passwd, Token...), feature (desktop, terminal, file, ...) |
| FileTransfer | ts, direction (to_endpoint, from_endpoint), path, size, status, session ref |
| Command | ts, text, output (if logged), via (log or 4688), parent process |
| ConfigChange | ts, what (unattended password set, branding hidden, service start type...), value |

---

## 4. Windows artifacts used for context (all tools)

| Artifact | Used for |
|---|---|
| SYSTEM: Services | Agent service, ImagePath (ScreenConnect query string!), start type, account |
| SOFTWARE and NTUSER: Uninstall | Install date, version, `SystemComponent=1` (hidden from Programs) |
| SOFTWARE: vendor keys | TeamViewer ID, Atera AlphaAgent (AccountId and e-mail), Splashtop ClientInfo, Usoris (Remote Utilities) |
| NTUSER: Run, RunOnce, UserAssist; SYSTEM: BAM/DAM | Portable launches, per-user execution with times |
| AppCompatCache (ShimCache), Amcache.hve | Existence and execution, SHA1, original file name (renamed binaries) |
| Prefetch | Run count, last 8 run times, loaded files (portable RMM, tools dropped after a session) |
| Scheduled tasks (XML plus TaskScheduler/Operational 106, 140, 141, 200) | Task-based persistence and re-install |
| System 7045, 7036, 7040; Security 4697 | Service install, state changes, start-type changes |
| Security 4624 (types 2, 3, 10), 4688, 4720, 4732, 4672, 1102 | Logons around sessions, process lineage, account creation, log clearing |
| Application: MsiInstaller 1033, 11707, 1040, 1042; vendor providers (ScreenConnect Client, Splashtop) | Install time and product; session, command and transfer events |
| Windows PowerShell 400 and 600; PowerShell/Operational 4103 and 4104 | Commands and scripts run through the agent |
| Sysmon 1, 3, 11, 22 (if present) | Parent chain, relay connections, file drops, DNS for relay domains |
| Defender/Operational 1116, 1117, 5001, 5007 | Detections and tampering around sessions |
| Browser history (Chrome, Edge, Firefox downloads) | **Where the installer came from**: lure URL, GitHub page, ScreenConnect download link |
| `Zone.Identifier` ADS (live or NTFS mount) | Download origin of installers |
| SRUM (via EZ `SrumECmd` CSV, optional) | Bytes sent by the RMM process (exfil sizing) |

**Coverage report:** the report always lists which sources were missing, for example "Security
4688 auditing off" or "no Sysmon". Silence then never reads as "nothing happened".

---

## 5. Tool coverage: every detected tool gets the full analysis

**Rule: any RMM the scan finds, from the 358 in LOLRMM plus our curated ones, gets the same four
outputs.** These are (1) tool found, with how and where, (2) interesting forensic artifacts,
(3) what RogueRMM thinks happened, with ATT&CK, and (4) a Contain, Eradicate and Recover playbook.
The difference between tools is only **how detailed** sections 2 and 3 are.

LOLRMM snapshot measured 2026-11-29 (358 tools: 262 RMM, 96 RAT). Number of tools with each field
filled in:

| Field | Tools | Used for |
|---|---|---|
| PEMetadata (file name, OriginalFileName) | 352 | detection, renamed-binary check |
| InstallationPaths | 318 | detection, eradication paths |
| Network domains | 248 | relay and controller pivots, block list, DNS/Sysmon/SRUM hits |
| Disk artifacts (logs, configs) | 111 | which vendor files to collect and mine |
| Registry | 63 | detection, config, eradication |
| EventLog | 60 | vendor events, service names |
| Service names | 45 | detection, eradication |
| Capabilities | 113 | ATT&CK "look for" overlay |

LOLRMM is excellent for **finding** tools but thin on **logs** (111 of 358), and some popular tools
are nearly empty there. LogMeIn, for example, lists only domains. That is why there are three
analysis depths:

| Depth | Tools | Sections 2 and 3 contain |
|---|---|---|
| **Full** (curated knowledge base + dedicated parser) | Top 10 most abused plus the SANS poster tools: ScreenConnect, AnyDesk, TeamViewer, **LogMeIn**, Atera, Splashtop, SimpleHelp, NetSupport Manager, RustDesk, MeshAgent, Action1, PDQ Deploy (see section 11) | Controller identity, exact sessions (start, end, remote ID, IP, account, auth type), file transfers with direction, commands (text where logged), config changes, plus everything in Standard |
| **Standard** (LOLRMM entry with Disk, EventLog or Registry artifacts, plus the generic log miner) | about 110 more | Everything in Generic, plus the vendor files LOLRMM lists, collected and **mined**: timestamps, IPs, e-mails, IDs, URLs and hostnames, plus connect, disconnect, transfer, command and auth keyword lines, ranked into "interesting lines" |
| **Generic** (any LOLRMM tool) | all 358 | Install time and mode, installer and provenance, persistence, execution history, child processes, network to LOLRMM domains, files created while it was present, Defender and log tampering around it |

**The generic Windows correlation runs for every tool, whatever its depth.** It answers most of
the IR questions from the course material: when it was installed or first run, by whom and from
what, installed or portable, whether there is persistence, what it spawned, and what changed
around it. These sources work the same for any executable:

* **Detection:** service ImagePath, Uninstall DisplayName or Publisher, Prefetch, Amcache (with
  SHA1 and OriginalFileName), ShimCache, BAM, UserAssist, scheduled tasks, Run keys, LOLRMM
  install paths on disk, MSI 1033/11707 product names, 7045 and 4697, 4688 and Sysmon 1
  image names, Sysmon 22 and SRUM against LOLRMM domains.
* **Story:** an "activity window" per tool (first to last evidence). Inside it: logons (4624
  types 2, 3, 10), shells and scripts whose parent is the tool (4688, Sysmon 1, PowerShell 400
  HostApplication), new executables and their execution (Prefetch, Amcache), new services, tasks
  and accounts, Defender changes, log clearing, and other RMMs installed (daisy chain).

**Catalog updates:** `roguermm catalog update` refreshes the snapshot from
`https://lolrmm.io/api/rmm_tools.json` (with the user's OK; the tool is otherwise offline). Each
release bundles a dated snapshot, so runs are reproducible and work air-gapped. Curated
`rmm/<tool>.yml` entries **override and extend** the LOLRMM entry for the same tool, which is where
our verified paths go (for example LogMeIn logs and the Application 102/105/202/205 events).

### 5.0 "What happened": the narrative engine

Rule-based and deterministic, with no AI. Evidence is placed in phases: **Delivery -> Install ->
Persistence -> Access (sessions) -> Hands-on (commands, tools, discovery) -> Stealth and Defense
Impairment -> Exfiltration and Impact**. Each phase becomes one or two plain sentences with a
confidence word (confirmed, likely, possible) and footnotes to the exact artifacts. Example:

> **Confirmed:** ScreenConnect (instance `b4c1...e9`, relay `instance-k2m9p1-relay.screenconnect.com`,
> a cloud instance **not in your allowlist**) was installed as a service at 2026-03-04 14:02:11 UTC
> [7045, Uninstall]. **Likely** pushed by Action1: `action1_agent.exe` ran `msiexec` on
> `invitation_cp.ClientSetup.msi` 9 s earlier [4688], and Action1 had been installed 6 min before
> from `C:\Users\amy\Downloads` [MSI 1033, browser history]. An operator connected 3 times
> (47 min in total) [Application 100/101] and ran 6 commands, including `net group "domain admins"`
> [run.cmd]. `WebBrowserPassView.exe` was pushed and executed [201 RunElevated, Prefetch].
> **Possible:** credentials stored in the browser exposed (T1555.003).

Phases with no evidence are written as gaps, never filled by guessing: for example "No command
content: Security 4688 auditing is off and no run.cmd files remain".

Per-tool artifact matrix: see `docs/RMM-ARTIFACTS.md` (to be written from the research briefs).

### 5.1 ScreenConnect: the flagship parser (phase 1)

ScreenConnect is built first because it is the most abused tool (74.5 % of 2025 Huntress cases) and
the usual **end point of a daisy chain** (Action1, SimpleHelp, GoTo Resolve, Datto, ITarian or
wscript installs ScreenConnect). The full artifact reference is in `RMM-ARTIFACTS.md#screenconnect`.

What the parser extracts, and the question each item answers:

| Extracted | From | Answers |
|---|---|---|
| Instance ID (16 hex) | service name, folder, Uninstall DisplayName (regex, any brand) | Same ID on other hosts = the same attacker server: **the fleet pivot** |
| `e` mode, `h` relay, `p` port, `s` GUID, `k` key, `c` Company/Site/... | ImagePath query string (+ SYSTEM .LOG1/.LOG2 replay), system.config | **Who controls it**: cloud trial (`instance-xxxxxx-relay.screenconnect.com`) vs self-hosted (8041, bare IP); persistent Access vs ad-hoc Support |
| Install time and provenance | 7045, Uninstall InstallDate, MSI 1033/11707, folder creation, 4688 or Sysmon parent, browser downloads, Zone.Identifier, `%LOCALAPPDATA%\Temp\ScreenConnect\...ClientSetup.msi` | Lure? From Downloads? **Pushed by another RMM?** (daisy chain) |
| Second install | two 7045s; more than one instance ID | Support became permanent; a second attacker instance |
| Sessions | Application `ScreenConnect*` Connected and Disconnected (EID 100/101 or 0) | When the operator was on the box, and the operator name |
| Commands | EID 200 `Executed command of length`, `Windows\(System)Temp\ScreenConnect\<ver>\*run.cmd/ps1` (content!), 4688 `ClientService -> cmd /c ...run.cmd`, 4104 | **What they ran** (the files hold the text; the event only holds the length) |
| Files | EID 201 `Transferred files with action 'Run|RunElevated|...'`, `Documents\ConnectWiseControl\Files\`, Temp payloads, `user.config SendFilesDirectory` | Tools dropped and executed; folders pulled |
| Hiding | app.config tray, balloon and banner flags; `SystemComponent=1`; HideUL or hide_from_cp in BAM, Prefetch or Amcache; Backstage shell; SafeBoot\Network key; LSA package; credential provider name | Stealth (`T1564`, `T1564.003`, `T1112`) |
| Credential theft | `ScreenConnect\Temp\output.txt` (pin.exe), WebBrowserPassView | `T1056.002`, `T1555.003`, and the credential-reset scope |
| Server mode (if `App_Data` exists) | Session.db EventType 44/70/83/85/86, security.db logins, User.xml new admin, App_Extensions web shells, `SetupWizard.aspx/` | CVE-2024-1709 (`T1190`, `T1505.003`, `T1136`), technician-side abuse |

The same pattern then repeats for every tool: **instance -> controller -> install provenance ->
sessions -> commands -> files -> hiding**. That is the knowledge-base schema each `rmm/<tool>.yml`
fills in.

---

## 6. Hunts (initial catalogue)

Every hunt has an ID, a severity, a confidence, ATT&CK technique(s) and the exact evidence. All
technique IDs are checked against ATT&CK v20.1 (revoked IDs are rejected by a unit test; for
example T1562.001 is now T1685, and T1070.001 is now T1685.005).

### Delivery and initial access
| ID | Hunt | ATT&CK |
|---|---|---|
| RR-D01 | RMM installer run from Downloads, Temp, browser cache or Outlook cache (MSI 1033 path, 4688, Prefetch, browser download, Zone.Identifier) | T1204.002, T1566.002 |
| RR-D02 | Lure-named installer (invitation, eStatement, SSA, tax, invoice, gift card, W-9, "support"...) | T1204.002, T1036 |
| RR-D03 | Installer started by wscript, cscript, mshta or a script (script-delivered RMM); not when the tool itself started that script host (process chain) | T1059.005, T1059.001 |
| RR-D04 | Victim-assisted access: Quick Assist or a portable support client, followed by an RMM install within N minutes | T1566.004, T1219.002 |
| RR-D05 | Exploited RMM server (ScreenConnect CVE-2024-1709 SetupWizard, SimpleHelp CVE-2024-57727) when server artifacts are present | T1190 |

### Install and persistence
| ID | Hunt | ATT&CK |
|---|---|---|
| RR-P01 | RMM agent service installed (anchor event: 7045 or 4697 plus the service key) | T1543.003, T1219.002 |
| RR-P02 | Portable execution from a user-writable path (no service; BAM, Prefetch, Amcache) | T1219.002 |
| RR-P03 | **Daisy chain:** RMM B installed by RMM A (parent process, a transfer of the installer, or install during an A session) | T1219.002, T1105, T1072 |
| RR-P04 | Two or more RMM tools on one host, or two or more installed within 24 h | T1219.002 |
| RR-P05 | Unattended access configured (AnyDesk `--set-password` or pwd hash, TeamViewer unattended, Splashtop team join) | T1133, T1098 |
| RR-P06 | RMM re-install or persistence via scheduled task or Run key | T1053.005, T1547.001 |
| RR-P07 | Inbound Windows Firewall allow rule for an RMM binary (MeshAgent -fullinstall adds one, lab round 11) | T1686.003 |

### Controller
| ID | Hunt | ATT&CK |
|---|---|---|
| RR-C01 | Controller (relay, tenant, account, ID) not in the allowlist | T1219.002 |
| RR-C02 | ScreenConnect instance on vendor cloud (`*.screenconnect.com` relay) that is not yours: a typical trial-instance abuse | T1219.002, T1583 |
| RR-C03 | Controller e-mail on a free-mail domain, or a tenant created minutes before install | T1585 |
| RR-C04 | More than one instance or tenant of the same tool on one host (for example two ScreenConnect instance IDs) | T1219.002 |
| RR-C05 | Self-hosted relay on a non-standard port or bare IP (ScreenConnect 8041), or a tool's own server not in the allowlist (SimpleHelp, NetSupport gateway, RustDesk, MeshCentral); one finding per host | T1219.002, T1571 |
| RR-C06 | Suspicious ScreenConnect `c=` Company or Site values, or values that don't match the organisation | T1219.002 |

### Hands-on activity
| ID | Hunt | ATT&CK |
|---|---|---|
| RR-H01 | Shell or script engine spawned by an RMM agent process. An agent's own stdin script runner (Action1 `-Command -`) is one line, judged by the tool's log: info (built-in only), high (console script), medium (no log) | T1059.001, T1059.003 |
| RR-H02 | Commands in vendor logs (ScreenConnect, Atera interactive log, Remote Utilities terminal) with discovery content (whoami, nltest, net group "domain admins"...) | T1059, T1082, T1087.002, T1482 |
| RR-H03 | File pushed to the endpoint through the RMM, then executed (transfer path matched to Prefetch, 4688 or Amcache) | T1105, T1204.002 |
| RR-H04 | Known attacker tooling moved through the RMM (rclone, MEGA, ngrok, netscan, PsExec, mimikatz, WebBrowserPassView, HideUL, fake PIN prompt...) | T1105, T1588.002 |
| RR-H05 | Files pulled from the endpoint (upload direction), sized by SRUM if available | T1041 |
| RR-H06 | Session from an unknown remote ID or IP, outside business hours, or unusually long | T1219.002 |
| RR-H08 | Hands-on programs (whoami, net, nltest, cmd, powershell...) whose Prefetch run time falls inside an incoming session: likely, since Prefetch says when, not who (lab round 2) | T1033, T1059, T1082... |
| RR-H09 | This host is a deployment console (PDQ Deploy Database.db): every push with package, console user and targets; high when a package downloads something (Medusa, CISA AA25-071A) | T1072 |
| RR-H10 | One console user pushed to 10 or more hosts within an hour (CISA remote access guide) | T1072 |

### Stealth and defence impairment
| ID | Hunt | ATT&CK |
|---|---|---|
| RR-S01 | RMM hidden from Programs (`SystemComponent=1`, HideUL executed, uninstall key removed but service alive) | T1564, T1112 |
| RR-S02 | Renamed RMM binary (file name differs from OriginalFileName, product or signer), or an agent service under a Windows-like name (MeshAgent as `WinUpdateSvc`) | T1036.005, T1036.004 |
| RR-S03 | Defender tampered with, or exclusions added, around an RMM session | T1685 |
| RR-S04 | Event logs cleared, or RMM logs deleted or truncated, after a session | T1685.005, T1070.004 |
| RR-S05 | Host firewall changed to allow the RMM | T1686.003 |
| RR-S06 | Client UI hidden (ScreenConnect tray, balloon and banner off; NetSupport `SysTray=0` / `silent=1`; Backstage shell) | T1564.003 |
| RR-S07 | Extra persistence: SafeBoot\Network service key, LSA authentication package, renamed credential provider | T1112, T1543.003 |
| RR-S08 | Double-extension or file-type lure (`*.pdf.Client.exe`) | T1036.007, T1036.008 |

### Impact cues during or after sessions
| ID | Hunt | ATT&CK |
|---|---|---|
| RR-I01 | Local account created or added to Administrators during a session | T1136.001, T1098 |
| RR-I02 | Security service stopped, or recovery inhibited (vssadmin, bcdedit) | T1489, T1490 |
| RR-I03 | Fake credential prompt artifacts (pin.exe, output.txt in the ScreenConnect Temp folder) | T1056.002 |

---

## 7. ATT&CK mapping

* `attack/attack-v20.1.json` is a small subset (ID, name, tactics, URL) generated from the official
  STIX bundle by `scripts/update_attack.py`. A unit test fails if any mapped ID is missing,
  revoked or deprecated.
* **Observed** techniques are backed by at least one artifact; the report shows the artifact and
  the reason.
* **Capability** techniques ("look for") come from the tool's YAML: for example Atera can run
  PowerShell, so check `AgentPackageRunCommandInteractive\log.txt` and 4104. They are shown greyed
  out with the exact artifact to check, which tells the analyst what to look for next.
* Tactics as of v20.1: Initial Access, Execution, Persistence, Privilege Escalation, **Stealth
  (TA0005)**, **Defense Impairment (TA0112)**, Credential Access, Discovery, Lateral Movement,
  Collection, Command and Control, Exfiltration, Impact.

---

## 8. Report

One self-contained HTML file (no external resources), plus the same content as Markdown and JSON.

1. **Verdict per host:** Rogue RMM found, Needs review, Authorized only, or No RMM.
2. **RMM instance cards:** tool, version, mode, first and last seen, **controller**, authorized?,
   and counts of sessions, transfers and commands.
3. **Attack story:** one merged UTC timeline from delivery to impact, with source links.
4. **ATT&CK matrix:** observed vs capability, per tactic.
5. **Findings:** severity, hunt ID, description, evidence (file plus line or record ID).
6. **Pivot pack:** relay hosts, remote IDs, tenant e-mails, IPs, hashes, filenames and service names,
   plus ready-made fleet queries (MDE KQL, Splunk SPL, Elastic ES|QL, Velociraptor VQL).
7. **IR playbook** (suggested, never executed):
   * **Preserve:** exact files, keys and logs to copy before anything is removed.
   * **Contain:** isolate the host; a firewall rule for the exact agent path; block the specific
     relay or instance; revoke the tenant, session or device registration where you own it.
   * **Eradicate:** stop and delete the exact service, uninstall string, leftover folders, every
     other RMM from the same actor, and tasks or Run keys.
   * **Recover:** credentials to reset (accounts logged on during sessions, browser-stored
     secrets if a password viewer was moved), plus application control, an allowlist and monitoring
     to stop redeployment.
   * **Common mistakes** callouts, for example uninstalling before preserving or blocking a single IP.
   * Every tool gets a playbook, whatever its depth. It is filled from what was found on the host
     (service name, ImagePath, install folder, uninstall string, Run or task entries, binary path)
     plus the tool's LOLRMM entry (all install paths, domains and ports to block). Full-depth tools
     also get the controller-specific steps: revoke the ScreenConnect instance or Atera tenant,
     block the specific relay, and reset the accounts that were logged on during sessions.
8. **Coverage and gaps:** sources missing or disabled.

### 8.1 Terminal view: the crucial artifacts without opening a file

Every `roguermm triage` run prints the essentials to the terminal, so a responder working on a jump box or over
SSH gets the quick wins straight away. The HTML report holds the full detail. Layout:

1. **Banner** (interactive terminals only, on stderr): the RogueRMM art plus one short line, "RMM threat
   hunting & incident response" and the version. The heading stays small and shows only the tool. JSON output (`--json`) is never mixed with it.
2. **Verdict line**, coloured: red ROGUE RMM, yellow REVIEW, green AUTHORIZED ONLY, grey NO RMM.
3. **RMM tools found**: one row per instance with tool, mode, **controller**, allowlisted or not, first and last
   seen, and session, command and transfer counts.
4. **Crucial artifacts**: the findings, highest severity first, each with the exact artifact and locator to open,
   a one-line reason, and its ATT&CK ID. Capped at 15 rows with a "+N more in report.html" line.
5. **What happened**: the narrative in 3 to 6 lines, each marked confirmed, likely, possible or gap.
6. **Pivots**: the IOCs to sweep the fleet with (relay hosts, instance IDs, remote IDs, IPs, hashes,
   service names).
7. **First response**: the top 3 Preserve and Contain steps, filled with this host's values.
8. **Coverage gaps**: only the missing or empty logs that matter for what was found.
9. Report file paths.

Mock (phase 1, fictional host CTL-FIN-WS07):

```
    ____                         ____  __  _____  ___
   / __ \____  ____ ___  _____  / __ \/  |/  /  |/  /
  / /_/ / __ \/ __ `/ / / / _ \/ /_/ / /|_/ / /|_/ /
 / _, _/ /_/ / /_/ / /_/ /  __/ _, _/ /  / / /  / /
/_/ |_|\____/\__, /\__,_/\___/_/ |_/_/  /_/_/  /_/
            /____/
   RMM threat hunting & incident response   v0.2.0

RogueRMM v0.2.0 | ATT&CK 20.1
Host: CTL-FIN-WS07 (corp.contoso.test)  Windows 11 Pro 23H2  tz Eastern Standard Time

VERDICT: ROGUE RMM - ScreenConnect controlled by a cloud instance that is not in your allowlist

RMM tools found
 Tool           Mode          Controller                                   Allowed  First seen (UTC)     Sessions  Cmds  Files
 ScreenConnect  service       instance-k2m9p1-relay.screenconnect.com:443  NO       2026-03-04 14:02:11  3         6     2
 AnyDesk        service       remote ID 547911884 (Passwd)                 NO       2026-03-04 13:51:40  1         -     1
 RustDesk       portable/Run  (no config found)                            NO       2026-03-04 14:02:11  -         -     -

Crucial artifacts (highest first)
 HIGH  RR-C02  ScreenConnect cloud relay not in allowlist   SYSTEM ...\Services\ScreenConnect Client (b4c1d2e3f4a5b6c7)\ImagePath  T1219.002
 HIGH  RR-S01  Hidden from Programs (SystemComponent=1)     SOFTWARE ...\Uninstall\{6A1C1B7E-...}                                 T1564
 HIGH  RR-P04  3 RMM tools installed within 11 minutes      services + Run + BAM                                                   T1219.002
 HIGH  RR-H01  cmd.exe run from ScreenConnect Temp run.cmd  Windows\Temp\ScreenConnect\25.2.4.9229\0a1b...run.cmd                 T1059.003
 MED   RR-D01  AnyDesk first run from Downloads             SYSTEM ...\bam\State\UserSettings\S-1-5-21-...-1107                   T1204.002
 MED   RR-P06  Portable RustDesk starts at logon            NTUSER (j.rivera) ...\CurrentVersion\Run "Support"                     T1547.001
 ... +4 more in report.html

What happened
 confirmed  13:50 j.rivera ran AnyDesk.exe from Downloads; 13:51 it became a service (unattended password set)
 likely     14:02 ScreenConnect (cloud instance k2m9p1) installed via msiexec 9 s after BAM shows msiexec, then hidden
 confirmed  14:05-14:52 operator sessions; 6 commands incl. net group "domain admins" (run.cmd)
 gap        no 4688 process auditing and no Application log: the installer's parent process is unknown

Pivots   relay instance-k2m9p1-relay.screenconnect.com | SC instance b4c1d2e3f4a5b6c7 | AnyDesk ID 547911884
First response
 1. Preserve C:\Program Files (x86)\ScreenConnect Client (b4c1d2e3f4a5b6c7)\, C:\Windows\Temp\ScreenConnect\, ProgramData\AnyDesk\
 2. Contain: isolate the host; block instance-k2m9p1-relay.screenconnect.com and the AnyDesk relays at the proxy
 3. Hunt the fleet for service "ScreenConnect Client (b4c1d2e3f4a5b6c7)"
Report: cases\CTL-FIN-WS07\report.html  report.md  report.json
```

Rules for the terminal view: plain ASCII box drawing (works in Windows PowerShell 5.1 consoles); severity also
spelled out, not only coloured (readable in logs and for colour-blind users); every row names the artifact to open;
`-q` drops the banner and progress lines but keeps the findings; `--json` prints only JSON.

Machine outputs: `findings.json` (stable schema), `timeline.csv` (Timeline Explorer),
`timeline.jsonl` (SOF-ELK or Elastic), `pivots.csv`, `queries/*.txt`.

---

## 9. Packaging, licence, dependencies

* Python 3.11 or later, `pip install roguermm`, CLI `roguermm`; PyInstaller one-folder Windows build
  (zip + SHA256SUMS), same release flow as USBHawk.
* Licence: MIT. The LOLRMM-derived catalog keeps LOLRMM's licence and attribution in `NOTICE`.
* Dependencies: regipy (hives), evtx (EVTX), pyyaml, rich (CLI), jinja2 (HTML report), tzdata.
  No network access at runtime.

---

## 10. Testing

* Unit tests per parser, with **fictional** vendor-log fixtures. No real case data ever goes into the repo.
* Synthetic hive and EVTX builders (the regf and EVTX writer from USBHawk's tests) for end-to-end
  scenarios: rogue ScreenConnect via Action1, AnyDesk unattended plus exfil, Atera with
  interactive PowerShell recon, and a clean MSP baseline (no false positives).
* An ATT&CK validity test against the pinned STIX subset.
* Lab: Windows lab VM, **snapshot first**. You install each RMM (trial accounts are yours to create),
  run sessions, transfer files, run commands, collect, then check RogueRMM against EZ tools
  (RECmd, EvtxECmd) and the vendor consoles.

---

## 11. Build phases (one at a time, demo before each commit)

| Phase | Scope | Done when |
|---|---|---|
| 0 | Repo scaffold, root resolver, generic Windows artifact layer (reusing USBHawk's hive and EVTX helpers), ATT&CK pin, knowledge-base schema, report skeleton | `roguermm triage --root` runs on a sample and prints an empty, valid report |
| 1 | **Generic engine for all 358 LOLRMM tools**: catalog snapshot plus `catalog update`, detection, activity window, generic hunts (daisy chain, portable, multiple RMMs, renamed, hidden, shells, tampering), log miner, narrative engine, IR playbook, HTML report | Any LOLRMM tool on a synthetic host gets all four outputs. Lab: one tool with no parser yet is analysed correctly |
| 2 | **ScreenConnect** full parser (client side): controller from ImagePath, sessions, commands and transfers, Temp scripts, hiding, extra persistence. **Done** (19c54e1); server mode (Session.db, CVE-2024-1709) deferred | Synthetic scenario correct; lab install on the VM pending |
| 3 | SANS poster tools **AnyDesk, TeamViewer, LogMeIn**, plus Atera and Splashtop. **Done** | Per-tool fixtures; lab pending |
| 4 | The rest of the **top 10 most abused**: **SimpleHelp, NetSupport Manager, RustDesk, MeshAgent / MeshCentral, Action1**. **Done** (57def61) | Per-tool fixtures |
| 5 | Lab validation of every Full parser on the Windows VM (turn U artifacts into Lab), fleet hunt queries, `--ez-csv`, docs, examples, exe build, v1.0.0. **Part 1 done:** Key Summary, triage flags, fleet hunts (KQL / SPL), `--ez-csv`, README. **Pending:** lab validation, exe build, release | Same release checklist as USBHawk |

The generic engine comes first because it makes **every** RMM work from day one. Each dedicated
parser after that only adds depth.

**Scope decision (owner, 2026-11-29): dedicated parsers for the top 10 most abused RMMs, plus the SANS poster
tools.** That is 11 tools: ScreenConnect, AnyDesk, TeamViewer, LogMeIn, Atera, Splashtop, SimpleHelp, NetSupport
Manager, RustDesk, MeshAgent/MeshCentral and Action1. **Added 2026-12-18 (owner): PDQ Deploy**, the agentless
deployment console Medusa used (CISA AA25-071A), read on both the console and its targets. They were chosen from Huntress (ScreenConnect 74.5 % of abused
remote-access tools in 2025, daisy chains via Action1 / SimpleHelp), Red Canary (NetSupport a top-10 threat), CISA
AA25-163A (SimpleHelp), and ransomware cases (AnyDesk, Atera, Splashtop, RustDesk, MeshAgent). Every other LOLRMM
tool (Quick Assist, GoTo Resolve, Tactical RMM, Level, Supremo, Remote Utilities, NinjaOne, Datto...) keeps the
Generic or Standard analysis: detection, hunts, story, ATT&CK, playbook and log mining. A dedicated parser is added
only when a real case needs it.
