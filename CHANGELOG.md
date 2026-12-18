# Changelog

## 1.0.0 (2026-12-18)

First public release. Twelve RMM tools have dedicated parsers (ScreenConnect, AnyDesk, TeamViewer, LogMeIn, Atera,
Splashtop, SimpleHelp, NetSupport Manager, RustDesk, MeshAgent / MeshCentral, Action1, PDQ Deploy); all 358 LOLRMM
tools get the generic engine. AnyDesk, TeamViewer, RustDesk, Action1 and MeshCentral were checked against real
installs in lab rounds 0-4 and 11; the changes those rounds drove are below, newest first.

### Lab round 11 (MeshCentral agent build 2026-Feb-15)

- **Shell labels:** TaskScheduler 106 is logged before 4698 and names the machine account that registered the task,
  so both shells read "User Shell as <machine account>". 4698's UserId now wins; without 4698, the shell process's
  integrity label or user says who it ran as; without any task event, the `-b64exec` win-dispatcher helper still
  marks the shell.
- **Shell commands:** what the operator typed (whoami, hostname) is read from the helper's process tree, per shell
  (RR-H02). The 5-minute idle-time poll (`-b64exec` win-deskutils) is recognised and ignored.
- **Installer and IDs:** `installed_by` from the service's `--installedByUser="<SID>"`; MeshId, MeshServerId and the
  agent build from `Open Source\<service>`.
- **New RR-P07 (T1686.003):** an inbound Windows Firewall allow rule for an RMM binary, from the SYSTEM hive's
  FirewallRules, one finding per tool. MeshAgent `-fullinstall` adds one; re-triage also found AnyDesk's,
  TeamViewer's, RustDesk's and ZeroTier's in rounds 0-4 (no other finding changed).

### PDQ Deploy and MeshCentral shells

Built from public sources (PDQ docs, CISA AA25-071A, The DFIR Report, MeshCentral docs, Wazuh), on fictional hosts
(`tests/builders/mesh_pdq_hosts.py`, `test_mesh_pdq.py`). Not lab-tested yet: rounds 11 and 13 in
`docs/LAB-VALIDATION.md`.

- **PDQ Deploy is the 12th Full-depth tool**, read on both sides of a push:
  - console: `Database.db` (copied with its WAL, never opened in place) gives every deployment with package,
    console user, targets and status; console-local times are converted to UTC with the audit log's offset, or
    the registry's ActiveTimeBias. `PDQDeployAuditLog.log` gives each package's command, `console_summary.txt` the
    service user and the license e-mail (RR-C03 on free mail). Targets become `host` pivots.
  - target: each 7045 `PDQDeployRunner-<n>` is a session from the console's address (5140 ADMIN$ or 4624 type 3
    just before), as the deploy account, until the 7036 stop; the runner's process tree is the package (RR-H02).
- **RR-H09:** this host pushed packages (high when one downloads something, the Medusa pattern). **RR-H10:** one
  console user pushed to 10+ hosts within an hour.
- **MeshCentral shells:** each `\MeshUserTask` (4698, or TaskScheduler 106) is a session labelled Admin Shell as
  SYSTEM or User Shell as the user, from the task's UserId. 4699 is now loaded.
- **MeshCentral install and server:** `-fullinstall` gives the install time and staging folder (a note when it is
  user-writable); `HKLM\SOFTWARE\Open Source\<service>` MeshServerUrl backs up the .msh (a note when they
  disagree).
- **New detect key `products`:** a PE Product name (Amcache, Sysmon 1) identifies a renamed binary. MeshAgent uses
  it ("MeshCentral ... Agent").
- 5140 (ADMIN$) is now loaded; 5145 is not (too many records on a file server). The file index walks
  `C:\Windows\AdminArsenal`.

### Lab round 4 (Action1 agent 6.1)

Action1 is now Lab-confirmed for install, tenant and the agent's own activity. The console script and software
push could not run (the account needed verification): that part is replayed from the same formats. Each bug below
is a regression test on a fictional host that copies the real formats (`tests/builders/action1_lab_host.py`,
`test_lab_round4_action1.py`).

- **No alarm per inventory query:** the agent runs its built-in inventory (Installed Software, Antivirus Status
  and about 40 more) as `powershell ... -Command -` with the script on stdin. The lab got 48 high RR-H01 in 20
  minutes. The runner's PowerShell is now one RR-H01 line: info when the log accounts for every run as built-in,
  high when the log shows a script written in the console, medium when the log is missing.
- **Scripts from the console are read from the log:** `[ATPRules] COMMAND_S` JSON carries every script the agent
  runs; Action1's own carry `"builtin": "yes"`. Anything else is RR-H02 with its name and full text. A keyword rule
  that took JSON log lines for deployments (a false "Operator ran 9 command scripts") is gone.
- **No false RR-D03 for the agent relaunching itself:** `powershell -> action1_agent.exe loggedonuser`, where the
  PowerShell is the agent's own, is not "started by a script host". RR-D03 now follows the process chain (4688
  ProcessId -> NewProcessId, Sysmon ParentProcessGuid) and skips launches whose script host the tool started.
- **New Action1 details:** agent ID, version and computer name (`Starting CoreMain`), the cloud server and region
  (`server.<region>.action1.com`, never a block target; a server outside action1.com would be a controller),
  install time (`first_install`), last logged-on user (`previousUser.txt`), the number of built-in queries run.
  CustomerId is read from `WOW6432Node\Action1\Agent` first, with its source.
- **Install token redacted:** `action1_agent.exe inst_token:<base64>` (an enrolment token) is masked in every
  output. The agent's `PrivateKey`, in the same registry key as CustomerId, is never read out.

### Lab round 3 (RustDesk 1.5.3)

RustDesk is now Lab-confirmed. Each bug below is a regression test on a fictional host that copies the real
formats (`tests/builders/rustdesk_lab_host.py`, `test_lab_round3_rustdesk.py`).

- **RustDesk sessions are read:** `#N Connection opened from <ip>:<port>.` and `#N Connection closed: <why>` in
  `log\server`, paired by connection number. The address is the operator's on a direct connection; a private one
  gets a note (inside this network).
- **RustDesk transfers are read:** `new write File: <path>` (into the endpoint) and `new read File: <path>` (out of
  it) in the connection manager's `log\cm`, which was never scanned. RR-H05 / RR-H07 fire.
- **The endpoint's own public IP is never a block target:** `Handle intranet from <ip>` means RustDesk's server saw
  the operator behind this endpoint's own public IP. It is kept as `endpoint_public_ip` with a note. A relay
  requested from another public IP (`create_relay requested from`) is the operator's.
- **New RustDesk settings:** direct IP access (`direct-server`, port 21118: connections straight to the host, no
  RustDesk server), the verification method, the rendezvous server in use, the relay used. Log times carry their UTC
  offset and are converted.
- **First seen ignores installer-stamped files:** RustDesk's installer stamps its drivers with the vendor's time
  (2021-09-09, created == modified, whole seconds). Such files are left out of first seen when they are more than a
  day older than every other trace. First seen is now the download.
- **Last seen includes what the parsers read:** session ends, transfers and commands. The last detection hit was
  at 21:08 while the session ran until 21:37.
- **No false "renamed" for a versioned download:** `rustdesk-1.5.3-x86_64.exe` (OriginalFileName `rustdesk.exe`)
  is not RR-S02. A name that no longer shows the original still is.
- **No false RR-H01 for housekeeping:** the tool ending its own helper (`cmd /c "taskkill /F /IM
  RuntimeBroker_rustdesk.exe"`) is not an operator shell.
- **Tooling moved through an RMM:** transferred files are checked against the tooling list, which now also covers
  scripts (.sh, .ps1, .bat) and linPEAS / winPEAS.
- **RR-H08 slack cut to 5 s:** Prefetch's run time is the launch time to the second. 60 s caught the responder's
  own collection (reg, wevtutil), which started 10 s after the operator left.

### Lab round 2 (TeamViewer 15.84.6)

TeamViewer is now Lab-confirmed. Each bug below is a regression test on a fictional host that copies the real
formats (`tests/builders/teamviewer_lab_host.py`, `test_lab_round2_teamviewer.py`).

- **TeamViewer 15.x transfers are read:** 15.84 logs `Receiving file "<path>"` / `LogReceiveFileFinished` (into the
  endpoint) and `Send file <n> (<name>)` / `LogSendFileFinished: sourcePath` (out of it). Start and finish lines
  are paired ("received finished", "sent finished", or "started, not finished"). RR-H05 / RR-H07 fire.
- **TeamViewer's own servers are not the attacker:** the routers and keepalive servers on 5938 were 6 "remote-ip"
  controllers, the Block list, the pivots and the fleet hunts. Blocking them breaks every TeamViewer user. They
  are now listed as `teamviewer_servers` with a note, never as block targets.
- **The operator's IP comes from the UDP punch:** `punch received a=<ip>:<port>` is the operator's own address on
  a direct session. Private addresses are no longer dropped: a LAN operator gets a note (inside this network, a
  VPN or another host here). When there is no punch, a note says the session was relayed.
- **First seen is the install, not the vendor's build time:** installed files keep the vendor's modified time
  (TeamViewer: four days before the install) and get a new created time. The created time is used when it falls
  inside the host's own timeline (events, Prefetch). A created time after all of that comes from the copy, so the
  earlier time is kept, as before.
- **New RR-H08: hands-on programs run during a session.** TeamViewer logs no commands. Prefetch run times of
  discovery tools, shells and admin tools (whoami, net, nltest, cmd, powershell...) that fall inside an incoming
  session are linked to it, as "likely": Prefetch says when, not who. Background programs are never linked. The
  console shows them as "(in session)".

### Lab rounds 0 and 1 (clean VM, AnyDesk 9.8.5)

AnyDesk is now Lab-confirmed. Every bug below is a regression test on a fictional host that copies the real
formats (`tests/builders/anydesk_lab_host.py`, `test_lab_round1_anydesk.py`).

- **Secret leak fixed:** `echo <pw> | "C:\Program Files (x86)\AnyDesk\AnyDesk.exe" --set-password` reached
  report.html, .json and .md, because the redaction stopped at the quoted path with spaces. It now reads
  `echo <redacted> | ...` everywhere.
- **AnyDesk transfers are read:** `file_transfer_trace.txt` is UTF-16LE without a BOM and names the file only.
  Start and finish lines are paired ("download finished, 569 B", or "started, not finished"). RR-H05 / RR-H07 fire.
- **The endpoint's own IP is no longer the attacker:** `External address` in ad_svc.trace is this endpoint's public
  IP. It is kept as `endpoint_public_ip` and never becomes a controller, pivot, block entry or fleet hunt (also in
  the generic log miner). A session from that same IP gets a note: the operator was on the same network.
- **Sessions to the second:** connection_trace times (minutes) are refined from ad_svc.trace: start, end, auth
  (User / Passwd / Token) and the participant's IP. The operator's client version comes from ad.trace. The JSON
  report now carries `auth` and `direction` for each session.
- **Local configuration is not operator activity:** `--set-password` run on the endpoint is a config command (RR-P05,
  with its sources and the stored password profile), not RR-H02 "operator ran commands".
- "AnyDesk ( service)" is now "AnyDesk": a KB regex group no longer becomes an instance ID.
- No false "none of its known log files" gap when sessions or transfers were read.
- **Dirty hives are replayed:** when a hive's .LOG1/.LOG2 are present, RogueRMM applies them to a temporary copy
  and reads that, leaving the evidence untouched (lab Amcache: 131 pages). `collect_lab.ps1` now copies the logs.
- **Clean-VM false positives (round 0):** ZeroTier hiding its own MSI entry is not RR-S01; Microsoft's 5007
  feature-flag pushes (`Features\EcsConfigs`) are not RR-S03; one clear-all (a 1102 plus four 104s in a second)
  is one RR-S04 "5 event logs cleared"; `winpty-agent.exe` is a weak name; nested folders appear once in the
  playbook.
- **Lab times:** `collect_lab.ps1` writes `file-times.csv` (created and modified, UTC), and the new
  `scripts/lab/unzip_lab.py` restores them. A zip keeps no time zone and no created time.
- **Test fixtures and the demo write no executables.** Defender quarantined plain-text `aaa.exe` and
  `action1_agent.exe` placeholders on their name and folder alone (Trojan:Win32/Bearfoos.B!ml, false positives).
  They now live in memory (`tests/builders/virtual_files.py`), and a test checks every builder and the demo.

### UTC everywhere

- The lab runs on UTC: `docs/LAB-VALIDATION.md` sets the VM time zone to UTC (was Eastern), and the journal, the
  collection, the EZ CSVs and the reports share one clock. The plan's "Known limits" notes the trade-off: the lab
  cannot show whether a vendor text log writes local time on a machine in another zone.
- Every time RogueRMM shows is labelled UTC: "first seen ... UTC, last seen ... UTC" in the activity text, the
  console's "Activity Summary (times UTC)" and tool command lines, and ISO `Z` times in the RR-P04 evidence (was a
  Python `+00:00` value).

### Lab validation plan

- **`docs/LAB-VALIDATION.md`:** a step-by-step plan to check all 11 Full parsers against real installs on a
  throwaway VM. It has 12 rounds (one tool per round, plus a daisy-chain round), each listing what to do, what
  RogueRMM should show, and the open questions to answer. It also covers the EZ tool check for PECmd and
  AmcacheParser, a results table, and the rules for lab data.
- **`scripts/lab/collect_lab.ps1`:** collects what RogueRMM reads from the lab VM in KAPE layout:
  - SYSTEM, SOFTWARE and NTUSER.DAT via reg save; Amcache.hve via esentutl /vss
  - the key event logs plus every channel named after an RMM vendor
  - Prefetch, Tasks, Temp, and only the RMM vendor folders
  - `collection.txt`, which records what was copied and when (UTC)

### Phase 5 part 2, standalone exe

- **`scripts\build_release.ps1`** writes `dist\`. It runs the test suite, then builds:
  - the wheel
  - `roguermm.exe` (PyInstaller one-file, about 14 MB, with Windows version info)
  - the release zip: the exe, README, LICENSE, CHANGELOG, docs, config and the demo host
  - `SHA256SUMS.txt` (LF line endings)
- **`scripts\smoke_test.py`** runs the exe from the unzipped release, from a scratch folder, through 14 checks:
  version, help, kb, catalog, attack, triage on the demo host, output files and report contents, `--summary`,
  `--fail-on`, and bad input. `-TestWheel` also smoke-tests the wheel in a fresh venv; it downloads dependencies,
  so it is off by default.
- **`scripts\make_demo.py`** writes the fictional demo host FIN-WS11 (`examples\FIN-WS11` in the zip).
- Placeholder executables in test fixtures and the demo are plain text. Defender quarantined a 12-byte
  "MZ fictional" `rustdesk.exe` as Trojan:Win32/Bearfoos.A!ml, a false positive. A test now checks every builder.
- `python -m roguermm` uses an absolute import, so the same file is the exe's entry point.

## 0.6.0.dev0 (unreleased): phase 5 part 1, Key Summary, triage flags, fleet hunts, --ez-csv

- **Key Summary:** the last block in the terminal, the top of `report.html`, `report.md` and a new `summary.txt`.
  It shows the verdict, counts, each tool with its controller and allowed state, the top 5 risks, the ATT&CK
  tactics, what to block (one entry per host, its ports together), what to hunt for, the first 3 steps, and any
  evidence gaps.
- **Fleet hunts** (`fleet-hunts.md`, a report section, `fleet_hunts` in the JSON): KQL for Defender XDR / Sentinel
  and SPL for Splunk. Four questions: who else talks to the same controller, runs the same tools (names and
  SHA-1), has the same service, or reaches the same RMM vendors. Values are quoted for each language. Allowlisted
  tools are left out.
- **`--ez-csv DIR`:** reads EvtxECmd, PECmd and AmcacheParser CSVs, recognised by their headers.
  - EvtxECmd: checked against EvtxECmd output for a real System log. All 57 service installs are identical to the
    raw `.evtx` read: record number, provider and every data field.
  - PECmd and AmcacheParser: read by their documented columns; lab check pending.
  - The raw artifact wins when both exist, and coverage reports the fuller source for each log.
- **New triage flags:**
  - input: `--ez-csv`
  - output files: `--formats` (html, md, json, csv, txt, hunts), `--open`
  - terminal view: `--summary`, `--min-severity`, `--max-findings`, `--no-color`, `--no-banner`
  - scripting: `--fail-on rogue|review` (exit code 3)
- `triage -h` groups the flags (input, output files, terminal view, scripting) and adds examples and exit codes.
- The IOCs line in the terminal now shows relays, servers, tenants, accounts and remote IDs.
- Report schema is now `roguermm.report/0.3`, which adds `summary` and `fleet_hunts`.
- README rewritten: quick start, outputs, verdicts, every flag, recipes, evidence, allowlist, supported tools,
  safety.

## 0.5.0.dev0 (unreleased): phase 4, SimpleHelp, NetSupport Manager, RustDesk, MeshAgent, Action1

- Curated knowledge-base entries and dedicated parsers that complete the top 10 most abused RMMs:
  - **SimpleHelp:** `serviceconfig.xml` ConnectTo server; three-letter executables (CISA AA25-163A pattern).
  - **NetSupport Manager / RAT:**
    - `client32.ini` [HTTP] GatewayAddress / SecondaryGateway, GSK (fragment only)
    - silent client (`SysTray=0`, `ShowUIOnConnect=0`, `silent=1`)
    - `NSM.LIC` licensee and serial; client32.exe outside Program Files
  - **RustDesk:**
    - `RustDesk2.toml` custom rendezvous / relay server and key (fragment only)
    - `RustDesk.toml` ID and permanent password (never printed), `peers\<id>.toml` outgoing peers, log lines
  - **MeshAgent / MeshCentral:** `.msh` MeshServer; renamed agent files and services. A renamed service that runs
    the agent from the .msh folder joins the instance, so the playbook blocks, stops, deletes and fleet-hunts it.
  - **Action1:** CustomerId tenant, deployed `scripts\*.ps1`, deployment log lines.
- **Detection by config-file name** (`detect.artifact_names` in the KB): `*.msh`, `client32.ini`, `NSM.LIC` and
  `RustDesk2.toml` identify a tool even when its executable is renamed. `.lic` files are now indexed, and so are the
  LocalService / NetworkService / SYSTEM profiles where service agents keep their config.
- **Hunts:**
  - RR-C05 covers a tool's own server (kind `server`), not only relays, until it is allowlisted. One finding per host
    lists every port, and RR-C04 counts controllers by host (RustDesk's 21116 / 21117 are one server).
  - RR-S06 covers `hidden_ui:*` settings from any parser and prints the real values.
  - A renamed agent service is RR-S02 (T1036.004, T1543.003) instead of RR-S07.
- Playbook, pivots and the Controller column handle `server` controllers (block host / IP, proxy-log hunt).

## 0.4.0.dev0 (unreleased): phase 3, AnyDesk, TeamViewer, LogMeIn, Atera, Splashtop

- Curated knowledge-base entries and dedicated parsers for the SANS poster tools (AnyDesk, TeamViewer, LogMeIn)
  plus Atera and Splashtop:
  - **AnyDesk:**
    - connection_trace.txt sessions (remote ID, auth User / Passwd / Token)
    - remote IP and relay from ad_svc.trace / ad.trace
    - file_transfer_trace
    - service.conf unattended password and local ID
    - `--set-password` on the command line
  - **TeamViewer:**
    - Connections_incoming.txt sessions (remote ID, name, start, end)
    - log-file account, IPs, and transfers in both directions
    - ClientID from the registry
  - **LogMeIn:** Application events 102 / 105 / 104 / 202 / 205 (sessions, failed logons, IPs), Ignition account.
  - **Atera:**
    - tenant AccountId and e-mail from AteraSetupLog.txt and AlphaAgent
    - console commands from the AgentPackageRunCommandInteractive log
  - **Splashtop:**
    - team owner (Status 200), sessions (1000 / 1001), transfers
    - FTCLog.txt with direction and remote IP, plus SPLog.txt
    - ClientInfo (last client IP / account / host)
- **New hunts:**
  - RR-P05 unattended access configured (high when set from the command line or used)
  - RR-C03 tenant or account on a free-mail domain (T1585)
  - RR-H07 files taken from the endpoint (exfiltration, T1041), separate from RR-H05 (files pushed in)
  - RR-C04 now also covers several tenants of one product
- **Allowlist `controllers:`** now matches tenants, accounts and remote IDs, not only relays.
- **Pivots:** remote IDs, accounts, tenants and remote IPs from every parser. The Controller column shows the best
  identity (relay > tenant > account > remote ID > IP).
- **Secrets never reach a report:** `util.redact_secrets()` masks `--set-password`, `--key`, `/password:`,
  `--token` and `echo <pw> | anydesk ...` in every command line and ImagePath the engine prints.
- **Scope decision:** dedicated parsers for the top 10 most abused RMMs plus the poster tools. Phase 4 adds SimpleHelp,
  NetSupport Manager, RustDesk, MeshAgent and Action1; every other tool keeps the generic analysis.

## 0.3.0.dev0 (unreleased): phase 2, the ScreenConnect parser

- Dedicated **ScreenConnect** parser (Full depth), client side:
  - **Controller** from the service ImagePath, 7045 and system.config: relay host and port, cloud
    (`instance-xxxxxx-relay.screenconnect.com`) vs self-hosted, Access vs Support, session GUID, server-key prefix,
    Company and other custom properties. One controller per relay, merged across sources.
  - **user.config:** the relay IP the client resolved (HostToAddressMap) and SendFilesDirectory.
  - **app.config:** hidden tray icon, connection balloon and banner.
  - **Command text** from the operator's run scripts (`Windows\(System)Temp\ScreenConnect\<ver>\*run.cmd / *.ps1`).
  - **Application log:** operator sessions (Connected / Disconnected, with duration), commands (length) and file
    transfers (Run / RunElevated / Transfer). Matched on the provider prefix and the message text; events from
    other instances are kept apart.
  - **Extra persistence:** SafeBoot\Network service key, LSA package, and credential provider (renamed providers
    flagged).
- **New hunts:**
  - RR-C02 cloud-hosted controller
  - RR-C04 several controllers of one product
  - RR-C05 self-hosted relay on an odd port or bare IP (T1571)
  - RR-C06 Company property oddities
  - RR-S06 hidden client UI (T1564.003)
  - RR-S07 extra persistence (T1688, T1547.002, T1556)
  - RR-H02 operator commands, with discovery mapped (T1033, T1087, T1069, T1482, T1016, T1057...)
  - RR-H05 pushed and executed files
  - RR-H06 operator sessions
- **Allowlist `controllers:`:** your MSP's ScreenConnect relay is trusted; the same product run by someone else is
  RR-C01.
- **Story, pivots and playbook use the details:**
  - controller line and operator sessions
  - the exact commands typed
  - relay / IP / server-key / company / operator / version pivots
  - containment: hosts-file sinkhole and firewall block by relay IP
  - eradication: SafeBoot and credential-provider key removal
  - fleet hunt for services pointing at the relay
  - preserving the run-script folder
- **Report and terminal:** a Controller column, plus Controller / Sessions / Commands / Files / Settings sections
  per tool. The terminal shows the operator's commands under the tools table.
- **Detection fixes:**
  - Hits without an instance ID join the best-evidenced instance.
  - The most specific catalog entry claims evidence first. LOLRMM's generic "ConnectWise" entry had swallowed a
    second ScreenConnect instance.
  - Generic log mining is skipped for tools with a dedicated parser.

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
