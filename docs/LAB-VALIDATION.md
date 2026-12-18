# Lab Validation Plan

The 12 Full-depth parsers were built from vendor documentation, published DFIR research and fictional fixtures.
This plan checks each one against **real artifacts from current versions** before v1.0.0.

**Done means:**

1. Every parser has been run on a real install, and each item below is marked as it really is.
2. Every difference has become a code fix plus a regression test with **fictional** values (lab data never goes
   into the repo).
3. `docs/RMM-ARTIFACTS.md` moves the checked items from U (unverified) to Lab, with the version and date.
4. The EZ tool path (`--ez-csv`) has been checked for PECmd and AmcacheParser, as it already was for EvtxECmd.

Who does what: **you** run the VMs, accounts and installs (they are downloads and sign-ups). **Claude** reads the
collected folders on the host, runs RogueRMM and the EZ tools, compares them with the raw artifacts, and writes the
fixes and tests.

---

## Step 0: Decisions before starting

| Decision | Recommendation | Why |
|---|---|---|
| Which VM | **A fresh throwaway Windows 10/11 VM**, not the FOR500 course VM | These agents hand remote control of the box to vendor servers. Course tools and evidence on the course VM would also add artifacts that are not from the round |
| Operator side (the "attacker" end) | The vendor's **web console** where there is one, otherwise a **second throwaway VM** | Never install viewers or consoles on the host PC |
| Accounts and trials | A lab-only e-mail address. Delete each trial when its round is done | Trials for ScreenConnect, Atera, Splashtop, NetSupport and LogMeIn; free tiers for AnyDesk, TeamViewer, RustDesk and Action1 |
| Self-hosted servers (SimpleHelp, MeshCentral) | A small Linux VM on the lab network, or skip those two rounds | The Kali VM is dedicated to the EtherHiding tool |
| Sysmon in the lab VM | Optional (it is a download) | Adds process trees and DNS (RR-H01 shells under an agent), but the parsers do not need it |
| Network | Lab VM on NAT, so the agents can reach their clouds; no shared folders with the host while an agent is installed | Keep the host out of reach of the remote side |

**Checkpoint 0:** VM, operator side and account choices made.

---

## Step 1: Prepare the lab VM (once)

Run inside the lab VM, in an elevated PowerShell:

```powershell
Set-TimeZone -Id "UTC"
```

Every time in the lab is UTC: the VM clock, the journal, `collection.txt`, the EZ tool CSVs and the RogueRMM
reports. One clock means a journal line, a log line and a report line can be compared as they are.

The trade-off: on a UTC machine local time and UTC are the same, so the lab cannot show whether a vendor log
writes local time. RogueRMM reads a time with no zone as UTC; that stays an open point for machines in other time
zones (see "Known limits" in Step 5).

```powershell
auditpol /set /subcategory:"Process Creation" /success:enable
```

```powershell
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

```powershell
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
```

```powershell
wevtutil sl Security /ms:1073741824
```

Then copy `scripts\lab\collect_lab.ps1` from the repo into the VM, for example to `C:\lab-tools\`, and take a
snapshot named **clean-baseline**.

**Checkpoint 1:** snapshot `clean-baseline` exists; `auditpol /get /subcategory:"Process Creation"` says Success.

---

## Step 2: The routine for every round

One tool per round, always starting from `clean-baseline`, so each collection holds one tool's artifacts only.

1. Revert the VM to `clean-baseline`.
2. Start a line in the **round journal** (template below) with the VM's UTC time:
   `(Get-Date).ToUniversalTime().ToString('u')` (for example `2026-12-01 14:02:11Z`).
3. Install the tool the way an attacker would (the round says how).
4. Do the round's actions, writing the UTC time of each one in the journal.
5. Wait 2 minutes, so logs flush.
6. Collect, from an elevated PowerShell in the VM:
   `powershell -ExecutionPolicy Bypass -File C:\lab-tools\collect_lab.ps1 -Out C:\lab\round-<tool>`
7. Zip it in the VM (`Compress-Archive -Path C:\lab\round-<tool> -DestinationPath C:\lab\round-<tool>.zip`), copy
   the zip to the host at `C:\lab\roguermm\` (outside OneDrive and the repo), then revert the VM. On the host,
   unzip it with `python scripts\lab\unzip_lab.py C:\lab\roguermm\round-<tool>.zip C:\lab\roguermm`, never with
   Expand-Archive. A zip keeps no time zone and no created time: in round 1, Expand-Archive on a host in another
   zone moved every modified time by 5 hours and set every created time to "now". The script restores both from
   the `file-times.csv` that the collection writes.
8. Tell Claude the round is in. Claude runs the triage and the EZ tools, checks the "should show" list, answers
   the "verify" questions from the raw files, and reports differences.

Round journal template (keep it next to the collection on the host, `C:\lab\roguermm\round-<tool>\journal.md`):

```text
Tool / version:            AnyDesk 9.x (from the vendor site, <date>)
Install mode:              service | portable
Operator side:             second VM <name> / web console, operator account <lab account>
Times (UTC)                Action
2026-12-01 14:02           installed
2026-12-01 14:05           set unattended password (GUI)
2026-12-01 14:07-14:15     session from operator, ran whoami in cmd
2026-12-01 14:10           sent lab-file.txt to the endpoint
2026-12-01 14:12           pulled C:\lab-data\secret.txt from the endpoint
Notes:
```

Use harmless lab files only (for example a text file named `lab-file.txt`), never real data.

**Checkpoint for each round:** the journal is complete and the collection's `collection.txt` lists the registry,
the logs and the vendor folders.

---

## Step 3: The rounds

Ordered from least to most setup. Each round lists what to do, what RogueRMM should show, and the open questions
the round answers.

### Round 1: AnyDesk (free)

**Do**
1. Install AnyDesk as a service (the installer's "Install AnyDesk on this device").
2. Set an unattended password in the GUI.
3. Set it again from an elevated cmd: `echo <lab password> | "C:\Program Files (x86)\AnyDesk\AnyDesk.exe" --set-password`
   (a throwaway password used only on the lab VM, never written in the repo).
4. From the operator side, connect once accepting on screen, then once with the password.
5. Send a file to the endpoint; pull one file from it.

**RogueRMM should show**
- AnyDesk (service), Full depth. Sessions with auth `User` and `Passwd` and the operator's AnyDesk ID.
- RR-P05 high "unattended access configured from the command line". The password is shown nowhere, not even in
  `report.json`.
- RR-H05 for the file sent in and RR-H07 high for the file taken out.

**Verify**
- `file_transfer_trace.txt`: the real line format, and which word means "to the endpoint".
- `connection_trace.txt` and `ad_svc.trace` times: do they match the journal (UTC), to the minute?

**Answered (9.8.5, 2026-12-06).** Format: `File Manager\t<date>, <HH:MM>\tstart|finish\tupload|download\t'<name>'
(~<n> B out of <n> B)`, UTF-16LE with no BOM, name only, no path. `download` = into the endpoint, `upload` = out
of it. Times match the journal to the minute; `ad_svc.trace` adds the seconds. Auth matched: `User`, then
`Passwd` twice. Two operator sides worked: a phone and a Kali VM (AnyDesk amd64 .deb), never the host PC.
Details and the trace lines are in `docs/RMM-ARTIFACTS.md` (AnyDesk).

### Round 2: TeamViewer (free, personal use)

**Do**
1. Install TeamViewer with unattended access, or the full install.
2. Connect from the operator side, open a cmd and run `whoami`.
3. Send a file in, pull a file out.

**RogueRMM should show**
- TeamViewer with ClientID. A session from the operator's ID with start and end times.
- Transfers in both directions (RR-H05 / RR-H07).
- The account e-mail, if signed in.

**Verify**
- `Connections_incoming.txt` times: do they match the journal (UTC)? Is the column order unchanged?
- Log file phrases for transfers ("Download from", "Send file") in the current version.

**Answered (15.84.6, 2026-12-06).** `Connections_incoming.txt` columns are unchanged, and the times are UTC and
match the journal (the VM runs on UTC). The transfer phrases changed: 15.84 writes `Receiving file` /
`LogReceiveFileFinished` (in) and `Send file <n> (<name>)` / `LogSendFileFinished` (out). The operator's
address is in `punch received a=` (a Kali VM on the same LAN). The other IPs are TeamViewer's servers.
`whoami` is not logged by TeamViewer; Prefetch puts it inside the session. Formats are in
`docs/RMM-ARTIFACTS.md` (TeamViewer). No account was signed in, so no e-mail.

### Round 3: RustDesk (free)

**Do**
1. Install RustDesk as a service.
2. In Settings > Network, set an ID server and a relay server. A lab IP is enough, even if nothing answers.
3. Set a permanent password.
4. Make one outgoing connection to another RustDesk ID (the operator VM).

**RogueRMM should show**
- RustDesk (service) with a self-hosted server (RR-C05, one finding for both ports).
- RR-P05 "unattended access configured", with no password value anywhere.
- An outgoing peer session.

**Verify**
- Config path in the service profile (`C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\`)
  and the key names in `RustDesk2.toml` (`custom-rendezvous-server`, `relay-server`, `key`).
- `RustDesk.toml` password field, `peers\*.toml` naming.
- What the logs hold (`log\server\`): incoming connections, peer IDs, IPs. They are not parsed yet.

**Answered (1.5.3, 2026-12-06).** Config is in both the service profile and the user's profile (after a portable
run). `RustDesk2.toml` holds `rendezvous_server` at the top and the custom servers under `[options]`; the
password in `RustDesk.toml` is encrypted (`01...`), and so is the ID (`enc_id`). `log\server` holds each
connection's open and close with the peer address but no peer ID, plus `Handle intranet from` (the operator
behind the endpoint's own public IP). Transfers are in `log\cm`. Formats are in `docs/RMM-ARTIFACTS.md`.
Not covered this round: the custom server (step 2) and the outgoing connection (step 4) were skipped, and
`whoami` ran outside the VM (no 4688, no Prefetch), so RR-C05 and RR-H08 stay untested on RustDesk.

### Round 4: Action1 (free tier)

**Do**
1. Install the agent from the Action1 console.
2. Run a script from the console (for example `whoami; hostname`).
3. Deploy a harmless package (for example 7-Zip).

**RogueRMM should show**
- Action1 (service) with the tenant (CustomerId).
- RR-H02 with the script text from `C:\Windows\Action1\scripts\`.

**Verify**
- Where CustomerId really lives in the registry.
- Whether scripts stay on disk after they run, and the file names.
- The log folder and line format.

**Answered (agent 6.1.728.1, 2026-12-18).** CustomerId is in `HKLM\SOFTWARE\WOW6432Node\Action1\Agent`, next to
`MSI`, `INSTALLDIR` and the agent's `PrivateKey` and `Certificate` (never read out). `WOW6432Node\Action1` holds
`agent.guid`. The agent lives in `C:\Windows\Action1\`; logs are `logs\action1_log_<date>_<time>~<pid>.log` with
lines `yymmdd HH:MM:SS+0000[thread] message`. The log names the tenant, agent ID and version
(`Starting CoreMain`), the cloud server (`server.<region>.action1.com:443`) and every script the console sends as
JSON: the built-in inventory queries carry `"builtin": "yes"`. The agent passes scripts to
`powershell -Command -` over stdin, so 4688 never shows the script. `first_install` holds the install time and
`previousUser.txt` the last logged-on user. Formats are in `docs/RMM-ARTIFACTS.md`.
Not covered this round: console scripts and software deployment need a verified account, so steps 2 and 3 did
not run; `scripts\`, `batch_data\` and `running_batches\` stayed empty. RR-H02 for a real Action1 push is replayed
from the same formats (a script without `"builtin": "yes"`), not seen live.

### Round 5: ScreenConnect (cloud trial)

**Do**
1. Start a ScreenConnect cloud trial.
2. Build an **Access** agent installer and install it on the VM.
3. Connect from the web console, run `whoami` and `nltest /domain_trusts` from the command toolbox, send a file and
   run it, then disconnect.
4. If the build allows it, also hide the tray icon and connection banner in the instance settings, then reinstall.

**RogueRMM should show**
- ScreenConnect with instance ID and relay `instance-...-relay.screenconnect.com:443` (cloud), RR-C02.
- The operator's sessions, command text (RR-H02 with T1033 / T1482), and the file pushed and run (RR-H05).
- RR-S06 if the UI was hidden.

**Verify**
- Application event provider names, IDs and message text in the current version.
- The run-script folder and names in `Windows\(System)Temp\ScreenConnect\<version>\`.
- `app.config` hiding keys and `user.config` HostToAddressMap.

### Round 6: Atera (trial)

**Do**
1. Install the agent from the Atera console.
2. Run a command through the console's terminal or "run script" (for example `whoami`).
3. Start a remote session: Atera pushes Splashtop or AnyDesk.

**RogueRMM should show**
- Atera with the tenant AccountId and e-mail (RR-C03 if the e-mail is free-mail).
- RR-H02 with the console command, and the pushed Splashtop / AnyDesk with RR-P03 (possible daisy chain).

**Verify**
- `AteraSetupLog.txt` location and fields; AlphaAgent registry values.
- The `AgentPackageRunCommandInteractive` log path and format.

### Round 7: Splashtop (Business trial)

**Do**
1. Deploy the Streamer to the team.
2. Connect from the Business app on the operator VM.
3. Transfer a file each way, then end the session.

**RogueRMM should show**
- Splashtop with the team owner account, sessions (start and end) and transfers in both directions.

**Verify**
- Event channel names and IDs (200, 1000 / 1001, 1100 / 1101) in the current build.
- `FTCLog.txt` columns; the ClientInfo registry values.

### Round 8: NetSupport Manager (trial)

**Do**
1. Install the Client only, with the tray icon off and silent mode on in the Client configurator.
2. Point it at a Gateway if the trial includes one (otherwise leave the gateway blank).
3. Connect from the Control on the operator VM.

**RogueRMM should show**
- NetSupport Manager with the gateway as the server (if set), RR-S06 hidden client, and licence details from
  `NSM.LIC`.

**Verify**
- `client32.ini` section and key names in the current version (`SysTray`, `ShowUIOnConnect`, `silent`, `[HTTP]`).
- `NSM.LIC` fields; any client log worth parsing.

### Round 9: LogMeIn (trial)

**Do**
1. Install the LogMeIn host.
2. Connect from the operator VM's browser; fail one logon on purpose, then log on and start remote control.

**RogueRMM should show**
- LogMeIn with sessions (202 / 205), logons (102 / 105) and the failed logon (104) with the operator IP.

**Verify**
- Event IDs and message layout (IP and user position).
- `LogMeInIgnition.log` account e-mail.

### Round 10: SimpleHelp (self-hosted trial server)

**Do**
1. Install the SimpleHelp server on the Linux lab VM.
2. Install the Remote Access agent on the Windows VM from that server.
3. Connect and run a command.

**RogueRMM should show**
- SimpleHelp (service) reporting to the Linux VM's address (RR-C05).

**Verify**
- The service name in the current version, and the `serviceconfig.xml` path and `ConnectTo` format.
- Any agent log with session lines.

### Round 11: MeshCentral / MeshAgent (self-hosted)

**Do**
1. Install MeshCentral on the Linux lab VM.
2. Install the agent with `-fullinstall` from `C:\Users\Public\`. Turn on "Audit Other Object Access Events" first
   (for 4698 / 4699).
3. From the console, open an Admin Shell and run `whoami`, then a User Shell and run `whoami`. Then collect.
4. **Round 11b:** set an agent service-name customization to `WinUpdateSvc` in the MeshCentral config, reinstall
   from `clean-baseline`, and collect again.

**RogueRMM should show**
- 11: MeshAgent with server `wss://<linux-vm>:<port>/agent.ashx` (RR-C05), also from the registry MeshServerUrl.
- 11: two sessions, "Admin Shell as SYSTEM" and "User Shell as <user>" (MeshUserTask); RR-H01 for each shell;
  `installed_with` naming `C:\Users\Public\` with the user-writable note.
- 11b: the renamed service tied to the instance, RR-S02 high (T1036.004). The playbook stops and deletes
  `WinUpdateSvc` once.

**Verify**
- `.msh` key names and location (next to the agent exe?); the default service name ("Mesh Agent").
- How a customized service name and exe name appear on disk.
- The MeshUserTask 4698 content (UserId per shell type), the 4699 gap, TaskScheduler 106 / 141 fields, and the
  `-b64exec` helper's command line (built from a description, not seen yet).
- `HKLM\SOFTWARE\Open Source\<service>` value names (MeshServerUrl, NodeId) and the agent's Product name in Amcache.

**Answered (agent build 2026-Feb-15, 2026-12-18).** The `.msh` sits next to `MeshAgent.exe` with `MeshAgent.db`;
the service is "Mesh Agent" (LocalSystem), and its ImagePath ends with `--installedByUser="<SID>"`.
`Open Source\Mesh Agent` holds MeshServerUrl (same server as the .msh), NodeId, MeshId, MeshServerId, AgentHash and
CommitDate. Amcache Product is `MeshCentral Agent`. `-fullinstall` prints its steps and adds an inbound UDP firewall
rule "Mesh Agent WebRTC Traffic". Each shell: TaskScheduler 106 / 140 (UserContext = the machine account), then 4698
about 0.2 ms later (UserId S-1-5-18 for the Admin Shell), svchost starting `MeshAgent.exe -b64exec` (win-dispatcher),
200, 141, 4699 about 15 ms after 4698, then conhost and cmd.exe under the helper, and the typed commands under cmd.exe.
The agent also runs a `-b64exec` idle-time poll every 5 minutes. Both shells in this run were SYSTEM: a real User
Shell is still to be tested. Round 11b (renamed service) not done yet.

### Round 13: PDQ Deploy (free mode)

Needs a second Windows VM as the console (never the host PC) and the target's local administrator account (a
workgroup lab works; a domain is not required). Turn on Detailed File Share auditing on the target first.

**Do**
1. On the console VM, install PDQ Deploy (free mode) and add the target VM's admin credentials.
2. Create a PowerShell package that runs `whoami; hostname` and deploy it once to the target VM.
3. Collect BOTH VMs.

**RogueRMM should show**
- Console: PDQ Deploy (service), RR-H09 with the package, the console user and the target; the times in UTC.
- Target: PDQ Deploy with a session from the console's IP as the deploy account, RR-H02 with the runner's
  children, RR-H01 for the runner's cmd.exe.

**Verify**
- `Database.db` table and column names in this version, and the time format.
- The `PDQDeployAuditLog.log` and `console_summary.txt` line formats (built from a description, not seen yet).
- The runner's service name, image path and process tree, and which of 5145 / 5140 / 4624 carry the console IP.

### Round 12: Daisy chain (optional)

**Do**
1. Install Action1 (or Atera) from `clean-baseline`.
2. Use it to deploy the ScreenConnect Access MSI from round 5.

**RogueRMM should show**
- Both tools, RR-P03 "ScreenConnect appeared N min after Action1 (possible daisy chain)", and the Action1
  deployment in RR-H02.

---

## Step 4: The EZ tool check (on the host, any round)

Claude runs these on a copied round folder; they need no admin on copied files:

```powershell
& "C:\Users\aakas\Zimmermann Tools\PECmd.exe" -d C:\lab\roguermm\round-anydesk\C\Windows\Prefetch --csv C:\lab\roguermm\round-anydesk-ez
```

```powershell
& "C:\Users\aakas\Zimmermann Tools\AmcacheParser.exe" -f C:\lab\roguermm\round-anydesk\C\Windows\appcompat\Programs\Amcache.hve --csv C:\lab\roguermm\round-anydesk-ez
```

```powershell
& "C:\Users\aakas\Zimmermann Tools\EvtxeCmd\EvtxECmd.exe" -d C:\lab\roguermm\round-anydesk\C\Windows\System32\winevt\Logs --csv C:\lab\roguermm\round-anydesk-ez
```

Then a copy of the round without its logs, Prefetch and Amcache, run with `--ez-csv` on the CSVs, must give the
same Key Summary as the full round.

**Checkpoint 4:** the PECmd and AmcacheParser columns match what `artifacts/ezcsv.py` reads, and the two Key
Summaries are identical.

---

## Step 5: After the lab

1. Fill in the results table below.
2. Each difference becomes a fix plus a regression test with fictional values. For example: "AnyDesk 9.x trace
   lines have a new column" becomes a fixture with the new line format and a test that reads it.
3. Update `docs/RMM-ARTIFACTS.md` (U to Lab, with version and date), the KB entries' `status:` fields, and the
   CHANGELOG.
4. Delete the trials and the lab-only account data; keep the VM snapshots or delete the VMs.
5. Then v1.0.0: release build, tag, GitHub release. Each step needs your OK.

**Known limits.** The lab runs on UTC, so it cannot show whether a vendor's text log writes local time on a
machine set to another time zone. RogueRMM reads a time with no zone as UTC. Times from the registry, event logs,
Prefetch, Amcache and file metadata are stored in UTC by Windows and are not affected.

## Results

| Round | Tool and version | Date | Should-show list | Open questions answered | Fixes |
|---|---|---|---|---|---|
| 0 | Baseline (no RMM) | 2026-12-05 | n/a | False positives found on a clean VM | ZeroTier hidden MSI not RR-S01; Defender EcsConfigs 5007 not RR-S03; one clear-all = one RR-S04; winpty-agent weak; nested playbook folders merged |
| 1 | AnyDesk 9.8.5 | 2026-12-06 | All shown after fixes | Both (see round 1) | Echoed password leaked into reports; transfers not read (UTF-16 no BOM, new line format); endpoint's own IP shown as attacker and block target; local --set-password shown as operator commands (RR-H02); "AnyDesk ( service)"; false "no log files" gap; sessions without seconds or auth; dirty Amcache now replayed from .LOG1/.LOG2 |
| 2 | TeamViewer 15.84.6 | 2026-12-06 | All shown after fixes (no account e-mail: not signed in) | Both (see round 2) | 15.x transfers not read; TeamViewer's servers became controllers and block targets; the operator's private IP (UDP punch) was dropped; first seen was the vendor build time; whoami in the session not linked (new RR-H08) |
| 3 | RustDesk 1.5.3 | 2026-12-06 | Service, unattended access, sessions, transfers after fixes; custom server and outgoing peer not done | Config, password, logs (see round 3) | Sessions and transfers not read (new formats, log\cm never scanned); first seen 2021 (installer-stamped drivers); last seen ignored the sessions; false RR-S02 for the versioned download name; false RR-H01 for RustDesk's own taskkill; linpeas.sh not flagged; RR-H08 slack caught the collection; the endpoint's own public IP (Handle intranet) kept out of the block list |
| 4 | Action1 agent 6.1.728.1 | 2026-12-18 | Service and tenant after fixes; script and 7-Zip push not done (account not verified) | Registry, log folder and format; scripts on disk not seen (see round 4) | 48 false RR-H01 for the agent's built-in inventory PowerShell (one info line now); 5 false RR-D03 for the agent relaunching itself from its own PowerShell; false RR-H02 from JSON log lines; agent ID, version, cloud server, install time and last user not read; install token (inst_token) now redacted |
| 5 | ScreenConnect | | | | |
| 6 | Atera | | | | |
| 7 | Splashtop | | | | |
| 8 | NetSupport Manager | | | | |
| 9 | LogMeIn | | | | |
| 10 | SimpleHelp | | | | |
| 11 | MeshAgent (build 2026-Feb-15) | 2026-12-18 | Server (.msh and registry), -fullinstall from C:\Users\Public, Admin Shells and their commands after fixes; User Shell and 11b not done | All but the User Shell's UserId (see round 11) | Both shells labelled "User Shell as <machine account>" (106 kept over 4698); shell commands not read (now the -b64exec helper's tree, RR-H02); installer account (--installedByUser) and registry IDs not read; agent's inbound firewall rule not reported (new RR-P07, also finds AnyDesk, TeamViewer, RustDesk and ZeroTier rules in rounds 0-4) |
| 11b | MeshAgent renamed service | | | | |
| 12 | Daisy chain | | | | |
| 13 | PDQ Deploy | | | | |
| EZ | PECmd / AmcacheParser | | | | |

## Rules for lab data

- Lab collections live on the host under `C:\lab\roguermm\`, outside OneDrive and the repo. They are never
  committed, attached to issues or published.
- A lab finding enters the repo only as a fictional fixture: documentation-range IPs, `example.*` names, made-up
  IDs.
- Fixtures never write an executable file, not even plain text: Defender quarantines placeholders on their name
  and folder alone. Executables live in memory (`tests/builders/virtual_files.py`).
