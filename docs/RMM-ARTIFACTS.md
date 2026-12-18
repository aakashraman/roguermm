# RMM artifact matrix (research reference)

Source material for the parsers and `rmm/<tool>.yml` knowledge base. Collected 2026-11-29 from the
user's course notes (AnyDesk, TeamViewer, Atera, Supremo, Splashtop, Remote Utilities, the IR
workflow), the SANS DFPS Windows-Apps poster v1.5, LOLRMM (Apache-2.0), KapeFiles targets (MIT),
vendor documentation and DFIR write-ups (sources listed per tool).

**Status labels**

* **V**: verified in at least one primary source (vendor docs, source code, CISA, or a detailed DFIR write-up).
* **U**: unverified (single weak source or memory). **Lab-test before a parser relies on it.**
* **Lab**: confirmed in our own lab (`docs/LAB-VALIDATION.md`). So far: AnyDesk 9.8.5 (round 1, 2026-12-06),
  TeamViewer 15.84.6 (round 2, 2026-12-06), RustDesk 1.5.3 (round 3, 2026-12-06).

Parser rule: a parser may only *rely* on V or Lab fields. U fields are read opportunistically and
reported as "unconfirmed format".

Contents: [ScreenConnect](#screenconnect) (flagship, separate section) · [Tier 1](#tier-1-deep-parsers)
· [Tier 2](#tier-2-presence-plus-generic-evidence) · [Tunnels](#tunnels) · [Generic Windows events](#generic-windows-events)

---

## ScreenConnect

ConnectWise ScreenConnect, formerly ConnectWise Control. ATT&CK software S0591. Huntress says it was
**74.5 % of abused remote-access tools in 2025**. It is the tool most often installed *by* other RMMs
(daisy chaining).

### Client (endpoint) artifacts
| Artifact | Path / pattern | Status |
|---|---|---|
| Installed (Access) client | `C:\Program Files (x86)\ScreenConnect Client (<16 hex>)\ScreenConnect.ClientService.exe` + `ScreenConnect.WindowsClient.exe` | V |
| **Instance ID** | the 16-hex in parentheses: folder, service and Uninstall DisplayName. **The same value on every computer joined to the same server**, which makes it the fleet pivot. Rebranded clients keep the layout (`C:\ProgramData\Windows Update Agent (de362a425905bcc4)\UpdateConnect.ClientService.exe`), so **match `\(([0-9a-f]{16})\)\\[^\\]*\.ClientService\.exe`, not the product name** | V (derivation from `k=` is U) |
| Support / ClickOnce client (no service) | `%LOCALAPPDATA%\Apps\2.0\...\scre..tion_25b0fbb6ef7eb094_<ver>_<hash>\ScreenConnect.ClientService.exe`; lure name ends `*.Client.exe` | V |
| system.config | `ClientLaunchParametersConstraint` holds `h=`, `p=`, `k=` | V |
| app.config | Hiding flags: `AccessShowSystemTrayIcon=false`, `AccessShowBalloonOnConnect=false`, `AccessShowUnderControlBanner=false` | V |
| user.config | `C:\ProgramData\ScreenConnect Client (<id>)\`, `%LOCALAPPDATA%\ScreenConnect Client (<id>)\`, `C:\Windows\SysWOW64\config\systemprofile\AppData\Local\ScreenConnect Client (<id>)\`: `HostToAddressMap` (relay IP with timestamp), `SendFilesDirectory` (folder pulled during exfil; volatile) | V (full schema U) |
| Operator-pushed files | `C:\Users\<u>\Documents\ConnectWiseControl\Files\` and `...\Temp\` | V |
| Command scripts | `C:\Windows\Temp\ScreenConnect\<ver>\<guid>run.cmd` and `<guid>run.ps1`; also `C:\Windows\SystemTemp\ScreenConnect\<ver>\` | V |
| Pushed payloads | `C:\Windows\(System)Temp\ScreenConnect\<ver>\` (for example LB3.exe); `...ScreenConnect\Temp\output.txt` = **fake PIN prompt capture (pin.exe)** | V |
| Installer staging | `%LOCALAPPDATA%\Temp\ScreenConnect\<ver>\<id>\ScreenConnect.ClientSetup.msi` | V |

### Service and ImagePath query string
Service `ScreenConnect Client (<id>)`: LocalSystem, auto-start, own process; 7045. Also check
`HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\ScreenConnect Client (<id>)`, which keeps
it running in Safe Mode with Networking.

Example: `"...\ScreenConnect.ClientService.exe" "?e=Access&y=Guest&h=instance-l7l8l9-relay.screenconnect.com&p=443&s=<guid>&k=<b64>&t=&c=<Company>&c=<Site>&..."`

| Param | Meaning |
|---|---|
| `e` | Session type: `Access` (unattended, persistent), `Support`, `Meeting` |
| `y` | `Guest` on endpoints, `Host` on the technician side |
| **`h`** | **Relay host. This is the controller IOC.** It proves the configured destination, not that a connection happened |
| `p` | Relay port: 443 for cloud, 8041 by default for self-hosted |
| `s` | Session GUID |
| `k` | Server public key (URL-encoded base64 PUBLICKEYBLOB) |
| `c` (repeated) | Custom properties in order: Company, Site, Department, Device Type... (up to 8). Attacker values such as `Exploited` or `crypto client` have been seen |
| `t`, `i`, `v`, `r` | Session name or other values; meaning inconsistent (U) |

* **Cloud:** `instance-<6 chars>-relay.screenconnect.com` or the older `server-nix<hex>-relay.screenconnect.com`, port 443. Installer URL `<tenant>.screenconnect.com/Bin/ScreenConnect.ClientSetup.(exe|msi)?e=Access&y=Guest`.
* **Self-hosted:** bare IP or a foreign domain, usually **port 8041** (`T1571`). Cracked servers are common.
* The DFIR Report recovered ImagePath from the SYSTEM hive **.LOG1** after Sysmon truncation, so replay the transaction logs.

### Event logs
The provider name varies by version (`ScreenConnect`, `ScreenConnect Client (<id>)`), so **match the
`ScreenConnect` prefix plus the message text, not the event ID** (older clients log everything as EID 0).

| Log | EID | Message | Status |
|---|---|---|---|
| Application | 100 | `<operator> Connected`. Cloud shows `Cloud Account Administrator`; self-hosted shows the operator handle | V |
| Application | 101 | `<operator> Disconnected` | V |
| Application | 200 | `Executed command of length: <n>`. Length only (33 or so suggests typing) | V |
| Application | 201 | `Transferred files with action '<Transfer\|Run\|RunElevated\|RunSilentElevated>': <files>` | V |
| Application | 1, 20, 40 | client error, server connect and disconnect, transfer error | U (single source) |
| System | 7045 | `ScreenConnect Client (<id>)` service. **Two 7045s = a permanent install on top of a Support install** | V |
| Security | 4673 | SeTcbPrivilege use at connect (some sources say 4573) | V/U |
| PowerShell | 4103, 4104 | script paths containing `ScreenConnect` | V |
| Application | MsiInstaller 1033, 11707 with product `ScreenConnect Client (<id>)` | expected | U (lab) |

Not logged: files pulled from the endpoint, chat, and the operator's IP (the relay brokers it). A
modified client can suppress events.

### Process lineage
* `services.exe -> ScreenConnect.ClientService.exe (SYSTEM) -> ScreenConnect.WindowsClient.exe` (two: user and SYSTEM)
* Commands: `ClientService.exe -> cmd.exe /c "C:\Windows\TEMP\ScreenConnect\<ver>\<guid>run.cmd"`
* PowerShell tasks: `powershell.exe -ExecutionPolicy Unrestricted -File C:\WINDOWS\TEMP\ScreenConnect\<ver>\<rand>.ps1`
* Backstage: `ClientService.exe -> ScreenConnect.WindowsBackstageShell.exe` (hidden; `T1564.003`)
* Support (ClickOnce): `ScreenConnect.Client.exe -> dfsvc.exe -> WindowsClient.exe RunRole` (U)

### How attackers get it installed
* **Rogue cloud trial instance** or a **cracked self-hosted** server (8041).
* **Lures:** `invitation_cp.ClientSetup.msi`, `punchbowl_invitation.msi`, `digitalgiftcard_*.msi`,
  `SocialSecurityAdministration-Statement.msi`, `SSA_Earnings_Statement_2025.pdf.Client.exe`
  (`T1036.007`), `Invoice_Overdue.Client.exe`, `agreement_support-pdf.Client.exe`, AI-video lures.
  Delivered via email, Google Docs or Sites redirectors, GitHub Pages (accounts VH851 and Drasticc)
  and Cloudflare-fronted pages.
* **Script-delivered:** VBS `ShellExecute runas` -> `msiexec /i <temp>\installer.msi /quiet /norestart`; wscript installs followed by a Telegram beacon.
* **Daisy chain:** **Action1** pushes the MSI; wrappers signed by **SimpleHelp, GoTo Resolve, Datto/CentraStage**; ITarian script module `%TEMP%\7ZSfx000.cmd`; GoTo Resolve -> SimpleHelp -> ScreenConnect.
* **Hiding:** app.config tray, balloon and banner off; HideUL or `SystemComponent=1`; `HideFromControlPanel.exe` / `hide_from_cp.exe` from toolbox.rar.
* **Post-access:** toolbox.rar (disable Task Manager, cmd and Control Panel), WebBrowserPassView (`T1555.003`), `pin.exe` (`T1056.002`), discovery, Cobalt Strike, AsyncRAT, PureHVNC, XWorm, a second RMM, `wevtutil cl`, Defender exclusions.
* **Extra persistence:** LSA Authentication Package `ScreenConnect.WindowsAuthenticationPackage.dll`; credential provider CLSID `{6FF59A85-BC37-4CD4-C175-070CC4814204}` with a non-default name.

### Server artifacts (self-hosted ScreenConnect, when the evidence is the server)
| Artifact | Content |
|---|---|
| `App_Data\Session.db` (SQLite) | SessionEvent / SessionConnectionEvent EventType: 10 Connected, 11 Disconnected, 20 CreatedSession, 44 QueuedCommand, 47 QueuedTool, 54 ProcessedCommand, 64 ModifiedCustomProperty, 70 RanCommand (output), 71 SentMessage, 82 CopiedText, 83 CopiedFiles, 84 DraggedFiles, **85 RanFiles, 86 SentFiles**. ProcessType 1 Host, 2 Guest. **Guest-originated 85 or 86 = technician-side abuse** |
| `App_Data\security.db` | `SecurityEvent`: logins, NetworkAddress (big-endian int), UserAgent, UserName |
| `App_Data\User.xml` | New `Control Administrator` whose CreationDate equals LastPasswordChangedDate (CVE-2024-1709) |
| `App_Extensions\` | `.aspx` or `.ashx` at the root or in GUID folders = web shell (`T1505.003`) |
| Web logs | `/SetupWizard.aspx/<anything>` (CVE-2024-1709, `T1190`) |
| `C:\Windows\Temp\ScreenConnect\23.9.7.8804\*.xml` | Temp user XML (create, then delete) during exploitation |

### Sources
* https://thedfirreport.com/2023/09/25/from-screenconnect-to-hive-ransomware-in-61-hours/
* https://www.huntress.com/blog/daisy-chaining-rogue-rmm-tools · https://www.huntress.com/blog/rogue-screenconnect-social-engineering-tactics-2025 · https://www.huntress.com/blog/series-of-unfortunate-rmm-events
* https://www.huntress.com/blog/slashandgrab-screen-connect-post-exploitation-in-the-wild-cve-2024-1709-cve-2024-1708 · https://www.huntress.com/blog/detection-guidance-for-connectwise-cwe-288-2 · https://www.huntress.com/blog/how-to-know-if-your-screenconnect-server-is-hacked
* https://dfirtnt.wordpress.com/2023/07/14/rmm-screenconnect-client-side-evidence/
* https://nk0.gitbook.io/dfir/windows/forensics/3rd-party-apps/rmm/screenconnect-forensics
* https://www.huntandhackett.com/blog/revil-the-usage-of-legitimate-remote-admin-tooling
* https://newsletter.securityinbits.com/p/screenconnect-rmm-abuse-the-cloud
* https://getrff.com/blog/screenconnect-msp-attacks-find-rogue-clients/
* https://isc.sans.edu/diary/33388 · https://osandamalith.com/2026/07/07/a-phishing-email-a-fake-trial-and-a-real-backdoor/ · https://darkatlas.io/blog/screen-connect-full-analysis
* https://www.acronis.com/en-us/tru/posts/trojanized-screenconnect-installers-evolve-dropping-multiple-rats-on-a-single-machine/
* https://www.levelblue.com/blogs/spiderlabs-blog/malicious-screen-connect-campaign-abuses-ai-themed-lures-for-xworm-delivery
* https://docs.velociraptor.app/exchange/artifacts/pages/screenconnect/ · https://github.com/jacobeturpin/python-screenconnect (EventType enum)
* Sigma: https://detection.fyi/sigmahq/sigma/windows/builtin/application/screenconnect/win_app_remote_access_tools_screenconnect_command_exec/
* KAPE: https://github.com/EricZimmerman/KapeFiles/blob/master/Targets/Apps/ScreenConnect.tkape · LOLRMM: https://lolrmm.io/tools/screenconnect/

---

## Tier 1: deep parsers

### AnyDesk (Lab: 9.8.5, round 1, 2026-12-06; V: course notes, SANS poster, inversecos, Synacktiv)
| Item | Installed | Portable |
|---|---|---|
| Binary | `%ProgramFiles(x86)%\AnyDesk\AnyDesk.exe` | Anywhere (often Downloads) |
| Service | `AnyDesk`, DisplayName `AnyDesk Service`, ImagePath `"...AnyDesk.exe" --service`, Start=2 (Lab) | none |
| Config | `%ProgramData%\AnyDesk\service.conf`, `system.conf` | `%APPDATA%\AnyDesk\user.conf`, `system.conf` |
| Operational log | `%ProgramData%\AnyDesk\ad_svc.trace` (Lab) | `%APPDATA%\AnyDesk\ad.trace` (Lab) |
| Incoming sessions | `connection_trace.txt` (both locations): time, auth type **User / Passwd / Token**, remote ID, alias | same |
| File transfers | `file_transfer_trace.txt` (upload = from the endpoint, download = to the endpoint; Lab) | same |
| Chat | `%APPDATA%\AnyDesk\chat\*.txt` | same |
| Also | `C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\AnyDesk\` | |
* **Formats seen in the lab (9.8.5, Lab):**
  * `connection_trace.txt` and `file_transfer_trace.txt` are UTF-16LE **without a BOM**, minutes only:
    `Incoming \t2026-12-06, 02:47 \tUser \t<id> \t<id>`.
  * Transfers carry the quoted file name only, no path, with a start and a finish line:
    `File Manager\t<date>, <HH:MM>\tstart|finish\tupload|download\t'<name>' (~<n> B out of <n> B)`.
  * `ad_svc.trace` gives the seconds: `Accepting from <id>.`, `Logged in from <ip>:<port> on relay <id>.` (the
    participant's IP), `Authenticated by local user.` or `Authenticated with correct passphrase of profile
    '_unattended_access'.`, `Session closed locally|by remote side: ...`, `* Version 9.8.5 (...)`.
  * `External address: <ip>` in `ad_svc.trace` is **the endpoint's own public IP**, not the operator's.
  * `ad.trace`: `Incoming session request: - (<id>)` then `Remote version: <x.y.z>` (the operator's client).
* **Controller:** remote AnyDesk ID plus alias from connection_trace; remote IP and relay from the trace logs.
* **Unattended:** stored twice in 9.8.5 (Lab): `ad.anynet.pwd_hash` / `pwd_salt` in service.conf, and
  `ad.security.permission_profiles._unattended_access.pwd` / `.salt` in system.conf. 4688 shows the attacker
  pattern `cmd /c "echo <pw> | "C:\Program Files (x86)\AnyDesk\AnyDesk.exe" --set-password"`: the password is in
  the parent cmd's command line.
* **Events:** 7045 service install; 4688 install and `--set-password` command lines.

### TeamViewer (Lab: 15.84.6, round 2, 2026-12-06; V: course notes, SANS poster)
| Item | Location |
|---|---|
| Install | `%ProgramFiles%\TeamViewer\` or `%ProgramFiles(x86)%\TeamViewer\` |
| Service | `HKLM\SYSTEM\CurrentControlSet\Services\TeamViewer` -> `TeamViewer_Service.exe`, auto, LocalSystem (Lab: "Start TeamViewer with Windows") |
| Config | `HKLM\SOFTWARE\TeamViewer` (local ClientID, Version; Lab) |
| Install log | `%TEMP%\TeamViewer\TV<version>Install.log` |
| Main log | `%ProgramFiles%\TeamViewer\TeamViewer<ver>_Logfile.log` (+ `_OLD`): account e-mail (LoginService), the operator's IP on a direct session, TeamViewer's servers, transfers (formats below; Lab) |
| Incoming sessions | `%ProgramFiles%\TeamViewer\Connections_incoming.txt`: remote ID, remote display name, start and end (`dd-MM-yyyy HH:mm:ss`, UTC on a UTC host), local user, type (`RemoteControl`), GUID (Lab) |
| Outgoing | `%APPDATA%\TeamViewer\Connections.txt` |
| Network | `TVNetwork.log` |
| MRU | `%APPDATA%\TeamViewer\MRU\RemoteSupport\*` |

* **Formats seen in the lab (15.84.6, Lab):**
  * Into the endpoint: `HandleIncomingTransferNewFile: Receiving file "C:\...\x.txt"`, then
    `LogReceiveFileFinished: sourcePath: "x.txt", targetPath: "C:\...\x.txt"`.
  * Out of the endpoint: `SendFilesToParticipant::Send: Send file 0 (x.txt)`, then
    `LogSendFileFinished: sourcePath: "C:\...\x.txt"`. The old "Download from" / "Send file <path>" phrases were not seen.
  * Operator's address (direct session only): `UDPv4: punch received a=<ip>:<port>`, then `TraceRoute to <ip>`.
    A relayed session shows only TeamViewer's router.
  * TeamViewer's servers (never the operator): `Connecting to endpoint <ip>:5938`, `KeepAlive-Connection initialized ... (IP: <ip>)`,
    `proxy -- IP <ip>`, `Router: ID=<n>, IP-address="<ip>"`.
  * This endpoint: `IP: <ip>` in the log header.
  * The remote display name in Connections_incoming.txt is whatever the operator set: in the lab it was a
    real person's name. Treat it as personal data.
  * Installed files keep TeamViewer's build time as their modified time (4 days before the install); the
    created time is the install.
  * No commands are logged. Prefetch run times inside the session are the only link (RR-H08).

### Atera (V: course notes)
| Item | Location |
|---|---|
| Install | `%ProgramFiles%\ATERA Networks\AteraAgent\` |
| Setup log | `%windir%\Temp\AteraSetupLog.txt`: install time, **AccountId**, **tenant e-mail** |
| Service | `AteraAgent` -> `AteraAgent.exe`, Start=2 |
| Tenant | `HKLM\SOFTWARE\ATERA Networks\AlphaAgent`: AccountId, IntegratorLogin (e-mail), AgentId |
| Interactive commands | `...\AteraAgent\Packages\AgentPackageRunCommandInteractive\log.txt` or `...\AteraAgent\Agent\Packages\...\log.txt`: command, time and **output** |
| Events | 7045; MsiInstaller 1033 and 11707; 4688 with an Atera package parent; PowerShell 400 and 4104 |
| Note | Atera pushes Splashtop or AnyDesk for interactive access; check those artifacts too |

### Splashtop Streamer (V: course notes)
| Item | Location |
|---|---|
| Install | `%ProgramFiles(x86)%\Splashtop\`, `%ProgramData%\Splashtop\`, `%LOCALAPPDATA%\Splashtop\` |
| Services | `SplashtopRemoteService`, `SSUService` (updater) |
| Session log | `...\Splashtop Remote\Server\log\SPLog.txt`: relay, account, operator host, transfers |
| Transfer log | `%ProgramData%\Splashtop\Temp\log\FTCLog.txt`: time, full path, direction, status, remote IP |
| Last client | `HKLM\SOFTWARE\WOW6432Node\Splashtop Inc.\Splashtop Remote Server\ClientInfo`: public IP, account, operator host |
| Event log | Splashtop Streamer Status/Operational: 1 (opened), **200 (joined team: owner account plus server)**, 300 (online). Remote Session/Operational: **1000 start, 1001 end**, 1100 and 1101 file transfer |
| Events | MsiInstaller 1033 and 11707; 7045 |

### Supremo (V: course notes)
| Item | Location |
|---|---|
| Install | `%ProgramFiles(x86)%\Supremo\` (Supremo.exe, SupremoService.exe) |
| Service | `SupremoService`, Start=2. Portable mode first creates a temporary RunAsSys service running `SupremoSystem.exe` from user Temp (demand start) |
| Logs | `%ProgramData%\SupremoRemoteDesktop\Log\`: `SupremoService.00.Service.log`, `Supremo.00.Client.log` (relay host and port), `Supremo.00.Incoming.log` (remote hostname), `Supremo.00.ReportsQueue.log` (session start and end), `Supremo.00.FileTransfer.log` |
| Network | `*.nanosystems.it`, `*.nanosystems.com`, TCP 443 and 5938 |

### Remote Utilities (V: course notes)
| Item | Host (installed) | Agent (portable) |
|---|---|---|
| Binary | `%ProgramFiles(x86)%\Remote Utilities - Host\rutserv.exe` | `%APPDATA%\Remote Utilities Agent\<ver>\<rand>\rutserv.exe` |
| Log | `%ProgramData%\Remote Utilities\Logs\rut_log_yyyy-mm.html` | `%APPDATA%\Remote Utilities Agent\Logs\rut_log_yyyy-mm.html` |
| Config | `HKLM\SOFTWARE\Usoris\Remote Utilities Host\Host\Parameters` | `HKCU\SOFTWARE\Usoris\Remote Utilities\Host\Parameters` |
| Service | `RManService` | none |
* **Log content:** relay, remote public IP, connection mode (Full Control, Terminal, File Transfer, Task Manager, Remote Registry, Remote Execution), connect and disconnect times, FTP transfers.
* **Terminal:** 4688 shows `rutserv.exe -> cmd.exe or powershell.exe -> ...`.

### SimpleHelp (V: CISA AA25-163A, KAPE)
| Item | Location |
|---|---|
| Install | `C:\ProgramData\JWrapper-Remote Access\` (also `%APPDATA%\JWrapper-Remote Access`); setup wrapper `%APPDATA%\JWrapper-SimpleSetup\`; technician `%APPDATA%\JWrapper-SimpleHelp Technician\` |
| Binaries | Remote Access.exe, simpleservice.exe, windowslauncher.exe, elev_win.exe, simplegatewayservice.exe |
| Service | "Remote Access Service" **U** |
| Controller | `...\JWAppsSharedConfig\serviceconfig.xml` `<ConnectTo ...>`: the **server address(es)** |
| Logs | `C:\ProgramData\JWrapper-Remote Access\logs\`, `C:\ProgramData\SimpleHelp\logs\` |
| Registry | `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\SimpleSetup` |
| Abuse | CVE-2024-57727 (ransomware via MSP SimpleHelp servers); 3-letter EXEs (`aaa.exe`) after Jan 2025 |

### NetSupport Manager / NetSupport RAT (V: SANS ISC 31018, Censys, Red Canary, The DFIR Report)
| Item | Location |
|---|---|
| Legit install | `C:\Program Files (x86)\NetSupport\NetSupport Manager\` |
| RAT kit (portable) | `client32.exe` (often renamed), `client32.ini`, `NSM.LIC`, `HTCTL32.DLL`, `PCICHEK.DLL`, `PCICL32.DLL`, `TCCTL32.DLL`, `remcmdstub.exe` in a random folder under `%APPDATA%`, `%LOCALAPPDATA%` or `%ProgramData%` |
| Controller | `client32.ini [HTTP]`: **GatewayAddress=host:port**, SecondaryGateway, **GSK**; silent flags `[Client] ShowUIOnConnect=0`, `SysTray=0` |
| Licence pivot | `NSM.LIC` licensee and serial |
| Persistence | HKCU Run or a scheduled task (RAT); service "Client32" **U** (legit) |
| Network | gateway on 443 (POST `fakeurl.htm`); `geo.netsupportsoftware.com` (geo check = strong RAT tell) |
| Logs | none documented **U** |

### RustDesk (Lab: 1.5.3, round 3, 2026-12-06; V: hbb_common source, KAPE, The DFIR Report 2026-06-29)
| Item | Location |
|---|---|
| Install | `C:\Program Files\RustDesk\RustDesk.exe`; portable `rustdesk*.exe` |
| Service | `RustDesk`, ImagePath `"...RustDesk.exe" --service`; Startup `RustDesk Tray.lnk` |
| Controller | `RustDesk2.toml [options]`: **custom-rendezvous-server, relay-server, api-server, key** (`%APPDATA%\RustDesk\config\` and `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\`) |
| Host identity | `RustDesk.toml`: id or enc_id (`00...`, encrypted in 1.5.3), password (`01...`, encrypted) plus salt (Lab) |
| Settings | `RustDesk2.toml`: top-level `rendezvous_server` (in use), `[options] direct-server = 'Y'` and `direct-access-port` (direct IP access), `verification-method`, `local-ip-addr` (Lab) |
| Peers (outgoing) | `config\peers\<id>.toml` |
| Logs | `...LocalService\...\RustDesk\log\server\`: sessions and addresses; `%APPDATA%\RustDesk\log\cm\`: file transfers (Lab, formats below) |
| Network | default `rs-ny.rustdesk.com`, `*.rustdesk.com`; TCP 21115-21119, UDP 21116 |

* **Formats seen in the lab (1.5.3, Lab):** lines start `[YYYY-MM-DD HH:MM:SS.ffffff +HH:MM]`.
  * `log\server`: `#<n> Connection opened from <ip>:<port>.` and `#<n> Connection closed: <reason>`, paired by number. The peer's
    RustDesk ID is not logged.
  * `Handle intranet from <ip>:<port>`: RustDesk's server saw the operator behind this endpoint's own public IP
    (same router). That IP is the endpoint's, never a block target.
  * `create_relay requested from <ip>:<port>, relay_server: <host>`: the peer's public address and the relay.
  * `log\cm` (the logged-on user's profile): `new write File: <path>` = into the endpoint, `new read File: <path>` = out of it.
  * The installer stamps `usbmmidd_v2` driver files with the vendor's 2021 time (created == modified). The
    versioned download name `rustdesk-<ver>-x86_64.exe` keeps OriginalFileName `rustdesk.exe`.
  * RustDesk ends its own helper with `cmd /c "taskkill /F /IM RuntimeBroker_rustdesk.exe"` (4688, parent RustDesk.exe).
  * A portable run first writes a full config and log set under the user's `%APPDATA%\RustDesk`.

### MeshAgent / MeshCentral (Lab: agent build 2026-Feb-15, round 11, 2026-12-18; V: MeshAgent source, MeshCentral docs, Microsoft 2026-09-24, Wazuh, CISA AA25-071A)
| Item | Location |
|---|---|
| Install | `C:\Program Files\Mesh Agent\MeshAgent.exe` (often renamed); installed with **`<agent>.exe -fullinstall`** (4688 / Sysmon 1), often from a staging folder (`C:\Users\Public\`, Temp). The PE Product / description ("MeshCentral ... Agent") is built into the file and survives renaming, but the server owner can change it (`agentfileinfo`) |
| Service | "Mesh Agent" (renameable with `--meshServiceName`); 7045 display "Mesh Agent background service"; runs as LocalSystem |
| Controller | `MeshAgent.msh` (plain text): **MeshServer=wss://host:443/agent.ashx**, MeshID, ServerID, MeshName (the device group in the operator's console); `MeshAgent.db` caches the same |
| Registry | `HKLM\SOFTWARE\Open Source\<service name>`: **MeshServerUrl** (same server: second source if the .msh was changed), NodeId, MeshId, MeshServerId, AgentHash, CommitDate (agent build). `Open Source\MeshAgent2`: KeyStore. The service ImagePath ends with **`--installedByUser="<SID>"`** (also `_InstalledBy`): the account that ran the installer |
| Firewall | `-fullinstall` adds **"Mesh Agent WebRTC Traffic"**: inbound UDP allow for MeshAgent.exe on all profiles (RR-P07) |
| Shells | Each console terminal goes through a scheduled task: the agent creates **`\MeshUserTask`** (4698), starts it and deletes it (4699) about 15 ms later. TaskScheduler logs 106 / 140 / 200 / 141 too, but 106's UserContext is the machine account that registered the task, not the shell's account. The 4698 **UserId** is S-1-5-18 for an **Admin Shell** (SYSTEM) or the user's SID for a **User Shell**. svchost runs `MeshAgent.exe -b64exec <base64>` (decodes to `require('win-dispatcher').connect('<n>')`), which starts conhost and **cmd.exe**; the operator's commands (whoami, hostname) are cmd.exe's children in 4688. Every 5 minutes the agent also runs `-b64exec` with `win-deskutils ... getSeconds`: the idle-time poll, not an operator |
| Logs | `*.log` in the install directory |
| Network | Outbound WebSocket 80 / 443 to the server the operator runs: nothing connects in |
| Abuse | Storm-2570 renames binaries and services; installed alongside Tactical RMM; Medusa (CISA AA25-071A) |

### Tactical RMM (V: rmmagent Go source)
| Item | Location |
|---|---|
| Install | `C:\Program Files\TacticalAgent\tacticalrmm.exe`, plus MeshAgent |
| Service | `tacticalrmm`, plus "Mesh Agent" |
| Controller | `HKLM\SOFTWARE\TacticalRMM`: **BaseURL, ApiURL**, AgentID, AgentPK, Token, MeshDir |
| Log | `C:\Program Files\TacticalAgent\agent.log` (check-ins, scripts, commands) |

### PDQ Deploy (V: PDQ docs (database, files and registry settings, target service), CISA AA25-071A, The DFIR Report 2025-02-24; audit log and console_summary formats U)
Agentless: the console reaches each target over SMB, copies a runner into ADMIN$, runs it as a temporary service and
deletes it. Evidence sits on two kinds of host.

| Item | Location |
|---|---|
| Console install | `C:\Program Files (x86)\Admin Arsenal\PDQ Deploy\` (PDQDeployConsole.exe, PDQDeployService.exe); service **`PDQDeploy`** (7045 `"...\PDQDeployService.exe" service`); a console brought in by an attacker can run from anywhere (`C:\Temp` in The DFIR Report's LockBit case) |
| Console history | `C:\ProgramData\Admin Arsenal\PDQ Deploy\Database.db` (+ `-wal`, `-shm`: copy all three): SQLite, **`Deployments`** (package, console user, console, started, finished) joined to **`DeploymentComputers`** (target, status) on DeploymentId. **Times are the console's local time.** History is purged after 30 days by default; column names change between versions |
| Console logs | `PDQDeployAuditLog.log` (plain text: new packages with their full command, deployments; `Created` times end with the UTC offset); `console_summary.txt` (Background Service User, Run As, **License Email**) |
| Target service | 7045 **`PDQDeployRunner-<n>`** (n is usually 1; higher when pushes overlap or an old runner was left), image `%windir%\AdminArsenal\PDQDeployRunner\service-<n>\PDQDeployRunner-<n>.exe` (stored with `%windir%`), account = the deploy user; 7036 running / stopped = how long the push ran |
| Target source | 5145 (detailed file share) / 5140 (`ADMIN$`) / 4624 type 3 seconds before the 7045: the **console's address**. RogueRMM reads 5140 and 4624 (5145 can run to millions of records) |
| Target process tree | `PDQDeployRunner-<n>.exe` -> `cmd.exe` (`script.cmd`) -> PDQ's PowerShell wrapper -> the package command -> its payload. The runner, its scripts and its service are deleted seconds after the push |
| Abuse | Medusa pushed its encryptor with PDQ Deploy (CISA AA25-071A); LockBit affiliates brought their own console (The DFIR Report 2025-02-24); PDQ rotated its signing certificate in Oct 2025 after free-trial misuse |

### Action1 (Lab: agent 6.1.728.1, round 4, 2026-12-18; V: SANS ISC 33400, LOLRMM, KAPE)
| Item | Location |
|---|---|
| Install | `C:\Windows\Action1\` (action1_agent.exe, action1_remote.exe, 7z.dll, sas.dll; folders `logs\`, `scripts\`, `batch_data\`, `running_batches\`, `package_downloads\`, `datasource_data\`, `rule_data\`, `keychain\`, `profiles\`) |
| Service | `A1Agent` (`action1_agent.exe service`, LocalSystem, auto); MSI "Action1 Agent" (11707); 4688 `action1_agent.exe inst_token:<base64>` at install (**an enrolment token: redact it**) and `action1_agent.exe loggedonuser` (the agent in the user's session, started from its own PowerShell) |
| Controller | `HKLM\SOFTWARE\WOW6432Node\Action1\Agent` **CustomerId** (org GUID), with `MSI`, `INSTALLDIR`, **`PrivateKey`, `Certificate` (never read out)**; `WOW6432Node\Action1` `agent.guid`, `system.id`, `disk.serial` |
| Files | `first_install` (no extension): `{"first_install_timestamp": "yyyy/mm/dd HH:MM:SS"}` UTC; `previousUser.txt`: `HOST\user` (last logged-on user); `what_is_this.txt` (vendor notice) |
| Logs | `logs\action1_log_<yyyy-mm-dd>_<HH-MM-SS>~<pid>.log`, lines `yymmdd HH:MM:SS+0000[1,<thread>] <message>`. `Starting CoreMain. Customer ID: <org>, service ID: <agent>, computer name: <host>, full version: <v>`; `Use address to server connection: server.<region>.action1.com:443` (Action1's cloud); `[ATPRules] COMMAND_S: {json}`: every script the console sends, as `data_sources[]` with `name`, `script_text` and **`"builtin": "yes"` for Action1's own inventory queries** (Installed Software, Antivirus Status...). A script without it was written in the console |
| Execution | The agent runs every script as `powershell -NoLogo -NonInteractive -NoProfile -ExecutionPolicy Bypass -Command -` **with the script on stdin**: 4688 never shows it (lab: 48 runs in 20 min after install). Start-up probe: `-Command "$ExecutionContext.SessionState.LanguageMode"`. Script text is in the log (and 4104 if enabled) |
| Not seen yet | Console scripts and software deployment (needs a verified account): `scripts\`, `batch_data\`, `running_batches\` stayed empty in the lab |
| Network | `*.action1.com:443`, `a1-backend-packages.s3.amazonaws.com` |
| Abuse | **Huntress 2026-03: used to push rogue ScreenConnect MSIs (daisy chain)**; Monti; PDF-invoice phishing (ISC 2026-10) |

### Level.io (V: dfirtnt, KAPE, Arctic Wolf)
| Item | Location |
|---|---|
| Install | `C:\Program Files\Level\` (level.exe, osqueryi.exe, winpty-agent.exe); installer `C:\Windows\Temp\level-windows-amd64.exe` |
| Service | "Level", ImagePath `level.exe --key <KEY> --action=run`: **the API key is in the ImagePath and in 4697** |
| Task | `\Level\Level Watchdog` (4698) |
| Log | `C:\Program Files\Level\level.log` ("Terminal/ Start", "Capturing whole desktop") |
| Events | 4697, 4698, 4798, Firewall 2004; base64 technician notice in the command line |
| Network | agents., online., builds. and downloads.level.io; realtime.ably.io, rest.ably.io |

### LogMeIn / GoTo Resolve / Rescue (V: Cyber Triage, KAPE, ASEC; GoTo tenant location U)
| Product | Key artifacts |
|---|---|
| LogMeIn Pro/Central | Services LogMeIn, LMIGuardianSvc; `C:\ProgramData\LogMeIn\LogMeIn.log`, `LMIYYYYMMDD.log`; **Application source LogMeIn: 102/105 logon and logoff (IP, user), 104 failed, 202/205 session start and end (IP, user)**; `%LOCALAPPDATA%\LogMeInIgnition\LogMeInIgnition.log` (account e-mail) |
| LogMeIn Rescue | `%LOCALAPPDATA%\LogMeIn Rescue Applet\LMIR*.tmp\lmi_rescue.exe`; `session.log`; `HKLM\SOFTWARE\WOW6432Node\LogMeInRescue` |
| GoTo Resolve | `C:\Program Files (x86)\GoTo Resolve Unattended\<id>\`; service `GoToResolve_*`; `HKLM\SOFTWARE\GoTo Resolve Unattended\`; CompanyId location **U** |
| GoTo Assist | `%LOCALAPPDATA%\Temp\LogMeInLogs\` |
| Network | `*.logmein.com`, `logmein-gateway.com`, `*.logmeinrescue.com`, `*.getgo.com`, `*.gotoassist.com`, `*.fastsupport.com`, `helpme.net` |

### Quick Assist (V: hackuponthegale, Microsoft Storm-1811, KAPE)
* No service and no event provider of its own.
* `%LOCALAPPDATA%\Temp\QuickAssist\EBWebView\Default\History` (SQLite, `urls`): `screenshare` = last session joined, `status/ended` = end; on the sharer, the `roleselection#` visit count increases only when control was granted.
* Secure Preferences creation time = first session; Network Action Predictor and DIPS modification times bracket the last session.
* Security 5058 (key "Desktop Sharing", process quickassist.exe), if auditing is on; SRUM bytes.
* DNS `rdprelayv3*.support.services.microsoft.com` = a screen share happened.
* **Hunt RR-D04:** Quick Assist session followed by an RMM install (Storm-1811 then ScreenConnect or NetSupport).

---

## Tier 2: presence plus generic evidence

Mostly paths, services and domains. Controller fields are **U** unless marked.

| Tool | Paths and binaries | Service | Controller / logs | Network |
|---|---|---|---|---|
| N-able N-central / N-sight / Take Control | `...\N-able Technologies\Windows Agent\bin\agent.exe`; `...\Msp Agent\msp-agent-core.exe`; `Advanced Monitoring Agent\` (BASupSrvc.exe) | Windows Agent Service, Windows Agent Maintenance Service, MSPAgent | `...\Windows Agent\config\ServerConfig.xml` (server, **V**); logs `...\log\` **U** | own N-central host; `*.system-monitor.com`; `*.mspa.n-able.com` |
| Datto RMM (CentraStage) | `%ProgramFiles(x86)%\CentraStage\CagService.exe`, `%ProgramData%\CentraStage\AEMAgent\AEMAgent.exe` | CagService | `HKLM\SOFTWARE\CentraStage` DeviceID; `CentraStage\log.txt` + `archives\` (**V**, vendor); `AEMAgent\DataLog\aemagent.log` | `*.centrastage.net`, `*.rmm.datto.com` |
| Zoho Assist | `%LOCALAPPDATA%\ZohoMeeting\`, `...\ZohoMeeting\UnAttended\ZohoMeeting\` (ZA_Access.exe, ZohoURSService.exe) | ZohoURSService **U** | logs `...\ZohoMeeting\log` | `*.zohoassist.com`, `assist.zoho.com` |
| PDQ Connect | `pdq-connect-agent.exe`; `C:\ProgramData\PDQ\PDQConnectAgent\` | PDQConnectAgent **U** | agent DB **U** | `app.pdq.com`, `cfcdn.pdq.com` |
| Syncro | `C:\Program Files\RepairTech\Syncro\app-<ver>\` | Syncro, Syncro Overmind **U** | `HKLM\SOFTWARE\RepairTech\Syncro` **U** | `*.syncromsp.com`, `kabuto.io` |
| NinjaOne | `NinjaRMMAgent.exe`; `C:\ProgramData\NinjaRMMAgent\` | NinjaRMMAgent **U** | `...\NinjaRMMAgent\Logs\NinjaRMMAgent_*.txt` (**V**, vendor) | `*.ninjarmm.com`, `*.rmmservice.*` |
| Kaseya VSA | `C:\Program Files (x86)\Kaseya\<agentid>\` (AgentMon.exe) | Kaseya Agent **U** | `KaseyaD.ini` **U**; `agentmon.log*`; `C:\ProgramData\Kaseya\Log\...` (**V**, vendor) | VSA server, `*.kaseya.net` |
| DWAgent | `C:\Program Files\DWAgent\` | DWAgent | `dwagent.log`, `native\service.log` (**V**, vendor) | `*.dwservice.net` |
| UltraViewer | `C:\Program Files (x86)\UltraViewer\` | UltraViewService **U** | `ConnectionLog.Log` (partner IDs), `UltraViewerService_log.txt` | `*.ultraviewer.net` |
| FleetDeck | `C:\Program Files (x86)\FleetDeck Agent\` | FleetDeck Agent Service | logs `C:\Windows\Temp\FleetDeck\` | `*.fleetdeck.io` |
| ITarian / Comodo | `...\ITarian\Endpoint Manager\` or `...\Comodo\Endpoint Manager\` | ITSMService, RmmService **U** | `rmmlogs\` | `*.itsm-us1.comodo.com`, `remoteaccess.itarian.com` |
| Pulseway | `C:\Program Files\Pulseway\` (PCMonitorSrv.exe) | PC Monitor; task PulsewayServiceCheck | `HKLM\SOFTWARE\MMSOFT Design\PC Monitor`; **Application 24001 (remote control, run command) and `Pulseway-CommandAudit.evtx` 24001 (actual commands)** (**V**, Cyber Triage) | `*.pulseway.com` |
| ManageEngine Endpoint Central | `...\ManageEngine\UEMS_Agent\` **U** | dcagentservice | KAPE ManageEngineLogs | `*.manageengine.com` |
| Chrome Remote Desktop | `...\Google\Chrome Remote Desktop\<ver>\remoting_host.exe` | chromoting **U** | `C:\ProgramData\Google\Chrome Remote Desktop\host.json` (host_id); `paired-clients` key | `remotedesktop-pa.googleapis.com` |
| Everything else in LOLRMM (around 260) | from `catalog/lolrmm.json` | from catalog | none | from catalog |

## Tunnels

Reported because they are often deployed next to RMMs (for example AnyDesk plus ngrok in a Trend Micro case).

| Tool | Artifacts |
|---|---|
| cloudflared | Service "Cloudflared", ImagePath `tunnel run --token <TOKEN>` (or `--token-file` under `C:\ProgramData\cloudflared\`); `.cloudflared\` configs; Application source "Cloudflared"; 7844 to `*.argotunnel.com`; `*.trycloudflare.com` |
| ngrok | `ngrok.exe`, `ngrok.yml` (authtoken = account pivot, path **U**); `*.ngrok-free.app`, `*.ngrok.io` |

---

## Generic Windows events

| Log | IDs | Why |
|---|---|---|
| System | 7045, 7036, 7040 | Service install, state, start type |
| Security | 4697 | Service install (when audited) |
| Security | 4688 | Installer command line, `--set-password`, RMM -> shell lineage |
| Security | 4624 (2, 3, 10), 4672 | Logons inside session windows (RustDesk `--cm` 4624 type 2 from 127.0.0.1) |
| Security | 4720, 4732, 4798 | Account creation, group add, enumeration |
| Security | 5058 | Quick Assist "Desktop Sharing" key |
| Security / System | 1102 / 104 | Logs cleared |
| Application | MsiInstaller 1033, 11707, 1040, 1042 | MSI install product, version and time |
| Application | vendor providers | ScreenConnect Client, LogMeIn 102/104/105/202/205, Pulseway 24001, Cloudflared |
| Windows PowerShell | 400, 600 | Engine start (host application = RMM) |
| PowerShell/Operational | 4103, 4104 | Script content |
| Sysmon | 1, 3, 11, 22 | Lineage, relay connections, drops, DNS |
| Defender/Operational | 1116, 1117, 5001, 5007 | Detections, tampering, exclusions |
| TaskScheduler/Operational | 106, 140, 141, 200 | Task persistence |
| Firewall | 2004, 2006 | Rule added or removed for the RMM |
| Splashtop Streamer | 1, 200, 300, 1000, 1001, 1100, 1101 | Registration, sessions, transfers |

## Licences of bundled reference data

* **LOLRMM: Apache-2.0.** The derived `catalog/lolrmm.json` keeps Apache-2.0, the LICENSE text, a
  "modified" note and per-tool References in `NOTICE` / `catalog/LICENSE-LOLRMM`.
  * Raw YAML: `https://raw.githubusercontent.com/magicsword-io/LOLRMM/main/yaml/<name>.yaml`
  * JSON: `https://lolrmm.io/api/rmm_tools.json`
  * Schema: `bin/spec/lolrmm.spec.json`. Parser caveats: PEMetadata is an object or a list, ports
    are a mix of int and string, domains contain `user_managed`, and there are duplicate entries.
* **KapeFiles: MIT.** It is a second source of log paths (`Targets/Apps/*.tkape`).

## Sources

* SimpleHelp: https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-163a
* NetSupport: https://isc.sans.edu/diary/31018 · https://redcanary.com/threat-detection-report/threats/netsupport-manager/ · https://thedfirreport.com/netsupport-intrusion-results-in-domain-compromise
* RustDesk: https://github.com/rustdesk/hbb_common/blob/main/src/config.rs · https://thedfirreport.com/2026/06/29/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira-3/
* MeshAgent: https://docs.meshcentral.com/meshcentral/agents/ · https://github.com/Ylianst/MeshAgent
* Tactical RMM: https://github.com/amidaware/rmmagent
* Action1: https://isc.sans.edu/diary/33400
* Level: https://dfirtnt.wordpress.com/2023/09/05/rmm-level-io-forensic-artifacts-and-evidence/
* LogMeIn: https://www.cybertriage.com/blog/dfir-next-steps-suspicious-logmein-use/ · https://asec.ahnlab.com/en/90968/
* Quick Assist: https://hackuponthegale.github.io/blog/dfir/QuickAssist1 · https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/
* Datto: https://rmm.datto.com/help/en/Content/5AGENT/LogFile.htm
* NinjaOne: https://www.ninjaone.com/docs/endpoint-management/device-management-troubleshooting/finding-and-collecting-ninjaone-log-files/
* Kaseya: https://helpdesk.kaseya.com/hc/en-gb/articles/229009708-Live-Connect-Log-File-Locations
* DWAgent: https://docs.dwservice.net/docs/site/basic-definitions/log-file/
* Pulseway: https://www.cybertriage.com/blog/dfir-next-steps-suspicious-pulseway-use/
* Daisy chaining: https://www.huntress.com/blog/daisy-chaining-rogue-rmm-tools
* LOLRMM: https://github.com/magicsword-io/LOLRMM · KapeFiles: https://github.com/EricZimmerman/KapeFiles
