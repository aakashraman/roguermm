<#
.SYNOPSIS
  Collect what RogueRMM reads from a LAB Windows VM into a KAPE-style folder (<Out>\C\...).

.DESCRIPTION
  For the lab plan in docs\LAB-VALIDATION.md, on a throwaway VM you own. Run it inside the VM from an elevated
  PowerShell, at the end of each round. For real cases use KAPE (!SANS_Triage plus the RemoteAdmin targets) or
  Velociraptor: their collection is forensically sound and logged; this script is not.

  Copies:
    registry   SYSTEM, SOFTWARE (reg save), this account's NTUSER.DAT (reg save HKCU), Amcache.hve with its
               .LOG1/.LOG2 (esentutl /vss)
    logs       System, Security, Application, PowerShell, Sysmon, Task Scheduler, RDP session manager, Defender,
               and every channel whose name matches an RMM vendor (Splashtop, ScreenConnect, ...)
    files      Prefetch, Windows\System32\Tasks, Windows\Temp, Windows\SystemTemp, and only the RMM vendor folders
               in Program Files, ProgramData, C:\Windows, the service profiles and each user's AppData; each user's
               Downloads and Desktop (installers); files up to 50 MB
  Writes <Out>\collection.txt (what was copied, from where, when, in UTC) and <Out>\file-times.csv (each copied
  file's created and modified time in UTC, because a zip keeps neither; scripts\lab\unzip_lab.py restores them).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\collect_lab.ps1 -Out C:\lab\round-anydesk
#>
param([Parameter(Mandatory = $true)][string]$Out)

$ErrorActionPreference = "Stop"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this from an elevated (Administrator) PowerShell inside the lab VM."
}
if ((Test-Path $Out) -and (Get-ChildItem $Out -Force | Select-Object -First 1)) { throw "$Out is not empty" }

$vendors = "ScreenConnect|ConnectWise|AnyDesk|TeamViewer|LogMeIn|GoTo|ATERA|Splashtop|JWrapper|SimpleHelp|" +
           "NetSupport|RustDesk|Mesh|Action1|PDQ|Admin Arsenal|AdminArsenal"
$C = Join-Path $Out "C"
$log = Join-Path $Out "collection.txt"
New-Item -ItemType Directory -Force $C | Out-Null
"RogueRMM lab collection of $env:COMPUTERNAME by $env:USERNAME, started $((Get-Date).ToUniversalTime().ToString('u'))" |
    Set-Content -Encoding utf8 $log
function Note([string]$text) { Write-Host $text; Add-Content -Encoding utf8 $log $text }

function Copy-Tree([string]$Src, [string]$Rel, [int]$Levels = 8) {
    # robocopy: keeps timestamps, skips files over 50 MB, no retries; exit codes 0-7 mean success
    if (-not (Test-Path -LiteralPath $Src)) { return }
    $dst = Join-Path $C $Rel
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    robocopy $Src $dst /E /LEV:$Levels /COPY:DAT /DCOPY:T /MAX:52428800 /R:0 /W:0 /XJ /NP /NFL /NDL /NJH /NJS | Out-Null
    $code = $LASTEXITCODE; $ErrorActionPreference = $old
    $why = if ($code -ge 8) { " (some files skipped: in use or access denied)" } else { "" }
    Note ("  {0,-70} robocopy exit {1}{2}" -f $Src, $code, $why)
}

# ------------------------------------------------------------------ registry
$cfg = Join-Path $C "Windows\System32\config"
$me = Join-Path $C "Users\$env:USERNAME"
New-Item -ItemType Directory -Force $cfg, $me | Out-Null
Note "registry"
reg save HKLM\SYSTEM   (Join-Path $cfg "SYSTEM")   /y | Out-Null
reg save HKLM\SOFTWARE (Join-Path $cfg "SOFTWARE") /y | Out-Null
reg save HKCU          (Join-Path $me "NTUSER.DAT") /y | Out-Null
Note "  SYSTEM, SOFTWARE, NTUSER.DAT ($env:USERNAME)"
$am = Join-Path $C "Windows\appcompat\Programs"
New-Item -ItemType Directory -Force $am | Out-Null
$old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
# the hive plus its transaction logs: Amcache is usually dirty, and RogueRMM replays the logs (lab round 1)
foreach ($n in "Amcache.hve", "Amcache.hve.LOG1", "Amcache.hve.LOG2") {
    $src = "C:\Windows\appcompat\Programs\$n"
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { Note "  $n (not on this host)"; continue }
    esentutl.exe /y $src /vss /d (Join-Path $am $n) | Out-Null
    Note "  $n (esentutl /vss exit $LASTEXITCODE)"
}
$ErrorActionPreference = $old

# ------------------------------------------------------------------ event logs
$logs = Join-Path $C "Windows\System32\winevt\Logs"
New-Item -ItemType Directory -Force $logs | Out-Null
Note "event logs"
$channels = @("System", "Security", "Application", "Windows PowerShell", "Microsoft-Windows-PowerShell/Operational",
              "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-TaskScheduler/Operational",
              "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
              "Microsoft-Windows-Windows Defender/Operational")
$channels += @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object { $_.LogName -match $vendors } |
               ForEach-Object { $_.LogName })
foreach ($ch in ($channels | Select-Object -Unique)) {
    # probe first: under Stop, PowerShell 5.1 turns wevtutil's "not found" stderr into a terminating error
    if (-not (Get-WinEvent -ListLog $ch -ErrorAction SilentlyContinue)) { Note "  $ch (not on this host)"; continue }
    $file = Join-Path $logs (($ch -replace "/", "%4") + ".evtx")
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    wevtutil epl $ch $file /ow:true
    $code = $LASTEXITCODE; $ErrorActionPreference = $old
    Note "  $ch (exit $code)"
}

# ------------------------------------------------------------------ files
Note "files"
Copy-Tree "C:\Windows\Prefetch" "Windows\Prefetch" 1
Copy-Tree "C:\Windows\System32\Tasks" "Windows\System32\Tasks"
Copy-Tree "C:\Windows\Temp" "Windows\Temp" 5
Copy-Tree "C:\Windows\SystemTemp" "Windows\SystemTemp" 5
$parents = @("C:\Program Files", "C:\Program Files (x86)", "C:\ProgramData", "C:\Windows",
             "C:\Windows\ServiceProfiles\LocalService\AppData\Roaming",
             "C:\Windows\ServiceProfiles\LocalService\AppData\Local",
             "C:\Windows\ServiceProfiles\NetworkService\AppData\Roaming",
             "C:\Windows\System32\config\systemprofile\AppData\Roaming",
             "C:\Windows\System32\config\systemprofile\AppData\Local")
foreach ($u in Get-ChildItem "C:\Users" -Directory -Force -ErrorAction SilentlyContinue) {
    if ($u.Name -in @("Public", "Default", "Default User", "All Users")) { continue }
    $parents += @("$($u.FullName)\AppData\Roaming", "$($u.FullName)\AppData\Local", "$($u.FullName)\Documents")
    Copy-Tree "$($u.FullName)\Downloads" "Users\$($u.Name)\Downloads" 2
    Copy-Tree "$($u.FullName)\Desktop" "Users\$($u.Name)\Desktop" 2
}
foreach ($p in $parents) {
    foreach ($d in Get-ChildItem -LiteralPath $p -Directory -Force -ErrorAction SilentlyContinue) {
        if ($d.Name -match $vendors) { Copy-Tree $d.FullName ($d.FullName.Substring(3)) }
    }
}

# Zip keeps neither creation times nor a time zone: record every file's real UTC times so the host can restore
# them (scripts\lab\unzip_lab.py). Lab round 1 lost them.
$times = Join-Path $Out "file-times.csv"
Get-ChildItem -LiteralPath $C -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{ Path = $_.FullName.Substring($Out.Length + 1)
                       CreatedUtc = $_.CreationTimeUtc.ToString("o"); ModifiedUtc = $_.LastWriteTimeUtc.ToString("o") }
} | Export-Csv -NoTypeInformation -Encoding UTF8 $times
Note "file-times.csv (real UTC times of every collected file)"
Note "finished $((Get-Date).ToUniversalTime().ToString('u'))"
Write-Host ""
Write-Host "Collected to $Out. To move it to the host, zip it:"
Write-Host "  Compress-Archive -Path $Out -DestinationPath $Out.zip"
Write-Host "then on the host (C:\lab\roguermm, outside OneDrive):"
Write-Host "  python scripts\lab\unzip_lab.py <zip> C:\lab\roguermm"
Write-Host "  roguermm triage --root <that folder> --out <that folder>-out"
