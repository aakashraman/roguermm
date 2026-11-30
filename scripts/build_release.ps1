<#
.SYNOPSIS
    Build a RogueRMM release: the standalone Windows exe, the Python wheel, a smoke test, and SHA-256 hashes.

.DESCRIPTION
    Run from anywhere, with the project's .venv set up (pip install -e ".[dev,build]"):

        powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1
        powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1 -SkipTests     # skip pytest (not for releases)
        powershell -ExecutionPolicy Bypass -File scripts\build_release.ps1 -TestWheel     # also smoke-test the wheel

    Writes to dist\:
        roguermm-<version>-windows-x64.zip     roguermm.exe + README, LICENSE, CHANGELOG, docs, config and the
                                               fictional demo host examples\FIN-WS11
        roguermm-<version>-py3-none-any.whl    the Python package (pip install it; Python 3.11+)
        SHA256SUMS.txt                         hashes of both

    Every step must succeed: the test suite, both builds, and scripts\smoke_test.py run against the exe from the
    unzipped release folder. -TestWheel installs the wheel into a fresh virtual environment, which downloads its
    dependencies from PyPI: it is off by default.
#>
param([switch]$SkipTests, [switch]$TestWheel)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw "No .venv found. Run: py -3 -m venv .venv; .\.venv\Scripts\pip install -e "".[dev,build]""" }

function Invoke-Native {
    # Native tools write progress to stderr; in Windows PowerShell 5.1 that must not count as failure. Exit code does.
    param([string]$What, [string]$Exe, [string[]]$Arguments)
    Write-Host "==> $What" -ForegroundColor Cyan
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $Exe @Arguments
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    if ($code -ne 0) { throw "$What failed (exit $code)" }
}

Push-Location $root
try {
    $version = (& $py -c "import roguermm; print(roguermm.__version__)").Trim()
    $name = "roguermm-$version-windows-x64"
    $dist = Join-Path $root "dist"
    $work = Join-Path $root "build\release"
    Write-Host "RogueRMM $version release build" -ForegroundColor Green

    foreach ($d in @($dist, $work)) { if (Test-Path $d) { Remove-Item -Recurse -Force $d } }
    New-Item -ItemType Directory -Force $dist, $work | Out-Null

    if (-not $SkipTests) {
        Invoke-Native "test suite" $py @("-m", "pytest", "-q")
    } else {
        Write-Host "==> test suite SKIPPED (-SkipTests): not a release build" -ForegroundColor Yellow
    }

    # ------------------------------------------------------------------ wheel
    Invoke-Native "build the wheel" $py @("-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--wheel-dir", $dist, $root)
    $wheel = Get-ChildItem $dist -Filter "roguermm-*.whl" | Select-Object -First 1
    if (-not $wheel) { throw "wheel not found in $dist" }

    # ------------------------------------------------------------------ exe
    $verFile = Join-Path $work "version_info.txt"
    $nums = @($version.Split(".") | Where-Object { $_ -match '^\d+$' })      # 0.6.0.dev0 -> 0, 6, 0
    $v = (($nums + @("0", "0", "0", "0"))[0..3]) -join ", "
    @"
VSVersionInfo(
  ffi=FixedFileInfo(filevers=($v), prodvers=($v), mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0,
                    date=(0, 0)),
  kids=[StringFileInfo([StringTable('040904B0', [
      StringStruct('ProductName', 'RogueRMM'),
      StringStruct('FileDescription', 'RogueRMM - Threat Hunting and Incident Response for Abused RMM Tools'),
      StringStruct('FileVersion', '$version'),
      StringStruct('ProductVersion', '$version'),
      StringStruct('OriginalFilename', 'roguermm.exe'),
      StringStruct('LegalCopyright', 'MIT License')])]),
        VarFileInfo([VarStruct('Translation', [1033, 1200])])]
)
"@ | Set-Content -Encoding utf8 $verFile

    Invoke-Native "build roguermm.exe (PyInstaller, one file)" $py @(
        "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--console", "--name", "roguermm",
        "--distpath", (Join-Path $work "exe"), "--workpath", (Join-Path $work "pyinstaller"), "--specpath", $work,
        "--paths", (Join-Path $root "src"),
        "--collect-data", "roguermm",          # catalog, ATT&CK, knowledge base, report template
        "--collect-submodules", "roguermm",    # parsers are imported lazily
        "--collect-data", "tzdata",
        "--version-file", $verFile,
        (Join-Path $root "src\roguermm\__main__.py"))

    # ------------------------------------------------------------------ release folder + zip
    $rel = Join-Path $work $name
    New-Item -ItemType Directory -Force $rel | Out-Null
    Copy-Item (Join-Path $work "exe\roguermm.exe") $rel
    foreach ($f in @("README.md", "LICENSE", "CHANGELOG.md")) { Copy-Item (Join-Path $root $f) $rel }
    foreach ($d in @("docs", "config")) { Copy-Item -Recurse (Join-Path $root $d) $rel }
    Invoke-Native "write the demo host (fictional FIN-WS11)" $py @(
        (Join-Path $root "scripts\make_demo.py"), (Join-Path $rel "examples\FIN-WS11"))
    foreach ($need in @("roguermm.exe", "config\allowlist.example.yml", "docs\DESIGN.md",
                        "examples\FIN-WS11\C\Windows\System32\config\SYSTEM")) {
        if (-not (Test-Path (Join-Path $rel $need))) { throw "release folder is missing $need" }
    }
    $zip = Join-Path $dist "$name.zip"
    # Python's zipfile, not Compress-Archive: Windows PowerShell 5.1 writes "\" in entry names (against the zip spec)
    Invoke-Native "zip the release folder" $py @("-m", "zipfile", "-c", $zip, $rel)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try { $bad = @($archive.Entries | Where-Object { $_.FullName.Contains("\") } | ForEach-Object { $_.FullName }) }
    finally { $archive.Dispose() }
    if ($bad.Count) { throw "backslash in zip entry names: $($bad[0..2] -join ', ')" }

    # ------------------------------------------------------------------ smoke tests
    $unzipped = Join-Path $work "unzipped"
    Expand-Archive -Path $zip -DestinationPath $unzipped
    $exe = Join-Path $unzipped "$name\roguermm.exe"
    Invoke-Native "smoke test: roguermm.exe from the zip" $py @(
        (Join-Path $root "scripts\smoke_test.py"), "--roguermm", $exe,
        "--demo", (Join-Path $unzipped "$name\examples\FIN-WS11"), "--version", $version)

    if ($TestWheel) {
        $venv = Join-Path $work "wheel-venv"
        Invoke-Native "fresh virtual environment for the wheel" $py @("-m", "venv", $venv)
        Invoke-Native "install the wheel (downloads dependencies)" (Join-Path $venv "Scripts\python.exe") @(
            "-m", "pip", "install", "-q", $wheel.FullName)
        Invoke-Native "smoke test: the wheel" $py @(
            (Join-Path $root "scripts\smoke_test.py"), "--roguermm", (Join-Path $venv "Scripts\roguermm.exe"),
            "--demo", (Join-Path $unzipped "$name\examples\FIN-WS11"), "--version", $version)
    } else {
        Write-Host "==> wheel smoke test skipped (use -TestWheel; it downloads the dependencies)" -ForegroundColor Yellow
    }

    # ------------------------------------------------------------------ hashes
    # LF line endings and plain ASCII, so `sha256sum -c SHA256SUMS.txt` works on Linux and macOS too
    $sums = Join-Path $dist "SHA256SUMS.txt"
    $lines = Get-ChildItem $dist -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | Sort-Object Name | ForEach-Object {
        "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
    }
    [IO.File]::WriteAllText($sums, (($lines -join "`n") + "`n"), [Text.Encoding]::ASCII)
    if ((Get-Content $sums -Raw) -match "`r") { throw "SHA256SUMS.txt must use LF line endings" }

    Write-Host ""
    Write-Host "Release $version built and smoke-tested:" -ForegroundColor Green
    Get-ChildItem $dist -File | ForEach-Object { "  {0,-44} {1,12:N0} bytes" -f $_.Name, $_.Length }
    Get-Content $sums | ForEach-Object { "  $_" }
}
finally {
    Pop-Location
}
