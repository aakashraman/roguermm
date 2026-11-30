"""Playbook commands, each in PowerShell and CMD form. RogueRMM prints them; it never runs them.

Quoting: PowerShell gets single-quoted literals (no $ or backtick expansion; ' doubled), CMD gets double quotes.
<EVIDENCE> is the folder the responder copies evidence to (an external drive or share), left for them to fill in.
"""

from __future__ import annotations

import re

from ..util import exe_from_command

EVIDENCE = "<EVIDENCE>"


def ps(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def cmd(s: str) -> str:
    return '"' + s.replace('"', "") + '"'


def pair(powershell: str | None, cmd_line: str | None) -> dict:
    return {k: v for k, v in (("powershell", powershell), ("cmd", cmd_line)) if v}


def save_hives() -> dict:
    lines = [f'reg save HKLM\\{h} "{EVIDENCE}\\{h}.hiv" /y' for h in ("SYSTEM", "SOFTWARE")]
    logs = [f'wevtutil epl {cmd(n)} "{EVIDENCE}\\{n.replace("/", "%4")}.evtx"'
            for n in ("System", "Security", "Application", "Microsoft-Windows-PowerShell/Operational")]
    return pair("; ".join(lines + logs), " & ".join(lines + logs))


def copy_folder(path: str) -> dict:
    name = path.rstrip("\\").rsplit("\\", 1)[-1]
    rc = f'robocopy {cmd(path)} "{EVIDENCE}\\{name}" /E /COPY:DAT /DCOPY:T /R:1 /W:1'
    return pair(rc, rc)                       # robocopy keeps timestamps; the same line works in both shells


def copy_file(path: str) -> dict:
    return pair(f"Copy-Item -LiteralPath {ps(path)} -Destination {ps(EVIDENCE)}",
                f'copy {cmd(path)} "{EVIDENCE}\\"')


def block_program(path: str, rule: str) -> dict:
    return pair(f"New-NetFirewallRule -DisplayName {ps(rule)} -Direction Outbound -Program {ps(path)} -Action Block",
                f'netsh advfirewall firewall add rule name={cmd(rule)} dir=out program={cmd(path)} action=block')


def stop_delete_service(name: str) -> dict:
    return pair(f"Stop-Service -Name {ps(name)} -Force; sc.exe delete {cmd(name)}",
                f"sc stop {cmd(name)} & sc delete {cmd(name)}")


def uninstall(uninstall_string: str) -> dict:
    """MSI products get a quiet msiexec /x; anything else runs its own uninstaller."""
    m = re.search(r"\{[0-9A-F-]{36}\}", uninstall_string, re.I)
    if m and "msiexec" in uninstall_string.lower():
        g = m.group(0)
        return pair(f"Start-Process msiexec.exe -ArgumentList '/x {g} /qn' -Wait",
                    f"msiexec /x {g} /qn")
    exe = exe_from_command(uninstall_string) or uninstall_string
    args = uninstall_string.strip()[len(exe) + (2 if uninstall_string.strip().startswith('"') else 0):].strip()
    ps_line = f"Start-Process -FilePath {ps(exe)}" + (f" -ArgumentList {ps(args)}" if args else "") + " -Wait"
    return pair(ps_line, uninstall_string)


def delete_run_value(scope: str, key: str, name: str, sid: str | None) -> dict:
    """HKCU values of another user live under HKEY_USERS\\<SID> (loaded while that user is logged on)."""
    if scope.startswith("HKCU"):
        base_reg = f"HKU\\{sid}" if sid else "HKCU"
        base_ps = f"Registry::HKEY_USERS\\{sid}" if sid else "HKCU:"
        sub = f"Software\\Microsoft\\Windows\\CurrentVersion\\{key}"
    else:
        view = "\\WOW6432Node" if "WOW64" in scope else ""
        base_reg, base_ps = "HKLM", "HKLM:"
        sub = f"Software{view}\\Microsoft\\Windows\\CurrentVersion\\{key}"
    return pair(f"Remove-ItemProperty -Path {ps(base_ps + chr(92) + sub)} -Name {ps(name)}",
                f'reg delete "{base_reg}\\{sub}" /v {cmd(name)} /f')


def delete_task(task: str) -> dict:
    folder, _, name = task.rpartition("\\")
    return pair(f"Unregister-ScheduledTask -TaskPath {ps((folder or '') + chr(92))} -TaskName {ps(name)} "
                "-Confirm:$false",
                f"schtasks /Delete /TN {cmd(task)} /F")


def delete_folder(path: str) -> dict:
    return pair(f"Remove-Item -LiteralPath {ps(path)} -Recurse -Force", f"rmdir /s /q {cmd(path)}")


def hunt_service(name: str) -> dict:
    return pair("Invoke-Command -ComputerName (Get-Content hosts.txt) { Get-Service -Name "
                f"{ps(name)} -ErrorAction SilentlyContinue }}",
                f"for /f %h in (hosts.txt) do @sc \\\\%h query {cmd(name)} | find \"STATE\" && echo %h")


def hunt_file(path: str) -> dict:
    rel = path[3:] if re.match(r"^[A-Za-z]:\\", path) else path
    return pair("Invoke-Command -ComputerName (Get-Content hosts.txt) { Test-Path -LiteralPath "
                f"{ps(path)} }}",
                f'for /f %h in (hosts.txt) do @if exist "\\\\%h\\C$\\{rel}" echo %h')


def block_host(host: str) -> dict:
    """Host-level fallback when proxy/DNS blocking is not available: sinkhole the name in the hosts file."""
    hosts = r"C:\Windows\System32\drivers\etc\hosts"
    return pair(f"Add-Content -LiteralPath {ps(hosts)} -Value {ps('0.0.0.0 ' + host)}",
                f'echo 0.0.0.0 {host}>> "{hosts}"')


def block_ip(ip: str, rule: str) -> dict:
    return pair(f"New-NetFirewallRule -DisplayName {ps(rule)} -Direction Outbound -RemoteAddress {ps(ip)} -Action Block",
                f"netsh advfirewall firewall add rule name={cmd(rule)} dir=out remoteip={ip} action=block")


def delete_key(hive_path: str) -> dict:
    r"""hive_path like HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\X"""
    root, _, rest = hive_path.partition("\\")
    return pair(f"Remove-Item -LiteralPath {ps(root + ':' + chr(92) + rest)} -Recurse",
                f"reg delete {cmd(hive_path)} /f")


def hunt_relay(host: str) -> dict:
    """Services anywhere in the fleet whose command line points at this relay (ScreenConnect ImagePath h=)."""
    return pair("Invoke-Command -ComputerName (Get-Content hosts.txt) { Get-CimInstance Win32_Service | "
                f"Where-Object PathName -like {ps('*' + host + '*')} | Select-Object Name, PathName }}",
                r'for /f %h in (hosts.txt) do @reg query "\\%h\HKLM\SYSTEM\CurrentControlSet\Services" /s /f '
                f'"{host}" /d')
