<#
.SYNOPSIS
    Generate scripted, benign "office and admin" activity so alerts have realistic noise.

.DESCRIPTION
    Picks a random activity every few minutes for the requested duration. Some
    activities are deliberate look-alikes of attacker behaviour (an encoded PowerShell
    command that only prints the date, an admin RDP session, nslookup troubleshooting).
    Detection rules will fire on them; the agent must learn to call them benign.

    Activities are only read-only commands and local file copies. Point -InternalUrl at
    a web server inside the lab.

    NOTE: written for SleuthSOC but not yet exercised in a live lab. Review it before use.

.EXAMPLE
    .\Start-BenignWorkload.ps1 -Hours 48 -InternalUrl http://intranet.lab.local -LogPath C:\lab\benign_log.jsonl
#>
[CmdletBinding()]
param(
    [double] $Hours = 24,
    [string] $InternalUrl = 'http://intranet.lab.local',
    [string] $LogPath = "$env:TEMP\sleuthsoc_benign_log.jsonl",
    [int] $MinPauseSeconds = 60,
    [int] $MaxPauseSeconds = 600
)

$deadline = (Get-Date).AddHours($Hours)
$encodedDate = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Get-Date'))

$activities = @(
    @{ name = 'list-documents';   look_alike = $false; run = { Get-ChildItem "$env:USERPROFILE\Documents" -Recurse -ErrorAction SilentlyContinue | Out-Null } },
    @{ name = 'intranet-browse';  look_alike = $false; run = { try { Invoke-WebRequest -UseBasicParsing -Uri $InternalUrl -TimeoutSec 10 | Out-Null } catch {} } },
    @{ name = 'service-check';    look_alike = $false; run = { Get-Service | Where-Object Status -eq 'Running' | Out-Null } },
    @{ name = 'ipconfig';         look_alike = $false; run = { ipconfig /all | Out-Null } },
    @{ name = 'copy-report';      look_alike = $false; run = { Copy-Item "$env:WINDIR\win.ini" "$env:TEMP\report_copy.ini" -Force } },
    @{ name = 'whoami-groups';    look_alike = $true;  run = { whoami /groups | Out-Null } },
    @{ name = 'nslookup-troubleshoot'; look_alike = $true; run = { cmd.exe /c "nslookup intranet.lab.local" | Out-Null } },
    @{ name = 'encoded-get-date'; look_alike = $true;  run = { powershell.exe -NoProfile -EncodedCommand $encodedDate | Out-Null } }
)

while ((Get-Date) -lt $deadline) {
    $activity = Get-Random -InputObject $activities
    $start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    & $activity.run
    $entry = [ordered]@{ activity = $activity.name; look_alike = $activity.look_alike; host = $env:COMPUTERNAME; start_utc = $start }
    ($entry | ConvertTo-Json -Compress) | Add-Content -Path $LogPath -Encoding utf8
    Start-Sleep -Seconds (Get-Random -Minimum $MinPauseSeconds -Maximum $MaxPauseSeconds)
}
