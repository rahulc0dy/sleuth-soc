<#
.SYNOPSIS
    Run the emulation plan steps assigned to this host and append each run to the run log.

.DESCRIPTION
    Every test is launched in a child PowerShell whose command line contains a unique
    marker (SLEUTHSOC-RUN-<run_id>). SleuthSOC's labeller treats that process and all of
    its descendants as attack activity, so benign processes running at the same time are
    not mislabelled.

    LAB USE ONLY. Atomic Red Team executes real attack techniques. Run this only on
    isolated, disposable lab VMs that you own, never on production or personal machines.

    Requires the Invoke-AtomicRedTeam module and the atomics folder:
    https://github.com/redcanaryco/invoke-atomicredteam

    NOTE: written for SleuthSOC but not yet exercised in a live lab. Review it before use.

.EXAMPLE
    .\Invoke-LabEmulation.ps1 -PlanPath ..\examples\emulation_plan.example.json -RunLogPath C:\lab\run_log.jsonl
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $PlanPath,
    [Parameter(Mandatory)] [string] $RunLogPath,
    [string[]] $AttackerIps = @(),
    [string[]] $AttackerAccounts = @(),
    [switch] $Cleanup
)

$ErrorActionPreference = 'Stop'
Import-Module invoke-atomicredteam -ErrorAction Stop

$plan = Get-Content -Raw -Path $PlanPath | ConvertFrom-Json
$hostName = $env:COMPUTERNAME

function Get-UtcStamp { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

foreach ($step in $plan.steps) {
    if ($step.host -ne $hostName) { continue }
    foreach ($testNumber in $step.test_numbers) {
        $runId  = 'r-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 6))
        $marker = "SLEUTHSOC-RUN-$runId"
        $inner  = "`$null = '$marker'; Invoke-AtomicTest $($step.technique_id) -TestNumbers $testNumber -Confirm:`$false"

        $start = Get-UtcStamp
        Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-Command', $inner) -Wait -WindowStyle Hidden
        Start-Sleep -Seconds 5   # let child processes and network activity finish
        $end = Get-UtcStamp

        $entry = [ordered]@{
            run_id            = $runId
            campaign_id       = $plan.campaign_id
            technique_id      = $step.technique_id
            test_name         = "Atomic $($step.technique_id) test $testNumber"
            executor          = 'atomic-red-team'
            hosts             = @($hostName)
            start_utc         = $start
            end_utc           = $end
            marker            = $marker
            attacker_ips      = $AttackerIps
            attacker_accounts = $AttackerAccounts
        }
        ($entry | ConvertTo-Json -Compress) | Add-Content -Path $RunLogPath -Encoding utf8
        Write-Host "Ran $($step.technique_id) #$testNumber as $runId ($start -> $end)"

        if ($Cleanup) {
            Invoke-AtomicTest $step.technique_id -TestNumbers $testNumber -Cleanup -Confirm:$false
        }
        if ($step.pause_after_s) { Start-Sleep -Seconds ([int]$step.pause_after_s) }
    }
}
