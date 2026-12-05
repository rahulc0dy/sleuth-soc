<#
.SYNOPSIS
    Export Sysmon and Security events for a UTC time range as XML for SleuthSOC ingestion.

.DESCRIPTION
    Writes <OutDir>\<COMPUTERNAME>_sysmon.xml and <OutDir>\<COMPUTERNAME>_security.xml.
    Copy them into data/lab/<campaign>/raw/ on the analysis machine and run `make lab-data`.

    NOTE: written for SleuthSOC but not yet exercised in a live lab. Review it before use.

.EXAMPLE
    .\Export-LabLogs.ps1 -StartUtc 2027-01-10T00:00:00Z -EndUtc 2027-01-12T00:00:00Z -OutDir C:\lab\export
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $StartUtc,
    [Parameter(Mandatory)] [string] $EndUtc,
    [Parameter(Mandatory)] [string] $OutDir
)

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$query = "*[System[TimeCreated[@SystemTime>='$StartUtc' and @SystemTime<='$EndUtc']]]"

$logs = @{
    'sysmon'   = 'Microsoft-Windows-Sysmon/Operational'
    'security' = 'Security'
}
foreach ($key in $logs.Keys) {
    $out = Join-Path $OutDir "$($env:COMPUTERNAME)_$key.xml"
    wevtutil qe $logs[$key] /q:"$query" /f:xml /e:Events | Out-File -FilePath $out -Encoding utf8
    Write-Host "Exported $($logs[$key]) to $out"
}
