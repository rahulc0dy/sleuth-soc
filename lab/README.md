# SleuthSOC attack lab

The lab produces SleuthSOC's main test data: realistic benign activity mixed
with known attacks. The labels come from a log of what was executed, not from
whoever builds the agent. This folder holds the tooling. The VMs themselves
run on your own hardware or cloud account.

> **Lab use only.** The emulation scripts run real attack techniques. Use
> isolated, disposable VMs that you own. Never run them on a production
> network, a work laptop, or a machine with personal data.

## Topology (minimum)

| Role | OS | Purpose |
| --- | --- | --- |
| DC01 | Windows Server 2019+ | Active Directory domain `lab.local`, DNS |
| WS01, WS02 | Windows 10/11 | User workstations; attacks run here |
| SRV01 | Ubuntu 22.04+ | Intranet web server for the benign workload (optional at first) |
| SIEM | Ubuntu + Wazuh 4.x | Collects logs and raises the alerts SleuthSOC triages. Optional for the first datasets, because the XML export works without it |
| ATTACKER | Any Linux | Source of "external" RDP and SMB activity |

Put all VMs on a host-only or isolated virtual network. Allow internet egress
only from the attacker VM, and only when a technique needs it.

A 32 GB laptop with VirtualBox, VMware or Hyper-V can host DC01, WS01, WS02 and
ATTACKER. Cloud VMs also work, provided they are isolated in their own network.

The lab is standardised on **Wazuh** (open source; its indexer speaks the
OpenSearch API that SleuthSOC's SIEM client uses). Elastic works through the
same client, but the lab scripts and docs assume Wazuh. See
[`docs/siem.md`](../docs/siem.md) for the Sysmon collection, archive indexing
and read-only user that SleuthSOC needs.

## Telemetry configuration

1. Install [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) on every Windows host with a public configuration such as
   SwiftOnSecurity's `sysmon-config` or Olaf Hartong's `sysmon-modular`.
   Record which one and its version in the datasheet.
2. Turn on Windows Security auditing for logon (4624, 4625) and process
   creation with command lines (4688, plus the "Include command line in
   process creation events" policy).
3. Keep each host's clock synced to the domain controller. Labels depend on
   timestamps.

SleuthSOC currently ingests Sysmon events 1, 3 and 22 and Security events 4624,
4625 and 4688. Other events are counted as unsupported in the ingest report.

## Running a campaign

On each workstation (PowerShell as administrator):

```powershell
# 1. Start benign noise for at least a day before and during the attacks
.\windows\Start-BenignWorkload.ps1 -Hours 48 -InternalUrl http://srv01.lab.local

# 2. Run the emulation plan steps for this host and append to the run log
.\windows\Invoke-LabEmulation.ps1 -PlanPath .\examples\emulation_plan.example.json `
    -RunLogPath C:\lab\run_log.jsonl

# 3. Export logs for the whole campaign window
.\windows\Export-LabLogs.ps1 -StartUtc 2027-01-10T00:00:00Z -EndUtc 2027-01-12T00:00:00Z `
    -OutDir C:\lab\export
```

Manual activity, such as RDP from the attacker VM, goes into the run log by
hand. Use `attacker_ips` and `attacker_accounts` instead of a marker (see
`examples/run_log.example.jsonl`).

## Building the dataset

Copy the exports and the merged run log to the analysis machine:

```
data/lab/<campaign_id>/raw/*.xml
data/lab/<campaign_id>/run_log.jsonl
```

Then, from the repository root:

```bash
make lab-data CAMPAIGN=<campaign_id>
```

This builds `data/lab/<campaign_id>/build/` with the telemetry database, the
alerts, event and alert labels, per-alert ground truth, `summary.json` and a
pre-filled `DATASHEET.md`. Read `summary.json` first: every emulation run
should have linked malicious events. A run with zero linked events usually
means the marker was lost or logging was off.

## Label quality check

Have a second person label a random 10% of alerts by hand (one
`{"alert_id": ..., "disposition": ...}` JSON object per line), then:

```bash
uv run python scripts/label_agreement.py \
    data/lab/<campaign_id>/build/alert_labels.jsonl second_labeller.jsonl
```

Report the kappa value in the datasheet.

## Using the Wazuh alerts instead

With the SIEM in place, you can triage the lab's own Wazuh alerts rather than
the Sigma-generated ones:

```bash
uv run sleuthsoc-triage --siem --since 2027-01-10T00:00:00Z --until 2027-01-12T00:00:00Z
```

`make lab-data` labels the Sigma-generated alerts only. Labelling Wazuh
alerts from the run log (joining on host, user and time) is not automated
yet, so it is manual for now. Whoever labels an alert must not have seen
SleuthSOC's verdict on it.

## Registering the campaign

Add the campaign to `data/splits.json` with `"provenance": "lab"` and choose
its split **before** tuning anything. Whole campaigns go to dev or test, never
individual alerts.
