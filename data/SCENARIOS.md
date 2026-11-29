# SleuthSOC Telemetry Scenarios

This file documents every scenario in the offline telemetry database, its data source, license, and split assignment.

## Scenario Registry

| Scenario ID | Split | Type | Source | License | Summary |
|---|---|---|---|---|---|
| `rdp_powershell_lateral` | `curated` | Seeded attack | `data/curated/rdp_powershell_lateral/` | MIT | 52-event incident: external RDP brute force & compromise of `U17` on `W23`, encoded PowerShell C2 to `c2-update.example.invalid` (`198.51.100.42`), and SMB lateral movement to `W24`. |
| `dev_benign_admin` | `dev` | Benign / lookalike | `data/curated/dev_benign_admin/` | MIT | Off-hours IT-Ops (`U22`) RDP logon + `patch_check.ps1` contacting internal `wsus.corp.local`. Tests hypothesis calibration and false-positive avoidance. |
| `dev_dns_exfil` | `dev` | Open-ended hunt | `data/curated/dev_dns_exfil/` | MIT | Host-bounded hunt on `W03`: `cmd.exe` -> `nslookup.exe` staging `stage1.bad-exfil.invalid` -> encoded PowerShell outbound connection to `198.51.100.99`. |
| `sysmon_rdp_sample` | `curated` | Sysmon JSONL | `data/curated/sysmon_rdp_sample.jsonl` | MIT | Real Windows Sysmon (1, 3, 22) + Security (4624, 4625) JSONL recording ingested via `SysmonAdapter`. |

## Ingesting Real OTRF / Sysmon Exports

1. Drop raw OTRF / Mordor / Sysmon JSONL files into `data/raw/` (or pass `--ingest-jsonl <file>` directly to `sleuthsoc` / `scripts/run_investigation.py`).
2. Rebuild `data/telemetry.db` atomically with `make data`.
