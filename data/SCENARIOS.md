# SleuthSOC Telemetry Scenarios

This file documents every scenario in the offline telemetry database, its data source, license, attack procedure, and split assignment (`toy`, `dev`, or `test`).

> **Split Discipline:** Prompts, utility weights, and heuristics may only be tuned on `toy` and `dev` scenarios. Never inspect or tune against `test` scenarios until the final frozen evaluation in Phase 7.

## Scenario Registry

| Scenario ID | Split | Type | Source | License | Summary |
|---|---|---|---|---|---|
| `toy_u17` | `toy` | Seeded attack | `data/toy/` | Project internal | 52-event planted incident: external RDP brute force & compromise of `U17` on `W23`, encoded PowerShell C2 to `c2-update.example.invalid` (`198.51.100.42`), and SMB lateral movement to `W24`. |
| `dev_benign_admin` | `dev` | Benign / lookalike | `data/curated/dev_benign_admin/` | Project internal | Off-hours IT-Ops (`U22`) RDP logon + signed `patch_check.ps1` contacting internal `wsus.corp.local`. Tests hypothesis weakening and false-positive avoidance. |
| `dev_dns_exfil` | `dev` | Open-ended hunt | `data/curated/dev_dns_exfil/` | Project internal | Host-bounded hunt on `W03`: `cmd.exe` -> `nslookup.exe` staging `stage1.bad-exfil.invalid` -> encoded PowerShell outbound connection to `198.51.100.99`. |

## Adding Real OTRF Scenarios

1. Place raw OTRF Security-Datasets files under `data/raw/<scenario_id>/` (never edit raw files in place).
2. Add a normaliser in `src/sleuthsoc/ingest/` producing CSV/rows matching the canonical SQLite schema (`auth_events`, `process_events`, `network_events`, `dns_events`).
3. Create `data/ground_truth/<scenario_id>.json` matching `GroundTruthScenario`.
4. Assign the scenario ID in `data/splits.json` before tuning prompts or weights.
5. Rebuild `data/telemetry.db` with `make data`.
