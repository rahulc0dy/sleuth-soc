# SleuthSOC scenario registry

Every scenario belongs to one campaign in `data/splits.json`, which also
records its split and provenance. Read the provenance column before using any
number produced on a scenario.

| Provenance | Meaning | May appear in reported results? |
| --- | --- | --- |
| `synthetic` | Hand-written by the project author to test code paths | **No.** Regression tests only |
| `public` | Public dataset with its own documentation (OTRF, BOTS, ExCyTIn-Bench) | Yes, with its licence and label source stated |
| `lab` | Recorded in the SleuthSOC attack lab, labelled from the emulation run log | Yes, with the datasheet |
| `pilot` | Real alerts from a shadow-mode deployment, labelled by analysts | Yes, aggregated and anonymised |

## Current scenarios

All committed scenarios are synthetic. There are no test campaigns yet.

| Scenario | Campaign | Split | Provenance | What it exercises |
| --- | --- | --- | --- | --- |
| `rdp_powershell_lateral` | `toy-rdp-lateral` | curated | synthetic | 52-event planted chain: external RDP brute force against `U17` on `W23`, encoded PowerShell C2 to `198.51.100.42`, SMB discovery of `W24`, plus benign background |
| `sysmon_rdp_sample` | `toy-sysmon-sample` | curated | synthetic | 5 hand-written records in Sysmon/Security JSON shape (`.invalid` domains, made-up GUIDs) to test the Sysmon adapter. **Not real Sysmon output** |
| `dev_benign_admin` | `toy-benign-admin` | dev | synthetic | Off-hours IT admin RDP from a jump host and a patch-check script; tests false-positive avoidance |
| `dev_dns_exfil` | `toy-dns-exfil` | dev | synthetic | Host-bounded hunt: `cmd.exe` launching `nslookup` staging, then encoded PowerShell egress |

## Adding a scenario or campaign

1. Put the raw files in `data/raw/` (public data) or `data/lab/<campaign>/` (lab data).
2. Record the source URL, version and licence in this file.
3. Add the campaign to `data/splits.json` with its split and provenance
   **before** tuning prompts, weights or rules on it.
4. Ground truth files must set `campaign_id`, `provenance` and `label_source`
   (`hand-authored`, `emulation-run-log`, `sigma-derived(...)`,
   `dataset-provided`, or `analyst`).

## Candidate public sources

| Source | Notes |
| --- | --- |
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | Zipped JSON of Windows events per technique; load the `.zip` directly. No event-level labels: use Sigma-derived labels and say so |
| [Splunk BOTS v1/v3](https://github.com/splunk/botsv3) | CC0. v3 ships pre-indexed for Splunk; export to JSON first. Official Q&A sets are available from Splunk on request |
| [ExCyTIn-Bench](https://arxiv.org/abs/2507.14201) | Microsoft Sentinel tables and question-answer pairs. Needs a new backend; planned |
