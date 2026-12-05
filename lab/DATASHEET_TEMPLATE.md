# Datasheet: SleuthSOC lab dataset

Fill in every section marked TODO before publishing. The numbers under
"Automatic summary" are written by `make lab-data`; do not edit them by hand.

## Automatic summary

{{AUTO_SUMMARY}}

## Motivation

- TODO: Why the dataset exists and which question it answers (alert triage on Windows endpoints).

## Composition

- TODO: Hosts (OS versions, roles), accounts, and time span.
- TODO: Telemetry sources and versions (Sysmon version and config, Windows Security audit policy).
- TODO: Which ATT&CK techniques ran, and which tests from Atomic Red Team or Caldera.

## Collection process

- TODO: How the benign workload was generated and how long it ran.
- TODO: How logs were exported (wevtutil, Winlogbeat, Wazuh) and whether any were lost.

## Labels

Labels come from the emulation run log, not from the people building the agent:

- **malicious**: the marker process of an emulation run, its descendants, their network and DNS events, and logons from attacker IPs or accounts.
- **unscored**: other events on the same hosts during an emulation window.
- **benign**: everything else. This assumes only the scripted workload ran outside emulation windows.

- TODO: Second-labeller check on a sample of alerts (Cohen's kappa from `scripts/label_agreement.py`).
- TODO: Known labelling gaps, such as runs with no linked events (see `summary.json`).

## Known limitations

- TODO: Small lab and few hosts; no real users; benign activity is scripted.
- TODO: Event types SleuthSOC does not ingest yet (for example Sysmon 7, 10, 11, 13).

## Licence and distribution

- TODO: Licence (for example CC BY 4.0) and where the files are hosted.
- Do not include real credentials, personal data, or production logs.
