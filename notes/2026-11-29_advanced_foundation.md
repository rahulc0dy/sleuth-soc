# Lab Note — 2026-11-29 (Advanced Foundation Setup)

- **What was built:** Expanded SleuthSOC from Phase 0 into a full end-to-end offline investigation stack: canonical multi-table telemetry (`auth`, `process`, `network`, `dns`), `LLMClient` + `FakeLLM`, 8 read-only validated tools with `AuditLogger`, typed `InvestigationState` + `RunLogger` checkpoints, baselines (`ReActAgent`, `PlanExecuteAgent`), `EvidenceGroundedAgent` (ledger, competing hypotheses, entity graph, utility scorer, ablation toggles), `ClaimVerifier`, pinned ATT&CK mapper, Markdown `InvestigationReport`, and `eval/` metrics + F1–F5 fault injectors.
- **Scenarios ready:** `toy_u17` (planted 52-event RDP -> PowerShell C2 -> SMB lateral chain), `dev_benign_admin` (off-hours IT-Ops patch check), and `dev_dns_exfil` (open-ended DNS staging hunt on W03).
- **Important separation:** All `FakeLLM` tests verify loop mechanics, budget caps, verifier checks, and state handling; they do not evaluate real LLM investigative reasoning.
- **Next:** Configure a real model in `config.json`, ingest real OTRF Security-Datasets scenarios into `data/raw/`, and tune prompts/weights on `dev` only before freezing `test`.
