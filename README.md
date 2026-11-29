# SleuthSOC

**Evidence-Grounded Autonomous Cyber Threat Investigation Engine** (offline, read-only).

---

## 1. What SleuthSOC Does

SleuthSOC automates Tier-1 SOC incident investigation over historical security logs. Given a security alert (such as an off-hours remote logon, anomalous workstation process, or suspicious DNS lookup) and an optional UTC time window, SleuthSOC queries authentication, process, DNS, and network telemetry, evaluates competing explanations, verifies every factual claim against actual database fields, and outputs auditable Markdown and JSON reports with source record citations.

The primary investigation engine is the **Evidence-Grounded Agent**, designed to solve three practical problems with generic chatbots:
1. **Zero unverified claims:** A five-level verifier checks citation existence, temporal ordering, entity presence, exact field/attribute alignment, and contradictions before promoting a finding as confirmed.
2. **Read-only safety boundary:** The model never runs SQL, shell commands, or endpoint actions. All queries pass through schema-validated, parameterised, read-only SQLite tools with strict row, window, timeout, and budget enforcement.
3. **Prompt-injection resistance:** Attacker-controlled command lines, URLs, and domains are sanitized against delimiter spoofing and wrapped with per-call nonce boundaries as untrusted data.

---

## 2. How It Works

### Ingestion & Real Telemetry Adapters
- **Sysmon & Windows Security JSONL (`SysmonAdapter`, `OtrfAdapter`):** Ingests Windows Sysmon (Event IDs 1, 3, 22) and Windows Security Logon (Event IDs 4624, 4625) exports from flat OTRF/Mordor JSONL or Winlogbeat/EVTX-JSON formats, normalising timestamps strictly to UTC while preserving raw payloads.
- **Atomic Database Build:** Builds telemetry into a temporary SQLite database, validates schemas, duplicate `event_id`s, and UTC timestamps, and only atomically swaps the target database on success so failed runs never corrupt existing data.

### Read-Only Tools & Budget Enforcement
- Opens SQLite in strict `mode=ro` URI mode with progress-handler query timeouts.
- Exposes eight narrow, audited tools (`inspect_schema`, `search_auth_events`, `search_process_events`, `search_network_events`, `search_dns_events`, `get_events_in_window`, `get_process_tree`, `find_related_entities`).
- **Central `BudgetEnforcer`:** Caps tool calls, clamps per-query row limits to remaining row budget, enforces token caps, and restricts HTTP LLM timeouts to remaining investigation deadline.

### Evidence-Grounded Investigation Loop
- **Canonical JSON Protocol:** The agent proposes candidate queries and hypothesis updates in structured JSON. Python's deterministic utility scorer ranks candidates using expected information gain across competing hypotheses, unresolved questions, new-entity coverage, tool cost, and redundancy.
- **Two-Stage Hypothesis Updates:** Updates referencing already-retrieved evidence apply immediately using deduplicated reliability-and-relevance weights; updates referencing not-yet-retrieved records are deferred until query results arrive, with unresolved IDs surfaced back for correction.
- **Environment-Scoped Entity Graph:** Builds an explicit directed graph distinguishing `observed_direct` telemetry links from `inferred_correlation` edges.
- **Five-Level Claim Verifier & ATT&CK Compatibility:** Verifies citation integrity (L1), temporal order (L2), entity presence (L3), structured attribute/predicate support (L4), and contradictions (L5). ATT&CK mappings explicitly distinguish observable compatibility from assessed maliciousness (`confirmed_malicious`, `suspicious`, `benign_context`, `undetermined`).

### Reproducible Run Artifacts
Every run writes to a unique directory under `runs/<scenario>__<agent>__<timestamp>__<id>/` containing:
- `meta.json` (model, prompt version, config hash, Git commit SHA)
- `step_NNN.json` & `final_state.json` (resumable checkpoints)
- `audit.jsonl` (every tool call with run attribution and returned record IDs)
- `report.md` & `report.json` (human-readable and machine-readable verified reports)
- `llm_calls.jsonl` (model latency and token usage logs)

---

## 3. Setup & Usage

```bash
# Install editable package + CLI entrypoint (`sleuthsoc`)
pip install -e ".[dev]"   # or: uv sync

# Atomically build data/telemetry.db from data/curated/ and data/raw/
make data

# Run linter and unit/integration tests
make test
make lint
```

### Run Against Live Telemetry or a Sysmon/OTRF JSONL Export

1. Configure `model_name` and `base_url` in `config.json` (OpenAI-compatible `/chat/completions`, e.g., OpenRouter, Groq, Gemini OpenAI endpoint, OpenAI, or Ollama).
2. Export your API key:
   ```bash
   export LLM_API_KEY="your-api-key"
   ```
3. Run an investigation directly on a raw Sysmon/OTRF JSONL file:
   ```bash
   sleuthsoc --ingest-jsonl data/curated/sysmon_rdp_sample.jsonl \
     --alert "Investigate suspicious RDP logon and encoded PowerShell execution on WIN-WKSTN09 around 04:01 UTC on 2026-11-24."
   ```
   Or run against a scenario in `data/telemetry.db`:
   ```bash
   python scripts/run_investigation.py --scenario dev_benign_admin
   ```

*(Optional baseline comparison agents `--agent react` and `--agent plan_execute` remain available for ablation/benchmarking via `BenchmarkRunner` in `sleuthsoc.eval`.)*
