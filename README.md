# SleuthSOC

**Evidence-Grounded Autonomous Cyber Threat Investigation Agent** (offline, read-only).

SleuthSOC evaluates how agent architecture impacts cyber threat investigations under identical model, telemetry, tool, and budget constraints:
- **Agent A (`react`)**: iterative ReAct loop over read-only tools.
- **Agent B (`plan_execute`)**: single initial plan with sequential execution and bounded repair.
- **Agent C (`evidence_grounded`)**: structured `EvidenceLedger`, competing `Hypothesis` tracking, provenance-tagged `InvestigationGraph`, deterministic `UtilityWeights` query selection, `ClaimVerifier`, and pinned MITRE ATT&CK mapping.

## Quickstart

```bash
# Install editable package + dev dependencies
pip install -e ".[dev]"   # or: uv sync

# Rebuild data/telemetry.db from data/toy/ and data/curated/
make data

# Run the offline scripted end-to-end investigation demo
make demo

# Run tests and linter
make test
make lint
```

## Real-Model Runs

1. Set `model_name` and `base_url` in [config.json](config.json) (any OpenAI-compatible `/chat/completions` endpoint, e.g., OpenAI, Ollama, vLLM).
2. Export your API key:
   ```bash
   export LLM_API_KEY="your-key-here"
   ```
3. Run an investigation on a dev scenario:
   ```bash
   python scripts/run_investigation.py --agent evidence_grounded --scenario dev_benign_admin
   ```

## Repository Layout

- `src/sleuthsoc/config.py` — shared `Config` and environment-based `get_api_key()`.
- `src/sleuthsoc/ingest/` — Pydantic telemetry schemas (`AuthEvent`, `ProcessEvent`, `NetworkEvent`, `DnsEvent`, `GroundTruthScenario`), UTC normalisation, and DB builder (`pipeline.py`).
- `src/sleuthsoc/llm/` — `LLMClient` interface, `OpenAICompatibleClient` with call logging, and deterministic `FakeLLM`.
- `src/sleuthsoc/tools/` — strict `mode=ro` SQLite connections, 8 validated read-only tools (`inspect_schema`, `search_*`, `get_events_in_window`, `get_process_tree`, `find_related_entities`), and append-only `AuditLogger`.
- `src/sleuthsoc/state/` — `InvestigationState`, `Budget`, `EvidenceLedger`, `InvestigationGraph`, and step checkpointing (`RunLogger`).
- `src/sleuthsoc/agents/` — `ReActAgent`, `PlanExecuteAgent`, `EvidenceGroundedAgent` (with A1–A4 ablation toggles), and `score_candidate_action()`.
- `src/sleuthsoc/verifier/` — deterministic provenance/ordering checks + optional LLM judge (`ClaimVerifier`).
- `src/sleuthsoc/attack/` — pinned MITRE ATT&CK Enterprise reference & STIX 2.1 loader (`AttackTaxonomy`).
- `src/sleuthsoc/report/` — structured `InvestigationReport` & Markdown renderer.
- `src/sleuthsoc/eval/` — precision/recall/F1 metrics, F1–F5 fault injection, and `BenchmarkRunner`.
- `data/` — `toy/` planted incident (`toy_u17`), `curated/` dev scenarios (`dev_benign_admin`, `dev_dns_exfil`), `ground_truth/`, `splits.json`, and `SCENARIOS.md`.
- `tests/` — comprehensive `pytest` suite covering models, tools, SQL injection resistance, state/checkpoints, agents, verifier, metrics, and fault injection.

## Next Research Steps

1. Ingest 4–6 OTRF Security-Datasets scenarios into `data/raw/` and add normalisers in `src/sleuthsoc/ingest/`, updating `data/splits.json` before tuning.
2. Tune prompts and `UtilityWeights` strictly on `dev` scenarios.
3. Freeze config/weights/prompts and run the held-out `test` split once with `BenchmarkRunner` across Agents A, B, C, ablations (A1–A4), and fault injections (F1–F5).
