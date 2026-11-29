# SleuthSOC

**Evidence-Grounded Autonomous Cyber Threat Investigation Agent** (offline, read-only).

---

## 1. What Is SleuthSOC?

SleuthSOC is a research and engineering platform for investigating simulated cyber security incidents over historical logs. Given an initial security alert (for example, suspicious after-hours logins or anomalous workstation activity) and an optional time window, an AI agent must query multiple telemetry tables, connect related users, hosts, processes, domains, and IP addresses, evaluate competing explanations, and produce an incident report where every factual claim traces back to an exact log record.

The project's core thesis is a **fair, apples-to-apples comparison** of three agent architectures operating under the **exact same language model, telemetry database, read-only tools, security policy, and resource budget**:

1. **Agent A — ReAct Baseline:** Iteratively reasons, calls a tool, reads the result, and repeats until it stops or exhausts its budget.
2. **Agent B — Plan-and-Execute Baseline:** Generates one upfront investigation plan, executes each step sequentially (with at most one repair attempt if a tool call fails), and synthesizes a final report.
3. **Agent C — Evidence-Grounded Agent (Proposed):** Maintains a structured investigation notebook outside the chat transcript—combining an evidence ledger, competing hypotheses, an entity-relationship graph, deterministic utility-based query selection, a final claim verifier, and pinned MITRE ATT&CK mappings.

---

## 2. How It Works (Architecture & Workflow)

SleuthSOC keeps the language model strictly separated from execution. The model **never** runs SQL, shell commands, or network requests itself; it only requests named tools with typed arguments, and the application validates and executes them safely.

### A. Offline Telemetry Store & Ingestion
- Raw logs are normalised into five linked SQLite tables: **users**, **auth_events**, **process_events**, **network_events**, and **dns_events**.
- Every timestamp is strictly normalised to UTC (timezone-naive timestamps are rejected at ingestion so timelines cannot silently shift).
- Every scenario has an explicit ground-truth file recording known malicious event IDs, key entities, expected attack-chain edges, MITRE ATT&CK techniques, and unscored contextual notes, plus a split assignment (`toy`, `dev`, or `test`).

### B. Safety Boundary & Read-Only Tool Layer
- The database is opened in **strict read-only URI mode** (`mode=ro`), so writes are blocked at the SQLite connection level.
- Instead of giving the model arbitrary SQL, SleuthSOC exposes eight narrow, validated tools: schema inspection, auth search, process search, network search, DNS search, cross-source time-window slicing, parent-child process tree traversal, and entity-correlation lookup.
- Every tool validates arguments with strict schemas, enforces parameterised SQL, caps time windows and returned rows (with a truncation flag), enforces query timeouts, wraps returned log text in untrusted-data delimiters (prompt-injection defence), and writes an append-only audit log of every call.

### C. LLM Layer & Deterministic Testing
- All model calls flow through one unified interface (`LLMClient`) that logs model name, temperature, prompt version, latency, and token counts.
- `OpenAICompatibleClient` talks to any OpenAI-compatible `/chat/completions` endpoint (Google Gemini OpenAI endpoint, OpenRouter, Ollama, OpenAI, vLLM).
- `FakeLLM` replays scripted responses so the entire agent loop, budget enforcement, tool-error recovery, and verifier can be tested deterministically without API calls. *(Fake-LLM tests validate software correctness, not real-model reasoning quality.)*

### D. Investigation State, Checkpointing & Evidence-Grounded Control
- Every step saves a JSON checkpoint (`runs/<investigation_id>/step_NNN.json`) capturing the exact state for replay and debugging, alongside shared budget counters (tool calls, rows returned, tokens, elapsed time).
- **Evidence Ledger:** Deduplicates retrieved log rows by source record ID, extracts normalised entities (`user`, `host`, `process`, `ip`, `domain`), and records which facts support or contradict each hypothesis.
- **Competing Hypotheses:** Tracks multiple explanations simultaneously (for example, benign admin maintenance vs. credential compromise). When contradicting evidence arrives, hypotheses are explicitly weakened or refuted while preserving both supporting and contradicting citations.
- **Entity Graph:** Builds a directed relationship graph across users, hosts, processes, domains, and IPs with source-record provenance on every edge (and exports Mermaid diagrams).
- **Utility-Based Query Selection:** When the agent proposes candidate next queries, deterministic rules rank them using five transparent terms: relevance to unresolved questions, newly covered entities, hypothesis discrimination, query cost, and redundancy penalty.

### E. Verification, ATT&CK Mapping, Reporting & Evaluation
- **Claim Verifier:** Checks every factual claim deterministically—verifying that cited record IDs exist in the evidence ledger and respect asserted chronological ordering—with an optional LLM-as-judge semantic support check. Unsupported claims are automatically relabelled as unverified hypotheses rather than presented as confirmed facts.
- **ATT&CK Mapper:** Maps observed behaviours to a pinned MITRE ATT&CK Enterprise taxonomy (with support for local STIX 2.1 bundles) only when backed by real source record IDs.
- **Report Renderer:** Outputs structured Markdown separating Confirmed Facts, Hypotheses (including weakened/refuted ones), Chronological Timeline, MITRE ATT&CK Mappings, Missing Evidence, Recommended Follow-up, and the Mermaid Entity Graph.
- **Evaluation & Fault Injection:** Computes event precision/recall/F1, attack-chain edge precision/recall/F1, evidence coverage, claim provenance rate, unsupported-claim rate, ATT&CK precision/recall, false-positive escalation, and cost metrics across trials, plus ablation switches (**A1–A4**) and non-destructive fault injectors (**F1** missing data, **F2** tool failures, **F3** duplicates/noise, **F5** prompt injection in telemetry).

---

## 3. Current Project State

All foundational and core architectural modules are implemented and verified:

| Component | Status | Notes |
|---|---|---|
| Telemetry schemas, UTC normalisation & DB pipeline | Complete | Supports `users`, `auth_events`, `process_events`, `network_events`, `dns_events` |
| Toy & curated dev scenarios | Ready | `toy_u17` (52-event planted RDP/PowerShell/SMB chain), `dev_benign_admin`, `dev_dns_exfil` |
| LLM wrapper & `FakeLLM` | Complete | Call logging + OpenAI-compatible HTTP client |
| 8 read-only tools + `AuditLogger` | Complete | `mode=ro`, parameterised SQL, window/row/timeout caps |
| Typed state, `RunLogger` checkpoints, `EvidenceLedger`, `InvestigationGraph` | Complete | Full JSON round-trip & step replay |
| Agents A (`react`), B (`plan_execute`), C (`evidence_grounded`) + Utility Scorer | Complete | Shared `Budget` & A1–A4 ablation toggles wired in |
| `ClaimVerifier`, pinned ATT&CK mapper & Markdown reporter | Complete | Deterministic checks + optional LLM judge + STIX loader |
| Evaluation metrics, F1–F5 fault injectors & `BenchmarkRunner` | Complete | Multi-trial aggregation + Markdown comparison tables |
| Automated test suite & linter | Passing | `49` pytest tests passing (`FakeLLM` + SQLite), `ruff` clean |
| Real OTRF dataset ingestion & frozen `test` evaluation | **Pending (Next)** | `data/raw/` and the `test` array in `data/splits.json` await real scenarios |

---

## 4. Next Steps (Research & Experimentation)

1. **Connect a Free LLM API Key (or Local Model):**
   - Configure `config.json` with a free provider (Google AI Studio Gemini free tier, OpenRouter `:free` models, or local Ollama) and verify a real run on `toy_u17` and `dev_benign_admin`.
2. **Prepare Real Scenarios (`data/raw/` & `data/splits.json`):**
   - Download 4–6 attack scenarios and 2–3 benign/ambiguous scenarios (for example from **OTRF Security-Datasets**), document their sources and licenses in `data/SCENARIOS.md`, and write ingestion normalisers in `src/sleuthsoc/ingest/`.
   - Annotate ground-truth JSON files in `data/ground_truth/` strictly from documented scenario procedures, and freeze the `dev` / `test` split in `data/splits.json`.
3. **Tune on `dev` Scenarios Only:**
   - Run Agents A, B, and C on `toy` and `dev` scenarios, inspect step checkpoints in `runs/`, refine prompts and `UtilityWeights`, and optionally load a pinned MITRE ATT&CK STIX 2.1 release via `AttackTaxonomy.from_stix_file()`.
   - **Do not** inspect or tune on `test` scenarios during this phase.
4. **Freeze & Run Final Evaluation (`test` Split):**
   - Freeze code, prompts, weights, and `config.json`, then run `BenchmarkRunner` once across all agents, ablations (**A1–A4**), and fault injections (**F1–F5**) over multiple trials.
5. **Write-Up & Demo:**
   - Record failure analyses, cost-vs-quality trade-offs, and explicit project limitations, and verify one-command reproducibility.

---

## 5. Setup & Commands

```bash
# Install package and dev dependencies
pip install -e ".[dev]"   # or: uv sync

# Rebuild data/telemetry.db from data/toy/ and data/curated/
make data

# Run the offline scripted end-to-end demo (no API key needed)
make demo

# Run all 49 tests and the linter
make test
make lint
```

### Configuring a Real LLM (Free Options)

SleuthSOC uses any OpenAI-compatible `/chat/completions` API, configured in `config.json`:

- **Google AI Studio (Free Tier Gemini API):**
  - Generate a free API key at [aistudio.google.com](https://aistudio.google.com/) (note: consumer Gemini subscriptions such as Jio's Google AI Pro bundle cover the Gemini app, not paid developer API billing, so AI Studio uses its free API tier unless billing is linked).
  - Set `"base_url": "https://generativelanguage.googleapis.com/v1beta/openai/"`, `"model_name": "gemini-2.5-flash"` (or another free-tier model), and `"seed": null` in `config.json`.
- **OpenRouter (Free Tier Models):**
  - Create a key at [openrouter.ai](https://openrouter.ai/), set `"base_url": "https://openrouter.ai/api/v1"`, and choose a `:free` model identifier.
- **Ollama (100% Free & Offline Local Models):**
  - Install [ollama.com](https://ollama.com/), pull a tool-calling model locally, set `"base_url": "http://localhost:11434/v1"`, and export any dummy value for `LLM_API_KEY` (e.g., `export LLM_API_KEY="ollama"`).

Export your key in your shell (never commit keys to git) and run:

```bash
export LLM_API_KEY="your-api-key"
python scripts/run_investigation.py --agent evidence_grounded --scenario dev_benign_admin
```

### Do You Need External Tools (MLflow, OpenRouter, etc.)?
- **Required:** None—SleuthSOC already includes its own HTTP LLM client, append-only tool audit logs (`audit.jsonl`), step checkpoints (`runs/<id>/step_*.json`), and benchmark metrics (`BenchmarkRunner`).
- **Optional:** **OpenRouter** is handy if you want to switch between multiple free/hosted models through one key; **Ollama** is ideal for zero-cost offline runs if your hardware supports it; **MLflow** (or Weights & Biases) is completely optional and only needed later if you want a UI dashboard to compare many experiment runs visually.
