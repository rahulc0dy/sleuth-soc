# SleuthSOC

[![CI](https://github.com/rahulc0dy/sleuth-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/rahulc0dy/sleuth-soc/actions/workflows/ci.yml)

**An evidence-grounded investigation agent for security alerts.** SleuthSOC
takes an alert, investigates it with read-only queries over security
telemetry, keeps competing explanations open, and writes a report in which
every factual sentence cites a log record that code has checked.

It is built to save analysts time, not to replace them. The agent recommends
a verdict, or says "escalate" or "insufficient evidence". A human makes the
decision and takes any action.

---

## Project status

Be clear about what exists and what has been measured:

| Area | Status |
| --- | --- |
| Investigation agents (evidence-grounded, ReAct, Plan-and-Execute) | Working; tested with a scripted fake model |
| Read-only tools, budgets, audit log, claim verifier | Working; tested |
| Loaders for real Windows telemetry (Sysmon, Security, OTRF, Splunk exports, XML) | Working; tested on small fixtures, not yet on full public datasets |
| Sigma-based alert generation | Working on a supported subset of Sigma |
| Lab dataset tooling (emulation run log, labelling, datasheet) | Python side tested; PowerShell lab scripts not yet run in a live lab |
| JSON API for a web UI | Working; tested. The React frontend is not built yet |
| **Results on real data** | **None yet.** The bundled scenarios are hand-written and synthetic |

The bundled scenarios in `data/curated/` are small, hand-written incidents
for regression tests. They are labelled `synthetic` in `data/splits.json` and
must never be reported as results. Credible numbers need public datasets and
the attack lab described below. See the roadmap at the end.

---

## How it works

```
 raw logs ─► loaders ─► canonical tables ─► Sigma rules ─► alerts
 (Sysmon, Security,     (auth, process,                      │
  OTRF, Splunk, XML)     network, DNS)                       ▼
                              ▲                  ┌── investigation agent ──┐
                              │ read-only tools  │ hypotheses + evidence   │
                              └──────────────────┤ ledger + entity graph   │
                                                 │ resolution check        │
                                                 └───────────┬─────────────┘
                                                             ▼
                                         claim verifier ─► report (Markdown + JSON)
                                                             │
                                           CLI  ◄────────────┴────────► JSON API ─► web UI (planned)
```

1. **Ingest.** Loaders normalise Windows Sysmon (events 1, 3, 22) and
   Security events (4624, 4625, 4688) into four canonical tables. Malformed
   records are counted, not fatal. Every build writes an ingest report.
2. **Detect.** Sigma rules run over the tables and produce alerts, each with
   a seed objective and an investigation time window.
3. **Investigate.** The evidence-grounded agent proposes candidate queries.
   Code scores and executes one, adds the returned rows to an evidence ledger,
   and updates competing hypotheses. The model never runs SQL or shell
   commands.
4. **Resolve.** After each step, code checks whether one hypothesis is
   supported by independent evidence (at least 2 records from 2 tables) with
   no supported rival. If two hypotheses are both supported, the outcome is
   `escalate`, even when the model claims "resolved".
5. **Verify and report.** Each claim is checked against the cited rows
   (existence, time order, entities, field values, contradictions).
   Unsupported claims are demoted to hypotheses.

### Stop reasons

| Stop reason | Meaning |
| --- | --- |
| `resolved` | The model concluded. `stop_detail` notes if code's resolution check had not passed |
| `escalate` | Evidence supports competing explanations, or the model asked for a human decision |
| `insufficient_evidence` | The data cannot answer the question. This is a valid outcome |
| `budget_exhausted` | Tool, row, token or time budget ran out without a conclusion |
| `error` | The run failed |

When the tool budget runs out but tokens and time remain, the agent gets one
last turn to conclude from the evidence it already has.

---

## Quick start

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/) (or pip).

```bash
uv sync --extra api            # or: pip install -e ".[api,dev]"
make data                      # build data/telemetry.db from data/curated and data/raw
make alerts                    # run rules/sigma over it -> data/alerts.jsonl
make test                      # FakeLLM tests; no network or API key needed
```

Run an investigation (needs an OpenRouter key, see below):

```bash
export LLM_API_KEY="sk-or-..."

# a bundled scenario
uv run sleuthsoc --scenario dev_benign_admin

# one generated alert
uv run sleuthsoc --alert-id <alert_id from data/alerts.jsonl>

# a free-text objective over a raw Sysmon/OTRF export
uv run sleuthsoc --ingest-jsonl path/to/export.jsonl \
  --alert "Investigate encoded PowerShell on WS01 around 14:00 UTC on 2027-01-10"
```

Each run writes `runs/<run_id>/` with `meta.json`, one `step_NNN.json`
checkpoint per step, `final_state.json`, `report.md`, `report.json`,
`audit.jsonl` (every tool call) and `llm_calls.jsonl` (model, tokens and
latency per call, including which fallback model answered).

---

## Model configuration

`config.json` pins one model and lists fallbacks:

```json
"model_name": "google/gemma-4-31b-it:free",
"fallback_models": ["nvidia/nemotron-3-ultra-550b-a55b:free"],
"base_url": "https://openrouter.ai/api/v1"
```

- If the primary model is rate-limited (HTTP 429), unavailable (5xx) or no
  longer offered (404), the client tries the next fallback. Each call records
  the model that actually answered in `llm_calls.jsonl`.
- Router aliases such as `openrouter/free` are rejected. They send each call
  to a different model, which makes runs impossible to compare or reproduce.
- **Free tiers have tight rate limits and can change without notice.** Free
  models may also log prompts. Never send real or sensitive logs to a free
  endpoint.
- To keep data on your machine, point `base_url` at a local OpenAI-compatible
  server (Ollama: `http://localhost:11434/v1`, or vLLM) and set `model_name`
  to the local model.
- The client sends `seed` and `temperature=0`. Free hosted models do not
  guarantee determinism, so repeat runs and report the spread.

---

## Data

### Canonical tables

`users`, `auth_events`, `process_events`, `network_events`, `dns_events`
(schema: `src/sleuthsoc/ingest/schema.py`). Every row keeps the original
record in `raw_payload`, so a citation can always be opened back to the
source event. `make ocsf` exports the tables as OCSF-aligned JSON
(Authentication 3002, Process Activity 1007, Network Activity 4001, DNS
Activity 4003). The output follows OCSF field names but has not been
validated against the OCSF schema server.

### Adding real telemetry

Drop files into `data/raw/` and run `make data`. Supported formats are
detected per file:

| Format | Examples |
| --- | --- |
| JSON lines or JSON array | OTRF Security-Datasets (Mordor), Winlogbeat, flat Sysmon JSON |
| Splunk JSON export (`{"result": {...}}`) | Boss of the SOC exports. XML `_raw` is parsed; classic `WinEventLog` uses the Splunk TA's extracted fields (best effort) |
| XML | `wevtutil qe ... /f:xml`, or any file of `<Event>` elements |
| `.zip` | Archives of the above (OTRF ships zipped JSON) |

`data/telemetry.db.ingest.json` reports, per file, the records seen, kept,
unsupported and failed, plus how many duplicate IDs were dropped or
qualified. Windows `EventRecordID` values restart per host and channel, so
collisions are expected in multi-host data.

Security 4688 process events carry process IDs, not GUIDs. SleuthSOC builds
`pid-<host>-<pid>` keys for them. Windows reuses PIDs, so prefer Sysmon event
1 whenever it is available.

### Detection rules

`rules/sigma/` holds six starter rules written for this project. The
evaluator (`src/sleuthsoc/detection/sigma.py`) supports a documented subset
of Sigma: field selections, `contains`, `startswith`, `endswith`, `all`, `re`
and `cidr` modifiers, wildcards, and `and`/`or`/`not`/`1 of`/`all of`
conditions. Rules that need anything else, such as aggregations or keyword
searches, fail to load with a clear error instead of being evaluated wrongly.

### Splits and provenance

`data/splits.json` groups scenarios into **campaigns**, and assigns whole
campaigns to `curated`, `dev` or `test`. Each campaign states its
provenance: `synthetic`, `public`, `lab` or `pilot`. Alerts from one campaign
are near-duplicates, so splitting by alert would leak dev tuning into the test
score. `SplitConfig.assert_not_test()` guards tuning code against held-out
scenarios.

### Lab datasets

The attack lab produces the main test data: scripted benign activity mixed
with Atomic Red Team or manual attacks. Labels come from an emulation run log,
not from the agent's author. See [`lab/README.md`](lab/README.md) for the
topology, the PowerShell scripts and the labelling rules. Then run:

```bash
make lab-data CAMPAIGN=<campaign_id>
```

This writes the database, alerts, event and alert labels, per-alert ground
truth, `summary.json` (per-rule precision, and which emulation runs were
detected) and a pre-filled `DATASHEET.md`.

For public datasets without event-level labels,
`sleuthsoc.labeling.sigma_derived_ground_truth` produces rule-derived labels.
These are marked as such and must not be mixed with emulation-log labels.

---

## API and web UI

```bash
make api        # JSON API on http://127.0.0.1:8000
```

The API starts investigations in the background, streams progress as
server-sent events, lists past runs, and returns the raw row behind any
citation. Set `SLEUTHSOC_API_TOKEN` to require a bearer token. The full
contract is in [`docs/api.md`](docs/api.md). The React/Vite frontend is
planned; see [`web/README.md`](web/README.md).

---

## Safety model

- **Read-only by construction.** SQLite is opened with `mode=ro`. Tools take
  validated, allow-listed arguments and build parameterised queries. There is
  no free-form SQL, shell or network tool. New backends implement the same
  narrow `QueryBackend` interface (`src/sleuthsoc/tools/backend.py`).
- **Log text is data, not instructions.** Attacker-controlled strings are
  wrapped as untrusted data. The policy prompt tells the model never to follow
  them. The fault injectors include prompt-injection cases.
- **Budgets.** Every agent shares the same caps on tool calls, rows, tokens and
  wall time.
- **Audit.** Every tool call is logged with its arguments and the record IDs it
  returned.
- **No response actions.** The agent never isolates hosts or disables
  accounts. Recommendations in the report are advisory.

---

## Evaluation

`src/sleuthsoc/eval/` has metrics (malicious-event precision and recall,
attack-chain edge F1, claim provenance, unsupported-claim rate, ATT&CK
precision), a benchmark runner for comparing agents under one budget, and
fault injectors (missing data, duplicates and noise, tool failures and
prompt injection in telemetry). Tests use a scripted `FakeLLM`.
Those tests prove the loop, tools and state handling work. They say nothing
about how well a real model investigates.

---

## Repository layout

```
src/sleuthsoc/
  agents/       evidence-grounded agent, ReAct and Plan-and-Execute baselines, event hooks
  api/          Starlette JSON API (optional extra)
  attack/       pinned MITRE ATT&CK mapping
  detection/    Sigma subset evaluator and alert generation
  eval/         metrics, benchmark runner, fault injection
  ingest/       schema, loaders (Sysmon/Security/OTRF/Splunk/XML), OCSF export, splits
  labeling/     emulation run log, event and alert labels, agreement, lab dataset build
  llm/          OpenAI-compatible client with pinned model and fallbacks; FakeLLM
  report/       Markdown and JSON reports
  state/        investigation state, evidence ledger, entity graph, resolution check
  tools/        read-only tools, QueryBackend (SQLite, in-memory), audit log
  verifier/     claim verifier
  service.py    shared application layer for the CLI and API
lab/            attack lab guide, PowerShell scripts, datasheet template
rules/sigma/    starter detection rules
data/           curated synthetic scenarios, ground truth, splits
docs/ web/      API contract and web UI plan
```

## Development

```bash
make test       # pytest, no network needed
make lint       # ruff
```

CI (`.github/workflows/ci.yml`) runs lint, tests and a database rebuild on
Python 3.10 and 3.13 for every push to `main` and every pull request.

## Limitations

- No results on real data yet. Every bundled scenario is synthetic.
- Only Windows endpoint telemetry. No identity-provider, cloud, email or
  Linux sources yet.
- One small Sigma subset and six starter rules.
- Free hosted models are rate-limited and not deterministic.
- The lab PowerShell scripts have not yet been run end to end.

## Roadmap

1. **Context and alert triage.** A SIEM alert poller (Wazuh or Elastic),
   enrichment tools (assets, identity, allowlists, runbooks, past cases), a
   verdict schema, and case export.
2. **Frozen evaluation.** Alert-level metrics (missed-malicious rate,
   disposition accuracy, escalation quality, cost per alert) on held-out lab
   and public campaigns, run once after freezing code and prompts.
3. **Real-world validation.** Shadow mode on a live alert stream and a small
   analyst study.
4. **Ship.** The React web UI, Docker Compose, an MCP server for the tools,
   and a released lab dataset.
