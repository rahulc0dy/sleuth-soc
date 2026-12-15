# SleuthSOC

[![CI](https://github.com/rahulc0dy/sleuth-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/rahulc0dy/sleuth-soc/actions/workflows/ci.yml)

**An evidence-grounded investigation agent for security alerts.** SleuthSOC
takes an alert, from a file or a Wazuh or Elastic SIEM, and investigates it
with read-only queries over security telemetry and your organisation's
context. It keeps competing explanations open and returns a verdict (true
positive, benign, false positive or undetermined, and whether to escalate)
with a report in which every factual sentence cites a log record that code
has checked.

It is built to save analysts time, not to replace them. The agent recommends
a verdict, or says "escalate" or "insufficient evidence". A human makes the
decision and takes any action.

For a full walkthrough of the design, the checks and the limits, with
diagrams and real examples, read
[SleuthSOC, explained from zero (PDF)](docs/SleuthSOC%20Beginner%20Guide.pdf).

![A case in the SleuthSOC web UI: the verdict, the checks the code applied, the entity graph and the analyst's next steps](docs/images/ui-case-malicious.png)

<sub>An encoded-PowerShell alert from the bundled synthetic data, investigated by a
free hosted model. Code capped the confidence at medium because one claim failed
verification, and escalated the case because the verdict is a true positive.</sub>

---

## Project status

What works today, and what has actually been tested or measured:

| Area | Status |
| --- | --- |
| Investigation agents (evidence-grounded, ReAct, Plan-and-Execute) | Working; tested with a scripted fake model |
| Read-only tools, budgets, audit log, claim verifier | Working; tested |
| Loaders for real Windows telemetry (Sysmon, Security, OTRF, Splunk exports, XML) | Working; tested on small fixtures, not yet on full public datasets |
| Sigma-based alert generation | Working on a supported subset of Sigma |
| Lab dataset tooling (emulation run log, labelling, datasheet) | Python side tested; PowerShell lab scripts not yet run in a live lab |
| Organisation context (assets, identities, allowlists, runbooks, past cases, threat intel) | Working; tested on synthetic context |
| Alert triage: verdict schema, code-side checks, fail-closed handling, case export (file, webhook, TheHive) | Working; tested with a scripted fake model |
| SIEM connection (Wazuh default, Elastic profile), per-case snapshots, poller | Working against a seeded OpenSearch demo; **not yet run against a real Wazuh deployment** |
| Alert-level evaluation, ablations, frozen test protocol, prompt-injection tests | Working; exercised only on the synthetic toy set with a fake model |
| Shadow-mode agreement and analyst-study tooling | Working; tested. **No study has been run** |
| Web UI, MCP server | Working; API tested end to end, web UI type-checked and built in CI and checked by hand, MCP server tested |
| Docker image and Compose demo | Image built and its API smoke-tested in CI on every push; the full Compose demo (local model + OpenSearch) is not run in CI |
| **Results on real data** | **None yet.** The bundled scenarios are hand-written and synthetic |

Phases D-G of the roadmap (context and triage, evaluation v2, validation
tooling, shipping) are implemented. What remains is mostly human work:
running the lab, freezing the system and running the test split once, and
shadow mode or an analyst study.

The bundled scenarios in `data/curated/` are small, hand-written incidents
for regression tests. They are labelled `synthetic` in `data/splits.json` and
must never be reported as results. Credible numbers need public datasets and
the attack lab described below. See the roadmap at the end.

---

## How it works

```
 raw logs ─► loaders ─► canonical tables ─► Sigma rules ─► alerts ◄── Wazuh / Elastic alerts
 (Sysmon, Security,     (auth, process,                      │        (poller; events fetched
  OTRF, Splunk, XML,     network, DNS)                       │         into a per-case snapshot)
  Wazuh archives)             ▲                              ▼
                              │ read-only tools  ┌── investigation agent ──┐ ◄── context prefetch
                              └──────────────────┤ hypotheses + evidence   │     (assets, identities,
   organisation context ─────────────────────────┤ ledger + entity graph   │      allowlists, runbooks,
   (as of the alert time)     context tools      │ resolution check        │      past cases, intel)
                                                 └───────────┬─────────────┘
                                                             ▼
                                claim verifier ─► verdict checks ─► verdict + report
                                                                         │
                         cases/ · webhook · TheHive  ◄───────────────────┼──► CLI · JSON API · web UI · MCP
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
6. **Verdict.** The model proposes a disposition and confidence. Code
   checks them: a true positive with no verified malicious claim becomes
   `undetermined` and escalates; high confidence needs a resolved
   investigation; a hypothesis supported only by context (an allowlist entry,
   a past case) must be confirmed by telemetry before it counts as resolved.
   Every override is listed in the verdict's `checks`.

### Organisation context

Most alerts are decided by context, not by the logs alone: is this host a
jump box, is this user in IT, is this activity allowlisted, how was the same
rule closed last time? `data/context/` holds that context as plain files
(`assets.csv`, `identities.csv`, `allowlist.yaml`, `runbooks/`,
`cases.jsonl`, `threat_intel.csv`). Before the agent's first step, code looks
up the alert's rule, host, user and source IP and puts the results in the
prompt. Each context record has an ID (`ctx:asset:W05`) that can be cited
like a log record, and points back to its file and line. The directory is set
by `context_dir` in `config.json` (`data/context` by default); pass
`--no-context` to the CLI to turn it off.

Context is filtered **as of the alert time**. Past cases closed later, and
indicators first seen later, are hidden. Otherwise an evaluation would leak
the answer.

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
checkpoint per step, `final_state.json`, `verdict.json`, `report.md`,
`report.json`, `audit.jsonl` (every tool call, hash-chained) and
`llm_calls.jsonl` (model, tokens and latency per call, including which
fallback model answered).

Triage a batch of alerts, writing one case per alert to `cases/<alert_id>/`:

```bash
uv run sleuthsoc-triage --alerts data/alerts.jsonl --since 2026-11-01T00:00:00Z --limit 3
uv run sleuthsoc-triage --siem --since 2027-01-10T00:00:00Z --limit 3     # from the configured SIEM
uv run sleuthsoc-poll --siem --interval 60                                # keep polling
```

Or run everything in Docker with a local model and a demo SIEM:

```bash
make demo        # then open http://127.0.0.1:8000
```

See [`docs/deploy.md`](docs/deploy.md) for Docker, the demo and the MCP
server, and [`docs/siem.md`](docs/siem.md) for connecting Wazuh or Elastic.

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
- `pricing` in the config (USD per million prompt and completion tokens)
  turns token counts into a cost per alert. Models without a price are
  reported as cost unknown, not as free. `max_cost_usd` stops an
  investigation once its spend reaches the cap.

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

## API, web UI and MCP

```bash
make web        # build the React UI with Bun (web/dist)
make api        # API and UI on http://127.0.0.1:8000
make mcp        # the read-only tools as an MCP server (stdio)
```

The web UI shows the case queue, the alert list with an **Investigate**
button, a live view of a running investigation (tool calls, hypotheses,
resolution check), and past runs. Each run and case page draws the entity
graph and an evidence timeline built from the cited records, and every cited
record ID opens the raw row behind it in a side panel. It has a light and a
dark theme. The API starts investigations in the background, streams
progress, and verifies a run's audit chain. Set `SLEUTHSOC_API_TOKEN` to
require a bearer token. See [`docs/api.md`](docs/api.md),
[`web/README.md`](web/README.md) and [`docs/deploy.md`](docs/deploy.md).

### Screenshots

The screenshots below show real runs of the bundled synthetic alerts, made with
the free models in `config.json`.

| | |
|---|---|
| ![Triage overview: alert and case counts, alerts over time, verdict mix, recent runs and connector status](docs/images/ui-overview.png) | ![Alert queue sorted by severity, each alert with an Investigate button](docs/images/ui-alerts.png) |
| **Overview.** The case queue, alert volume, verdict mix and the state of each connector. | **Alerts.** Pick an alert and an agent, then press **Investigate**. |
| ![A live investigation: the active tool, the entity graph growing as evidence arrives, the investigation log, the competing hypotheses and the resolution check](docs/images/ui-live.png) | ![A cited record opened in a side panel, with its fields and raw payload](docs/images/ui-record-panel.png) |
| **Live investigation.** Tool calls, evidence, competing hypotheses and the resolution check, updated as the agent works. | **Checking a citation.** Every record ID opens the stored row and its raw log line. |

<details>
<summary>Dark theme</summary>

![The triage overview in the dark theme](docs/images/ui-overview-dark.png)

</details>

---

## Safety model

- **Read-only by construction.** SQLite is opened with `mode=ro`. Tools take
  validated, allow-listed arguments and build parameterised queries. There is
  no free-form SQL, shell or network tool. New backends implement the same
  narrow `QueryBackend` interface (`src/sleuthsoc/tools/backend.py`). The SIEM
  client can only send `_search` requests.
- **Log text is data, not instructions.** Attacker-controlled strings are
  wrapped as untrusted data. The policy prompt tells the model never to follow
  them. The fault injectors include prompt-injection cases.
- **Budgets.** Every agent shares the same caps on tool calls, rows, tokens and
  wall time.
- **Audit.** Every tool call is logged with its arguments and the record IDs it
  returned. The log is hash-chained, and its head is stored in the verdict,
  so edits to the log can be detected.
- **Secret redaction.** Passwords, tokens, keys and similar values in
  returned rows (command lines included) are masked before the model sees
  them. Identifiers such as hosts, users and IPs are kept.
- **Fail closed.** If an investigation errors or times out, the alert is
  still written as a case with status `not_investigated` and `escalate: true`.
  It is never silently dropped or closed.
- **Cost cap.** `max_cost_usd` per investigation and `--max-per-poll` per
  poll bound model spend during an alert storm.
- **No response actions (autonomy level L1).** The agent never isolates
  hosts or disables accounts. It investigates and recommends; a person
  decides and acts.

---

## Evaluation

`sleuthsoc-eval` scores triage **per alert**. The headline metric is the
missed-malicious rate: malicious alerts closed as benign without escalation.
It also reports false alarms, benign alerts resolved without escalation,
escalation quality, scope recall, citation validity and cost per alert, with
confidence intervals that resample whole campaigns. It runs ablations
(`no_context`, `no_verifier`, the baseline agents, ...), measures the
prompt-injection attack success rate, and enforces the frozen, run-once
protocol for the test split. See [`docs/evaluation.md`](docs/evaluation.md).

```bash
make eval-smoke   # whole pipeline on the toy set with a fake model; the numbers mean nothing
```

The older scenario metrics (event precision and recall, attack-chain edge F1,
ATT&CK precision) and fault injectors are still in `src/sleuthsoc/eval/`.
Tests use a scripted `FakeLLM`. They prove the loop, tools and state
handling work. They say nothing about how well a real model investigates.

For validation with people, `sleuthsoc-shadow` compares SleuthSOC's
verdicts with analysts' close reasons (shadow mode), and plans and analyses a
small crossover study. See [`docs/analyst_study.md`](docs/analyst_study.md).

---

## Repository layout

```
src/sleuthsoc/
  agents/       evidence-grounded agent, ReAct and Plan-and-Execute baselines, context prefetch
  api/          Starlette JSON API; serves the web UI (optional extra)
  attack/       pinned MITRE ATT&CK mapping
  cases/        case sinks: files, signed webhook, TheHive
  context/      organisation context store and context tools
  detection/    Sigma subset evaluator and alert generation
  eval/         alert-level evaluation, ablations, frozen test, injection, scenario metrics
  ingest/       schema, loaders (Sysmon/Security/OTRF/Splunk/XML/Wazuh), OCSF export, splits
  labeling/     emulation run log, event and alert labels, agreement, lab dataset build
  llm/          OpenAI-compatible client with pinned model and fallbacks; cost; FakeLLM
  mcp/          MCP stdio server for the read-only tools
  report/       Markdown and JSON reports; verdict schema and checks
  shadow/       shadow-mode agreement and analyst-study tooling
  siem/         read-only search client, Wazuh/Elastic profiles, snapshots, poller
  state/        investigation state, evidence ledger, entity graph, resolution check
  tools/        read-only tools, QueryBackend (SQLite, in-memory), audit log, redaction
  verifier/     claim verifier
  service.py    shared application layer for the CLI and API
  triage.py     alert -> investigation -> verdict -> case pipeline
lab/            attack lab guide, PowerShell scripts, datasheet template
rules/sigma/    starter detection rules
data/           curated synthetic scenarios, ground truth, splits, synthetic context
docs/           API, SIEM, evaluation, analyst study, deployment, How It Works (PDF)
web/            React + Vite UI (Bun)
```

## Development

```bash
make test       # pytest, no network needed
make lint       # ruff
```

CI (`.github/workflows/ci.yml`) runs lint, tests, a database rebuild and the
evaluation smoke test on Python 3.10 and 3.13. It also type-checks and builds
the web UI with Bun, and builds the Docker image and smoke-tests its API. It
runs for every push to `main` and every pull request. A separate, manually
started workflow (`eval-real-model.yml`) runs the toy evaluation
against a real model.

## Limitations

- No results on real data yet. Every bundled scenario, and the bundled
  context, is synthetic.
- Only Windows endpoint telemetry. No identity-provider, cloud, email or
  Linux sources yet.
- One small Sigma subset and six starter rules.
- Free hosted models are rate-limited and not deterministic.
- The lab PowerShell scripts have not yet been run end to end.
- The SIEM connection has been tested against a seeded OpenSearch node, not
  a production Wazuh or Elastic deployment.
- Wazuh alerts from the lab are not yet labelled automatically.
- The API keeps jobs in memory and runs one investigation at a time; a
  restart loses running jobs (finished runs are on disk). It has a single
  shared bearer token, no per-user accounts.

## Roadmap

The code for every planned phase exists. The rest is data and measurement:

1. **Real-model check.** Three trials on the dev scenarios with the pinned
   model, and a local model through Ollama. Read the failures.
2. **Lab.** Stand up the Wazuh lab, run the PowerShell scripts, build the
   first lab campaigns, and check labels with a second labeller.
3. **Dev tuning.** Ablations on dev campaigns until the missed-malicious
   rate stops improving. Then freeze.
4. **Frozen test.** One run on held-out lab and public campaigns, recorded
   in `eval/TEST_RUNS.jsonl`.
5. **Validation with people.** Shadow mode on a live alert stream, or the
   crossover study with 3-5 analysts.
6. **Release.** Publish the lab dataset with its datasheet.
