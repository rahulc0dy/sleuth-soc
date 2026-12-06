# SleuthSOC JSON API

The API is the backend for the React/Vite web UI (see `web/README.md`), which
it also serves from `web/dist` at `/` when that folder exists (`make web`).
It wraps `sleuthsoc.service.InvestigationService`, which the CLI also uses.

```bash
uv sync --extra api          # or: pip install -e ".[api]"
export LLM_API_KEY=...       # OpenRouter key
make api                     # http://127.0.0.1:8000
```

| Variable | Effect |
| --- | --- |
| `SLEUTHSOC_API_TOKEN` | When set, every `/api/*` call except `/api/health` needs `Authorization: Bearer <token>` |
| `SLEUTHSOC_CORS_ORIGINS` | Comma-separated allowed browser origins (default: the Vite dev server, `http://localhost:5173`) |

The server binds to `127.0.0.1` by default. Telemetry and reports can be
sensitive: keep the token on and put TLS in front if you ever expose it.

## Endpoints

| Method | Path | Returns |
| --- | --- | --- |
| GET | `/api/health` | Model, fallback models, database path and whether it exists, context summary, configured SIEM kind (never its URL or credentials), autonomy level |
| GET | `/api/cases` | Triaged alerts from `cases/`: verdict, confidence, escalation, newest first |
| GET | `/api/cases/{alert_id}` | One case: verdict, alert, report Markdown, telemetry snapshot manifest |
| GET | `/api/scenarios` | Ground-truth scenarios: id, title, split, provenance, seed alert, window |
| GET | `/api/alerts` | Alerts from `data/alerts.jsonl` (`make alerts`) |
| POST | `/api/investigations` | Starts a background job, returns `202` with a `JobInfo` |
| GET | `/api/jobs` | All jobs started since the server started, newest first |
| GET | `/api/jobs/{job_id}` | One `JobInfo` |
| GET | `/api/jobs/{job_id}/events?after=-1&wait=0` | Events with `seq > after`; `wait` long-polls up to 25 s |
| GET | `/api/jobs/{job_id}/stream?after=-1` | Server-sent events, one per agent event, then `event: end` |
| GET | `/api/runs` | Finished and partial runs on disk, with disposition, confidence and escalation when a verdict exists |
| GET | `/api/runs/{run_id}` | Meta, final state, verdict, report JSON and Markdown, LLM calls, events, step files |
| GET | `/api/runs/{run_id}/audit` | Recomputes the hash-chained audit log: `{intact, detail, expected_head}` |
| GET | `/api/records/{event_id}` | The raw row behind a citation, searched across all event tables; `ctx:...` IDs return the context record with its source file and line |
| GET | `/api/records/{table}/{event_id}` | The raw row from one table, with `raw_payload` decoded |

### Start an investigation

Send exactly one of `scenario_id`, `alert_id` or `seed_alert`:

```json
POST /api/investigations
{"agent": "evidence_grounded", "alert_id": "al-bf600b7d5b61"}
```

`agent` is `evidence_grounded` (default), `react` or `plan_execute`.
`use_context` (default `true`) turns organisation context (prefetch and
context tools) on or off, for comparisons.
`time_window` (`["<start UTC>", "<end UTC>"]`) overrides the default window.

```json
202 Accepted
{"job_id": "job-3f1c…", "status": "queued", "agent": "evidence_grounded",
 "run_id": null, "investigation_id": "al-bf600b7d5b61", "created_utc": "…",
 "finished_utc": null, "stop_reason": null, "error": null, "event_count": 0,
 "verdict": null}
```

`run_id` appears once the agent starts. Use it with `/api/runs/{run_id}`.
`verdict` is filled in when the job finishes. An investigation started from
an alert is also written as a case (`/api/cases/{alert_id}`).

### Verdict

`schema_version`, `alert_id`, `run_id`, `status` (`investigated` or
`not_investigated`), `disposition` (`true_positive`, `benign_true_positive`,
`false_positive`, `undetermined`), `confidence` (`high`, `medium`, `low`),
`escalate`, `summary`, `scope` (hosts, users, ips, domains, processes),
`evidence_ids`, `gaps`, `next_steps`, `checks` (each rule the code applied
to the model's answer), `model_disposition` and `model_confidence` (what
the model said before those checks), `stop_reason`, `resolution_status`,
claim counts, `tool_calls`, `elapsed_seconds`, `cost` (tokens, USD or `null`
when the model's price is unknown), `audit_head`, `error`.

The model proposes the disposition and confidence. Code can override them:
a true positive without a verified malicious claim becomes `undetermined`
and escalates; high confidence needs a resolved investigation with no failed
claims; any stop other than `resolved` escalates.

### Event types

Every event has `seq`, `run_id`, `type`, `timestamp_utc` and `data`.

| `type` | `data` |
| --- | --- |
| `run_started` | investigation_id, agent_name, scenario_id, seed_alert, time_window, model_name, budget |
| `prefetch` | query_id, tool_name, arguments, ok, row_count, source_record_ids (context lookups run by code before step 0) |
| `llm_call` | model_name (the model that actually answered), total_tokens, finish_reason |
| `reasoning` | step, text (the model's short summary of its current reasoning) |
| `tool_call` | step, query_id, tool_name, arguments, ok, row_count, truncated, error, source_record_ids |
| `evidence` | records added to the evidence ledger: source_record_id, source_table, timestamp_utc, entities (`type:value`), observed_fact; labels (display names, such as a process GUID's image name) |
| `hypotheses` | hypotheses: id, statement, status, scores, evidence_for, evidence_against |
| `resolution_check` | status (`open`/`resolved`/`conflict`), leading hypothesis, reason |
| `final_turn` | reason the tool budget ran out |
| `run_finished` | stop_reason, stop_detail, usage |

Events are for live progress only. The files under `runs/<run_id>/` are the
record of what happened, and `events.jsonl` is saved there when a job ends.

### Errors

Errors return `{"error": "...", "detail": ...}` with status 400 (bad JSON), 401
(token), 404 (unknown scenario, alert, job, run or record), 422 (invalid
request body) or 503 (model not configured, for example a missing API key).
