# SleuthSOC JSON API

The API is the backend for the planned React/Vite web UI (see `web/README.md`).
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
| GET | `/api/health` | Model, fallback models, database path and whether it exists |
| GET | `/api/scenarios` | Ground-truth scenarios: id, title, split, provenance, seed alert, window |
| GET | `/api/alerts` | Alerts from `data/alerts.jsonl` (`make alerts`) |
| POST | `/api/investigations` | Starts a background job, returns `202` with a `JobInfo` |
| GET | `/api/jobs` | All jobs started since the server started, newest first |
| GET | `/api/jobs/{job_id}` | One `JobInfo` |
| GET | `/api/jobs/{job_id}/events?after=-1&wait=0` | Events with `seq > after`; `wait` long-polls up to 25 s |
| GET | `/api/jobs/{job_id}/stream?after=-1` | Server-sent events, one per agent event, then `event: end` |
| GET | `/api/runs` | Finished and partial runs on disk |
| GET | `/api/runs/{run_id}` | Meta, final state, report JSON and Markdown, LLM calls, events, step files |
| GET | `/api/records/{event_id}` | The raw row behind a citation, searched across all event tables |
| GET | `/api/records/{table}/{event_id}` | The raw row from one table, with `raw_payload` decoded |

### Start an investigation

Send exactly one of `scenario_id`, `alert_id` or `seed_alert`:

```json
POST /api/investigations
{"agent": "evidence_grounded", "alert_id": "al-bf600b7d5b61"}
```

`agent` is `evidence_grounded` (default), `react` or `plan_execute`.
`time_window` (`["<start UTC>", "<end UTC>"]`) overrides the default window.

```json
202 Accepted
{"job_id": "job-3f1c…", "status": "queued", "agent": "evidence_grounded",
 "run_id": null, "investigation_id": "al-bf600b7d5b61", "created_utc": "…",
 "finished_utc": null, "stop_reason": null, "error": null, "event_count": 0}
```

`run_id` appears once the agent starts. Use it with `/api/runs/{run_id}`.

### Event types

Every event has `seq`, `run_id`, `type`, `timestamp_utc` and `data`.

| `type` | `data` |
| --- | --- |
| `run_started` | investigation_id, agent_name, scenario_id, seed_alert, time_window, model_name, budget |
| `llm_call` | model_name (the model that actually answered), total_tokens, finish_reason |
| `reasoning` | step, text (the model's short summary of its current reasoning) |
| `tool_call` | step, query_id, tool_name, arguments, ok, row_count, truncated, error, source_record_ids |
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
