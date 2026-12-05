# Deploying SleuthSOC

## Docker Compose with a local model

The Compose file runs the API and web UI with a local model in Ollama, so no
log data leaves the machine.

```bash
docker compose up -d --build
docker compose exec ollama ollama pull qwen3:8b     # once
open http://127.0.0.1:8000
```

- The image builds the web UI with Bun, installs the Python package with
  `uv sync --frozen`, builds the toy data, and runs as a non-root user.
- `runs/` and `cases/` are mounted from the host.
- The API binds to `127.0.0.1:8000` only. Set `SLEUTHSOC_API_TOKEN` in the
  environment (or a `.env` file) to require a bearer token, and enter it in the
  UI with **Set API token**.
- The container uses `config.local.json`: model `qwen3:8b` on
  `http://ollama:11434/v1`, cost 0. To use another model, edit that file or
  mount your own and change the `command`.
- For an NVIDIA GPU, uncomment the `deploy` block under `ollama`. On CPU, an
  8B model works but is slow, roughly minutes per alert.

## One-command demo

```bash
make demo          # docker compose --profile demo up -d --build
make demo-down
```

This also starts:

| Service | What it does |
| --- | --- |
| `demo-siem` | A single-node OpenSearch, playing the Wazuh indexer, security plugin off |
| `demo-seed` | Loads the synthetic toy events into `wazuh-archives-4.x-demo` and the Sigma alerts into `wazuh-alerts-4.x-demo` (`scripts/seed_demo_siem.py`) |
| `poller` | `sleuthsoc-poll --siem` against the demo SIEM, 3 alerts per minute |

Cases appear in the UI under **Cases** as the poller works through them. The
demo shows the pipeline (SIEM, snapshot, investigation, verdict, case)
working end to end on synthetic data. It says nothing about detection quality,
and the demo SIEM has no authentication. Do not expose it.

## Without Docker

```bash
uv sync --extra api
make data alerts web
export LLM_API_KEY=...                  # or point base_url at a local server
make api                                # API and UI on http://127.0.0.1:8000
make triage                             # triage a few alerts from data/alerts.jsonl
```

## MCP server

`sleuthsoc-mcp` exposes the read-only investigation tools over the Model
Context Protocol (stdio), so an MCP client (Claude Desktop, Claude Code, an
IDE) can investigate with the same tools, budgets and audit log as the agent.

Tools: the telemetry tools (`search_*_events`, `get_process_tree`,
`get_events_in_window`, `find_related_entities`, ...), the context tools
(`lookup_asset`, `lookup_identity`, `check_allowlist`, `get_runbook`,
`find_similar_cases`, `lookup_threat_intel`), plus `list_alerts`,
`get_record`, `get_case` and `check_citations`. That last one runs the claim
verifier on a claim and the record IDs it cites. Every tool is marked
read-only.

Example client configuration:

```json
{
  "mcpServers": {
    "sleuthsoc": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/sleuth-soc", "sleuthsoc-mcp",
               "--db", "data/telemetry.db", "--context-dir", "data/context"]
    }
  }
}
```

Each server process writes its own hash-chained audit log to
`runs/mcp-audit-<time>.jsonl`.

**Data warning:** the MCP client's model sees every row the tools return. Only
connect telemetry that you are allowed to send to that model provider.

## Hardening checklist

- [ ] SIEM user is read-only and limited to the alert and archive indices ([siem.md](siem.md)).
- [ ] TLS to the SIEM with `ca_cert`. No `http://` outside the demo.
- [ ] `SLEUTHSOC_API_TOKEN` set. The API is behind TLS if it is reachable from other machines.
- [ ] The model endpoint is local, or covered by a no-retention agreement. No free hosted models for real data.
- [ ] `max_cost_usd` and `--max-per-poll` set to bound spend during alert storms.
- [ ] `cases/` and `runs/` are retained and protected like the SIEM data they contain.
- [ ] The audit head in each verdict is copied somewhere the SleuthSOC host cannot rewrite, if tamper evidence matters (see below).

## Audit log integrity

Each run's `audit.jsonl` is hash-chained: every entry includes the SHA-256 of
the previous one. The final hash (the head) is stored in the run's
`verdict.json`. **Verify audit chain** in the UI, or
`GET /api/runs/{run_id}/audit`, recomputes the chain and compares it with that
head. This detects edits to the log. It does not stop someone who can rewrite
both the log and the verdict. For that, ship the heads to a separate system,
such as the webhook sink or a SIEM index.
