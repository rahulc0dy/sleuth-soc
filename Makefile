.PHONY: data test lint alerts ocsf lab-data api help triage poll mcp eval-smoke web web-dev demo demo-down

CAMPAIGN ?=
RULES ?= rules/sigma

help:
	@echo "make data                      Rebuild data/telemetry.db from data/curated and data/raw"
	@echo "make alerts                    Run Sigma rules over data/telemetry.db -> data/alerts.jsonl"
	@echo "make ocsf                      Export data/telemetry.db as OCSF-aligned JSON lines"
	@echo "make lab-data CAMPAIGN=<id>    Build a labelled lab dataset from data/lab/<id>/"
	@echo "make api                       Start the JSON API on http://127.0.0.1:8000"
	@echo "make triage SINCE=<utc>         Triage alerts from data/alerts.jsonl after a time (needs a model)"
	@echo "make poll                       Poll the SIEM in config.json and triage new alerts (shadow mode)"
	@echo "make mcp                        Serve the read-only tools over MCP (stdio)"
	@echo "make eval-smoke                 Evaluation pipeline check with a fake model"
	@echo "make web / make web-dev         Build the web UI / run its dev server on :5173"
	@echo "make demo / make demo-down      Docker demo: local model, demo SIEM, poller, UI on :8000"
	@echo "make test / make lint          Run tests / linter"

data:
	uv run python scripts/build_data.py

alerts:
	uv run python scripts/generate_alerts.py --db data/telemetry.db --rules $(RULES) --out data/alerts.jsonl

ocsf:
	uv run python scripts/export_ocsf.py --db data/telemetry.db --out data/telemetry.ocsf.jsonl

lab-data:
	@test -n "$(CAMPAIGN)" || (echo "Usage: make lab-data CAMPAIGN=<campaign_id>" && exit 1)
	uv run python scripts/build_lab_dataset.py --campaign $(CAMPAIGN) --rules $(RULES)

api:
	uv run --extra api sleuthsoc-api

test:
	uv run pytest -q

lint:
	uv run ruff check src tests scripts

SINCE ?= 2026-11-01T00:00:00Z
LIMIT ?= 3

triage:
	uv run sleuthsoc-triage --alerts data/alerts.jsonl --since $(SINCE) --limit $(LIMIT)

poll:
	uv run sleuthsoc-poll --siem

mcp:
	uv run sleuthsoc-mcp --db data/telemetry.db --context-dir data/context

eval-smoke:
	uv run sleuthsoc-eval smoke --out /tmp/sleuthsoc-eval-smoke
	@echo "Report: /tmp/sleuthsoc-eval-smoke/report.md"

web:
	cd web && bun install --frozen-lockfile && bun run build

web-dev:
	cd web && bun install && bun run dev

demo:
	docker compose --profile demo up -d --build
	@echo "Pull the local model once:  docker compose exec ollama ollama pull qwen3:8b"
	@echo "UI and API: http://127.0.0.1:8000"

demo-down:
	docker compose --profile demo down
