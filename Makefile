.PHONY: data test lint alerts ocsf lab-data api help

CAMPAIGN ?=
RULES ?= rules/sigma

help:
	@echo "make data                      Rebuild data/telemetry.db from data/curated and data/raw"
	@echo "make alerts                    Run Sigma rules over data/telemetry.db -> data/alerts.jsonl"
	@echo "make ocsf                      Export data/telemetry.db as OCSF-aligned JSON lines"
	@echo "make lab-data CAMPAIGN=<id>    Build a labelled lab dataset from data/lab/<id>/"
	@echo "make api                       Start the JSON API on http://127.0.0.1:8000"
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
