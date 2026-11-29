.PHONY: data test lint demo

data:
	uv run python scripts/build_data.py

test:
	uv run pytest -v

lint:
	uv run ruff check src tests scripts/build_data.py scripts/run_investigation.py

demo: data
	uv run python scripts/run_investigation.py --fake-demo --agent evidence_grounded --scenario toy_u17
