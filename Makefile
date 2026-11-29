.PHONY: data test lint

data:
	uv run python scripts/build_data.py

test:
	uv run pytest -v

lint:
	uv run ruff check src tests scripts/build_data.py scripts/run_investigation.py
