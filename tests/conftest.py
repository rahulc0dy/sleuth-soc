from pathlib import Path

import pytest

from sleuthsoc.ingest.pipeline import build_telemetry_db

ROOT_DIR = Path(__file__).resolve().parents[1]
CURATED_DATA = ROOT_DIR / "data" / "curated"
GROUND_TRUTH_DIR = ROOT_DIR / "data" / "ground_truth"


@pytest.fixture
def telemetry_db(tmp_path):
    """Fresh telemetry database built atomically from curated CSVs and Sysmon JSONL."""
    return build_telemetry_db(
        db_path=tmp_path / "telemetry.db",
        curated_dir=CURATED_DATA,
    )
