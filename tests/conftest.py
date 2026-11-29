from pathlib import Path

import pytest

from sleuthsoc.ingest.pipeline import build_telemetry_db
from sleuthsoc.ingest.toy import build_toy_db

ROOT_DIR = Path(__file__).resolve().parents[1]
TOY_DATA = ROOT_DIR / "data" / "toy"
CURATED_DATA = ROOT_DIR / "data" / "curated"
GROUND_TRUTH_DIR = ROOT_DIR / "data" / "ground_truth"


@pytest.fixture
def toy_db(tmp_path):
    """A fresh toy database in a temp folder, rebuilt for every test."""
    return build_toy_db(tmp_path / "toy.db", TOY_DATA)


@pytest.fixture
def telemetry_db(tmp_path):
    """Full telemetry database containing toy_u17 plus curated dev scenarios."""
    return build_telemetry_db(
        db_path=tmp_path / "telemetry.db",
        toy_dir=TOY_DATA,
        curated_dir=CURATED_DATA,
    )
