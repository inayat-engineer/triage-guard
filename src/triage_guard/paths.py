"""Where everything lives on disk. All data stays local under ./data (git-ignored)."""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
OTRF_REPO = DATA / "otrf" / "Security-Datasets"
OTRF_METADATA = OTRF_REPO / "datasets" / "atomic" / "_metadata"
RAW = DATA / "raw"
NORMALIZED = DATA / "normalized"
DB_PATH = Path(os.environ.get("TG_DB", DATA / "triage.duckdb"))  # TG_DB: use another database file
SCENARIOS_FILE = ROOT / "scenarios.yaml"
