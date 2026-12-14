"""Where everything lives on disk. All data stays local under ./data (git-ignored)."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
OTRF_REPO = DATA / "otrf" / "Security-Datasets"
OTRF_METADATA = OTRF_REPO / "datasets" / "atomic" / "_metadata"
RAW = DATA / "raw"
NORMALIZED = DATA / "normalized"
DB_PATH = DATA / "triage.duckdb"
SCENARIOS_FILE = ROOT / "scenarios.yaml"
