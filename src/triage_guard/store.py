"""Local DuckDB store. Normalized events are written as JSONL, then bulk-loaded."""

from __future__ import annotations

import json
from pathlib import Path

import duckdb

from . import paths
from .normalize import SCHEMA, normalize


def connect(db_path: Path = paths.DB_PATH) -> duckdb.DuckDBPyConnection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(db_path))
    cols = ", ".join(f'"{c}" {t}' for c, t in SCHEMA.items())
    con.execute(f"CREATE TABLE IF NOT EXISTS events ({cols})")
    con.execute(
        "CREATE TABLE IF NOT EXISTS datasets ("
        "id VARCHAR PRIMARY KEY, title VARCHAR, techniques VARCHAR[], tactics VARCHAR[])"
    )
    return con


def normalize_files(dataset_id: str, json_files: list[Path]) -> tuple[Path, int, int]:
    """Normalize raw JSON-lines files into one JSONL file. Returns (path, ok_count, bad_count)."""
    out = paths.NORMALIZED / f"{dataset_id}.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    ok = bad = 0
    line_no = 0
    with open(out, "w", encoding="utf-8") as fh:
        for f in sorted(json_files):
            with open(f, encoding="utf-8", errors="replace") as src:
                for line in src:
                    line_no += 1
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        raw = json.loads(line)
                    except json.JSONDecodeError:
                        bad += 1
                        continue
                    fh.write(json.dumps(normalize(raw, dataset_id, line_no), ensure_ascii=False) + "\n")
                    ok += 1
    return out, ok, bad


def load_dataset(con, meta, jsonl: Path) -> int:
    """Replace one dataset's rows in the events table (idempotent re-runs)."""
    con.execute("DELETE FROM events WHERE dataset_id = ?", [meta.id])
    con.execute("DELETE FROM datasets WHERE id = ?", [meta.id])
    columns = "{" + ", ".join(f"'{c}': '{t}'" for c, t in SCHEMA.items()) + "}"
    con.execute(
        f"INSERT INTO events SELECT * FROM read_json(?, format='newline_delimited', columns={columns})",
        [str(jsonl)],
    )
    con.execute(
        "INSERT INTO datasets VALUES (?, ?, ?, ?)", [meta.id, meta.title, meta.techniques, meta.tactics]
    )
    return con.execute("SELECT count(*) FROM events WHERE dataset_id = ?", [meta.id]).fetchone()[0]
