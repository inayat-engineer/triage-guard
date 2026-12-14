"""Local DuckDB store. Normalized events are written as JSONL, then bulk-loaded."""

from __future__ import annotations

import json
from pathlib import Path

import duckdb

from . import paths
from .normalize import SCHEMA, calibrate_offsets, fallback_ts, normalize


def run(con, sql: str, params: list | None = None) -> list[tuple]:
    """Execute and fully consume the result (newer DuckDB refuses new work while a result is open)."""
    return con.execute(sql, params or []).fetchall()


def connect(db_path: Path = paths.DB_PATH, read_only: bool = False) -> duckdb.DuckDBPyConnection:
    """Open the store. read_only=True lets several readers (e.g. `tg label show` in a second
    terminal while `tg label review` runs) share the file; a writer locks it exclusively."""
    if read_only:
        if not db_path.exists():
            raise SystemExit(f"database not found: {db_path} (run tg ingest first)")
        return duckdb.connect(str(db_path), read_only=True)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(db_path))
    cols = ", ".join(f'"{c}" {t}' for c, t in SCHEMA.items())
    run(con, f"CREATE TABLE IF NOT EXISTS events ({cols})")
    run(con,
        "CREATE TABLE IF NOT EXISTS datasets ("
        "id VARCHAR PRIMARY KEY, title VARCHAR, techniques VARCHAR[], tactics VARCHAR[])"
    )
    return con


def normalize_files(dataset_id: str, json_files: list[Path]) -> tuple[Path, int, int, int]:
    """Normalize raw JSON-lines files into one JSONL file.

    Returns (path, ok_count, bad_count, ts_missing_count).
    """
    out = paths.NORMALIZED / f"{dataset_id}.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    rows: list[tuple[dict, dict]] = []
    bad = 0
    line_no = 0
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
                rows.append((raw, normalize(raw, dataset_id, line_no)))

    offsets = calibrate_offsets([raw for raw, _ in rows])
    missing = 0
    with open(out, "w", encoding="utf-8") as fh:
        for raw, ev in rows:
            if ev["ts"] is None:
                ev["ts"] = fallback_ts(raw, offsets)
                missing += ev["ts"] is None
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
    return out, len(rows), bad, missing


def load_dataset(con, meta, jsonl: Path) -> int:
    """Replace one dataset's rows in the events table (idempotent re-runs)."""
    run(con, "DELETE FROM events WHERE dataset_id = ?", [meta.id])
    run(con, "DELETE FROM datasets WHERE id = ?", [meta.id])
    columns = "{" + ", ".join(f"'{c}': '{t}'" for c, t in SCHEMA.items()) + "}"
    run(con,
        f"INSERT INTO events SELECT * FROM read_json(?, format='newline_delimited', columns={columns})",
        [str(jsonl)],
    )
    run(con,
        "INSERT INTO datasets VALUES (?, ?, ?, ?)", [meta.id, meta.title, meta.techniques, meta.tactics]
    )
    return run(con, "SELECT count(*) FROM events WHERE dataset_id = ?", [meta.id])[0][0]
