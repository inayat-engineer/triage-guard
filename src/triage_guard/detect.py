"""Run SigmaHQ rules over the events table and store matches in `alerts`."""

from __future__ import annotations

import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

from . import paths
from .store import run
from .sigma_backend import DuckDBBackend, logsource_filter, rule_sql

SIGMA_URL = "https://github.com/SigmaHQ/sigma.git"
SIGMA_REPO = paths.DATA / "sigma"
SIGMA_RULES = SIGMA_REPO / "rules" / "windows"

LEVEL_SCORE = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def sync_rules() -> None:
    if (SIGMA_REPO / ".git").exists():
        subprocess.run(["git", "-C", str(SIGMA_REPO), "pull", "-q", "--depth", "1"], check=True)
        return
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", SIGMA_URL, str(SIGMA_REPO)],
        check=True,
    )
    subprocess.run(["git", "-C", str(SIGMA_REPO), "sparse-checkout", "set", "rules/windows"], check=True)


@dataclass
class CompiledRule:
    id: str
    title: str
    level: str
    tags: list[str]
    path: str
    logsource: str
    where: str
    raw_fields: list[str]

    def select(self, columns: str) -> str:
        return rule_sql(columns, self.logsource, self.where, self.raw_fields)


def compile_rules(rules_dir: Path = SIGMA_RULES) -> tuple[list[CompiledRule], Counter]:
    """Convert every rule we can. Returns compiled rules and a counter of skip reasons."""
    backend = DuckDBBackend()
    compiled: list[CompiledRule] = []
    skipped: Counter = Counter()
    for path in sorted(rules_dir.rglob("*.yml")):
        try:
            collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
        except Exception:
            skipped["parse_error"] += 1
            continue
        for rule in collection.rules:
            if not isinstance(rule, SigmaRule):  # correlation / filter documents
                skipped["not_a_detection_rule"] += 1
                continue
            if str(rule.status).lower().endswith("deprecated"):
                skipped["deprecated"] += 1
                continue
            ls = logsource_filter(rule)
            if ls is None:
                skipped["logsource_not_collected"] += 1
                continue
            backend.raw_fields = set()
            try:
                queries = backend.convert_rule(rule)
            except Exception:
                skipped["conversion_error"] += 1
                continue
            where = " OR ".join(f"({q})" for q in queries)
            compiled.append(
                CompiledRule(
                    id=str(rule.id),
                    title=rule.title,
                    level=(rule.level.name.lower() if rule.level else "medium"),
                    tags=[f"{t.namespace}.{t.name}" for t in rule.tags],
                    path=str(path.relative_to(rules_dir)),
                    logsource=ls,
                    where=where,
                    raw_fields=sorted(backend.raw_fields),
                )
            )
    return compiled, skipped


def run_rules(con, rules: list[CompiledRule]) -> tuple[int, Counter]:
    """(Re)build the alerts table. One row per (rule, event) match."""
    run(con, "DROP TABLE IF EXISTS alerts")
    run(con,
        """CREATE TABLE alerts (
            alert_id VARCHAR, rule_id VARCHAR, rule_title VARCHAR, level VARCHAR, level_score INTEGER,
            techniques VARCHAR[], tactics VARCHAR[], rule_path VARCHAR,
            event_uid VARCHAR, dataset_id VARCHAR, host VARCHAR, "user" VARCHAR, ts TIMESTAMP)"""
    )
    errors: Counter = Counter()
    for r in rules:
        techniques = [t.split(".", 1)[1].upper() for t in r.tags if t.startswith("attack.t")]
        tactics = [
            t.split(".", 1)[1] for t in r.tags
            if t.startswith("attack.") and not re.match(r"attack\.[tsgc]\d", t)  # skip technique/software/group ids
        ]
        try:
            run(con,
                "INSERT INTO alerts " + r.select(
                    "? || ':' || event_uid, ?, ?, ?, ?, ?, ?, ?, event_uid, dataset_id, host, \"user\", ts"),
                [r.id, r.id, r.title, r.level, LEVEL_SCORE.get(r.level, 3), techniques, tactics, r.path],
            )
        except Exception as exc:  # a rule the SQL engine rejects (e.g. bad regex): count, don't crash
            errors[type(exc).__name__] += 1
            print(f"  rule failed: {r.path}: {type(exc).__name__}: {str(exc).splitlines()[0][:160]}")
    n = run(con, "SELECT count(*) FROM alerts")[0][0]
    return n, errors
