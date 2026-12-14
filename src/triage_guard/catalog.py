"""OTRF Security-Datasets catalog: which datasets exist and which ATT&CK techniques they show.

OTRF labels each *dataset* with techniques (attack_mappings), not each event.
Per-event ground truth is something this project builds on top (week 3).
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import paths

OTRF_URL = "https://github.com/OTRF/Security-Datasets.git"


@dataclass
class DatasetMeta:
    id: str
    title: str
    techniques: list[str]            # e.g. ["T1003.001"]
    tactics: list[str]               # e.g. ["TA0006"]
    host_links: list[str] = field(default_factory=list)
    network_links: list[str] = field(default_factory=list)
    description: str = ""


def sync_metadata() -> None:
    """Fetch only the metadata folder of the OTRF repo (sparse, blobless clone: a few MB)."""
    repo = paths.OTRF_REPO
    if (repo / ".git").exists():
        subprocess.run(["git", "-C", str(repo), "pull", "-q", "--depth", "1"], check=True)
        return
    repo.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", OTRF_URL, str(repo)],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "sparse-checkout", "set", "datasets/atomic/_metadata"], check=True
    )


def _technique_ids(mappings: list[dict] | None) -> tuple[list[str], list[str]]:
    techniques, tactics = [], []
    for m in mappings or []:
        tech = m.get("technique")
        if not tech:
            continue
        sub = m.get("sub-technique")
        techniques.append(f"{tech}.{sub}" if sub else str(tech))
        tactics.extend(m.get("tactics") or [])
    return techniques, sorted(set(tactics))


def parse_metadata(path: Path) -> DatasetMeta:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    techniques, tactics = _technique_ids(doc.get("attack_mappings"))
    files = doc.get("files") or []
    return DatasetMeta(
        id=doc["id"],
        title=doc.get("title", ""),
        techniques=techniques,
        tactics=tactics,
        host_links=[f["link"] for f in files if str(f.get("type", "")).lower() == "host"],
        network_links=[f["link"] for f in files if str(f.get("type", "")).lower() == "network"],
        description=(doc.get("description") or "").strip(),
    )


def load_catalog() -> dict[str, DatasetMeta]:
    if not paths.OTRF_METADATA.exists():
        raise SystemExit("OTRF metadata missing. Run: tg sync")
    return {m.id: m for m in map(parse_metadata, sorted(paths.OTRF_METADATA.glob("*.yaml")))}


def load_scenario_ids() -> list[str]:
    doc = yaml.safe_load(paths.SCENARIOS_FILE.read_text(encoding="utf-8"))
    return [s["id"] for s in doc["scenarios"]]
