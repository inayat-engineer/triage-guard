"""Ground truth for incidents: what a careful human analyst says each incident is.

Labels live in labels/incidents.yaml (tracked in git, unlike data/). They are written by a human
with the `tg label review` CLI. The CLI shows deterministic suggestions (no LLM: an LLM drafting
the ground truth used to grade an LLM would be circular), but the human decides.

Each label stores a fingerprint of the incident's events. If correlation settings change and the
incident is no longer the same set of events, the label is reported as stale instead of being
silently applied to different evidence.
"""

from __future__ import annotations

import hashlib
import textwrap
from dataclasses import asdict, dataclass, field
from datetime import date

import yaml

from . import paths
from .store import run

LABELS_FILE = paths.ROOT / "labels" / "incidents.yaml"
VERDICTS = ("malicious", "benign", "unsure")
SEVERITIES = ("critical", "high", "medium", "low", "informational")


@dataclass
class Label:
    incident_id: str
    fingerprint: str
    verdict: str                      # malicious | benign | unsure
    techniques: list[str]             # ATT&CK ids evidenced by THIS incident's events
    key_events: list[str]             # minimal event_uids that prove the verdict
    severity: str                     # what an analyst should rate it
    notes: str = ""
    labeled_by: str = "human"
    labeled_on: str = field(default_factory=lambda: date.today().isoformat())


# ---------------------------------------------------------------- storage

def load_labels() -> dict[str, Label]:
    if not LABELS_FILE.exists():
        return {}
    doc = yaml.safe_load(LABELS_FILE.read_text(encoding="utf-8")) or {}
    return {k: Label(incident_id=k, **v) for k, v in (doc.get("incidents") or {}).items()}


def save_labels(labels: dict[str, Label]) -> None:
    LABELS_FILE.parent.mkdir(parents=True, exist_ok=True)
    body = {
        k: {f: v for f, v in asdict(lbl).items() if f != "incident_id"}
        for k, lbl in sorted(labels.items())
    }
    header = (
        "# Ground truth for triage-guard incidents. Written by a human via `tg label review`.\n"
        "# fingerprint = hash of the incident's event_uids; a mismatch means the label is stale.\n"
    )
    tmp = LABELS_FILE.with_suffix(".tmp")
    tmp.write_text(header + yaml.safe_dump({"incidents": body}, sort_keys=False, allow_unicode=True,
                                           width=110), encoding="utf-8")
    tmp.replace(LABELS_FILE)  # atomic: a crash mid-write never corrupts the file


# ---------------------------------------------------------------- incident view

def fingerprint(con, incident_id: str) -> str:
    uids = [r[0] for r in run(con, "SELECT DISTINCT event_uid FROM incident_alerts WHERE incident_id = ? "
                                   "ORDER BY 1", [incident_id])]
    return hashlib.sha1("\n".join(uids).encode()).hexdigest()[:12]


@dataclass
class IncidentView:
    incident_id: str
    dataset_id: str
    dataset_title: str
    dataset_techniques: list[str]
    dataset_description: str
    host: str
    first_ts: str
    last_ts: str
    max_level: str
    rules: list[tuple]        # (level, title, n_alerts, techniques)
    events: list[tuple]       # (event_uid, ts, event_type, user, image, command_line, parent, extra, best_level)
    network: list[tuple]      # (direction, peer, log_type, detail, sessions)


def incident_view(con, incident_id: str, max_events: int = 12) -> IncidentView:
    from .catalog import load_catalog

    inc = run(con, "SELECT dataset_id, host, first_ts, last_ts, max_level FROM incidents WHERE incident_id = ?",
              [incident_id])
    if not inc:
        raise KeyError(incident_id)
    dataset_id, host, first_ts, last_ts, max_level = inc[0]
    meta = load_catalog().get(dataset_id)
    rules = run(con, """
        SELECT a.level, a.rule_title, count(*), any_value(a.techniques)
        FROM incident_alerts ia JOIN alerts a USING (alert_id)
        WHERE ia.incident_id = ? GROUP BY 1, 2 ORDER BY max(a.level_score) DESC, 3 DESC""", [incident_id])
    # One row per alerted event, most severe first, then time.
    events = run(con, f"""
        SELECT e.event_uid, e.ts, e.event_type, e."user", e.process_image, e.command_line, e.parent_image,
               coalesce(e.target_image, e.target_object, e.target_filename, e.task_name, e.service_name,
                        left(e.script_text, 300)) AS extra,
               max(a.level) AS best_level
        FROM incident_alerts ia JOIN alerts a USING (alert_id) JOIN events e ON e.event_uid = ia.event_uid
        WHERE ia.incident_id = ?
        GROUP BY ALL ORDER BY max(a.level_score) DESC, e.ts LIMIT {int(max_events)}""", [incident_id])
    try:
        network = run(con, """
            SELECT direction, peer, log_type, detail, sum(sessions) FROM incident_network
            WHERE incident_id = ? AND log_type <> 'conn' GROUP BY ALL ORDER BY min(first_ts) LIMIT 12""",
                      [incident_id])
    except Exception:  # tg net not run yet
        network = []
    return IncidentView(
        incident_id=incident_id, dataset_id=dataset_id,
        dataset_title=meta.title if meta else "?", dataset_techniques=meta.techniques if meta else [],
        dataset_description=meta.description if meta else "",
        host=host, first_ts=str(first_ts), last_ts=str(last_ts), max_level=max_level,
        rules=rules, events=events, network=network,
    )


# ---------------------------------------------------------------- deterministic suggestion

def _technique_overlap(rule_techs: list[str], dataset_techs: list[str]) -> list[str]:
    """Dataset techniques that some rule in the incident also points at (parent/sub match)."""
    hits = []
    for d in dataset_techs:
        base = d.split(".")[0]
        if any(r == d or r.split(".")[0] == base for r in rule_techs):
            hits.append(d)
    return hits


def suggest(view: IncidentView) -> dict:
    """A starting point for the human, with the reason spelled out. Deliberately simple."""
    rule_techs = sorted({t for r in view.rules for t in (r[3] or [])})
    overlap = _technique_overlap(rule_techs, view.dataset_techniques)
    high = [r for r in view.rules if r[0] in ("high", "critical")]
    reasons = []
    if overlap:
        verdict = "malicious"
        reasons.append(f"rules point at the dataset's technique(s) {overlap}")
    elif high:
        verdict = "malicious"
        reasons.append(f"{len(high)} high/critical rule(s) fired, but not for the dataset's technique "
                       "(often attacker tooling such as a C2 stager)")
    else:
        verdict = "unsure"
        reasons.append("only medium/low rules and no link to the dataset's technique: may be environment noise")
    return {
        "verdict": verdict,
        "techniques": overlap,
        "key_events": [e[0] for e in view.events if e[8] in ("high", "critical")][:4]
                      or [e[0] for e in view.events[:2]],
        "severity": view.max_level if verdict == "malicious" else "low",
        "reason": "; ".join(reasons),
    }


# ---------------------------------------------------------------- rendering

def _clip(s, n):
    if s is None:
        return "-"
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[: n - 1] + "…"


def render(view: IncidentView, label: Label | None = None, suggestion: dict | None = None) -> str:
    out = []
    w = out.append
    w("=" * 100)
    w(f"INCIDENT  {view.incident_id}")
    w(f"host {view.host}   {view.first_ts} → {view.last_ts}   max rule level: {view.max_level}")
    w(f"dataset   {view.dataset_title}   OTRF techniques: {', '.join(view.dataset_techniques) or '-'}")
    if view.dataset_description:
        w(textwrap.fill(_clip(view.dataset_description, 400), 100, initial_indent="          ",
                        subsequent_indent="          "))
    w("")
    w("RULES (level, title, alerts, rule techniques)")
    for level, title, n, techs in view.rules:
        w(f"  {level:<13} {_clip(title, 60):<60} {n:>4}  {','.join(techs or [])}")
    w("")
    w(f"EVENTS (most severe first, up to {len(view.events)})")
    for uid, ts, etype, user, image, cmd, parent, extra, lvl in view.events:
        w(f"  [{uid}] {str(ts)[11:23]} {etype}  user={_clip(user, 30)}  ({lvl})")
        w(f"      image:  {_clip(image, 90)}")
        if parent:
            w(f"      parent: {_clip(parent, 90)}")
        if cmd:
            w(f"      cmd:    {_clip(cmd, 180)}")
        if extra:
            w(f"      target: {_clip(extra, 180)}")
    if view.network:
        w("")
        w("NETWORK (Zeek)")
        for direction, peer, log_type, detail, sessions in view.network:
            w(f"  {direction:<8} {peer:<14} {log_type:<12} {_clip(detail, 60)}  x{sessions}")
    if suggestion:
        w("")
        w(f"SUGGESTION (rules-based, not a label): {suggestion['verdict']}, techniques "
          f"{suggestion['techniques'] or '-'}, severity {suggestion['severity']}")
        w(f"  why: {suggestion['reason']}")
    if label:
        w("")
        w(f"CURRENT LABEL: {label.verdict}  {label.techniques}  severity={label.severity}  "
          f"key={label.key_events}  notes={label.notes!r}")
    return "\n".join(out)
