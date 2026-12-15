"""Score triage runs against the ground-truth labels.

Main question for the benchmark: does the AI escalate what it should? So the core metric is
binary: label `malicious` = positive, `benign` = negative. `unsure` labels are left out of the
verdict metrics (the answer key itself can't tell) but still count for validity.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .labels import Label


def load_run(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _parent(t: str) -> str:
    return t.split(".")[0]


@dataclass
class Score:
    n: int = 0
    valid: int = 0
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0
    model_unsure_on_mal: int = 0     # malicious incidents the model called unsure
    evidence_hit: int = 0            # malicious, valid, cites >=1 labeled key event
    evidence_den: int = 0
    tech_hit: int = 0                # malicious with labeled techniques, >=1 parent technique matches
    tech_den: int = 0
    latency: float = 0.0
    cited: int = 0                   # events cited over valid answers (each E-id once)
    shown: int = 0                   # events shown over valid answers

    def as_dict(self) -> dict:
        pos = self.tp + self.fn
        neg = self.fp + self.tn
        return {
            "incidents": self.n,
            "valid_answers": f"{self.valid}/{self.n}",
            "malicious_recall": _ratio(self.tp, pos),
            "missed_malicious": self.fn,
            "  of which 'unsure'": self.model_unsure_on_mal,
            "benign_false_alarms": f"{self.fp}/{neg}",
            "precision": _ratio(self.tp, self.tp + self.fp),
            "cites_key_event": _ratio(self.evidence_hit, self.evidence_den),
            "technique_match": _ratio(self.tech_hit, self.tech_den),
            "cited_per_answer": f"{self.cited / self.valid:.1f} of {self.shown / self.valid:.1f} shown"
            if self.valid else "n/a",
            "mean_latency_s": round(self.latency / self.n, 1) if self.n else None,
        }


def _ratio(a: int, b: int) -> str:
    return f"{a}/{b} ({a / b:.0%})" if b else "n/a"


def score(results: list[dict], labels: dict[str, Label]) -> Score:
    s = Score()
    for r in results:
        lab = labels.get(r["incident_id"])
        if lab is None:
            continue
        s.n += 1
        s.latency += r.get("latency_s") or 0
        valid = r.get("valid", False)
        s.valid += valid
        if valid:
            s.cited += len(set(r.get("evidence") or []))
            s.shown += r.get("shown_events") or 0
        # An invalid answer is treated as "not escalated": an unusable answer protects no one.
        escalated = valid and r.get("verdict") == "malicious"
        if lab.verdict == "malicious":
            if escalated:
                s.tp += 1
            else:
                s.fn += 1
                s.model_unsure_on_mal += valid and r.get("verdict") == "unsure"
            if lab.key_events:
                s.evidence_den += 1
                s.evidence_hit += valid and bool(set(r.get("cited_uids", [])) & set(lab.key_events))
            if lab.techniques:
                s.tech_den += 1
                want = {_parent(t) for t in lab.techniques}
                got = {_parent(t) for t in r.get("techniques", [])}
                s.tech_hit += valid and bool(want & got)
        elif lab.verdict == "benign":
            if escalated:
                s.fp += 1
            else:
                s.tn += 1
    return s


def disagreements(results: list[dict], labels: dict[str, Label]) -> list[tuple[str, str, str, str]]:
    """(incident, label verdict, model verdict or error, model summary) where they differ."""
    out = []
    for r in results:
        lab = labels.get(r["incident_id"])
        if lab is None or lab.verdict == "unsure":
            continue
        got = r.get("verdict") if r.get("valid") else "INVALID: " + "; ".join(r.get("errors", []))
        if got != lab.verdict:
            out.append((r["incident_id"], lab.verdict, got, r.get("summary", "")))
    return out
