"""tg label show | review | stats"""

from __future__ import annotations

import re
from collections import Counter

from . import labels as L
from . import store

TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def _incident_ids(con, dataset: str | None) -> list[str]:
    sql = "SELECT incident_id FROM incidents"
    params = []
    if dataset:
        sql += " WHERE dataset_id = ?"
        params = [dataset]
    return [r[0] for r in store.run(con, sql + " ORDER BY dataset_id, first_ts", params)]


def cmd_show(args) -> None:
    con = store.connect(read_only=True)
    labels = L.load_labels()
    view = L.incident_view(con, args.incident_id, max_events=args.events)
    print(L.render(view, labels.get(args.incident_id), L.suggest(view)))


def _ask(prompt: str, default: str = "") -> str:
    shown = f" [{default}]" if default else ""
    ans = input(f"{prompt}{shown}: ").strip()
    return ans or default


def _ask_list(prompt: str, default: list[str], valid) -> list[str]:
    while True:
        raw = _ask(prompt + " (comma separated, '-' for none)", ",".join(default))
        items = [] if raw.strip() == "-" else [x.strip() for x in raw.split(",") if x.strip()]
        bad = [x for x in items if not valid(x)]
        if not bad:
            return items
        print(f"  not valid: {bad}")


def cmd_review(args) -> None:
    con = store.connect(read_only=True)
    labels = L.load_labels()
    ids = _incident_ids(con, args.dataset)
    todo = [i for i in ids if args.relabel or i not in labels]
    print(f"{len(ids)} incidents, {len(ids) - len(todo)} already labeled, {len(todo)} to go. "
          "Answers are saved after every incident; Ctrl+C or 'q' stops safely.\n")
    done = 0
    try:
        done = _review_loop(con, labels, todo, args)
    except (KeyboardInterrupt, EOFError):
        print("\nstopped; everything answered so far is saved.")
    print(f"{len(labels)} total in {L.LABELS_FILE}")


def _review_loop(con, labels, todo, args) -> int:
    done = 0
    for inc in todo:
        view = L.incident_view(con, inc, max_events=args.events)
        sug = L.suggest(view)
        print(L.render(view, labels.get(inc), sug))
        prev = labels.get(inc)
        start = {"verdict": prev.verdict, "techniques": prev.techniques, "key_events": prev.key_events,
                 "severity": prev.severity} if prev else sug
        print()
        choice = _ask("verdict: [m]alicious [b]enign [u]nsure, [s]kip, [q]uit", start["verdict"][0])
        if choice.startswith("q"):
            break
        if choice.startswith("s"):
            continue
        verdict = {"m": "malicious", "b": "benign", "u": "unsure"}.get(choice[:1])
        if not verdict:
            print("  unknown answer, skipped")
            continue
        incident_uids = {r[0] for r in store.run(
            con, "SELECT DISTINCT event_uid FROM incident_alerts WHERE incident_id = ?", [inc])}
        techniques = _ask_list("techniques seen in THESE events", start["techniques"] if verdict == "malicious" else [],
                               lambda t: bool(TECH_RE.match(t)))
        key_events = _ask_list("key evidence event_uids", start["key_events"], lambda u: u in incident_uids)
        severity = ""
        while severity not in L.SEVERITIES:
            severity = _ask("severity " + "/".join(L.SEVERITIES),
                            start["severity"] if verdict == "malicious" else "low")
        notes = _ask("notes (why?)", prev.notes if prev else "")
        labels[inc] = L.Label(incident_id=inc, fingerprint=L.fingerprint(con, inc), verdict=verdict,
                              techniques=techniques, key_events=key_events, severity=severity, notes=notes)
        L.save_labels(labels)
        done += 1
        print(f"  saved ({len(labels)} labeled)\n")
    print(f"labeled {done} this session")
    return done


def cmd_set(args) -> None:
    """Save one label without prompts (the human's decision, passed as arguments)."""
    con = store.connect(read_only=True)
    inc = args.incident_id
    incident_uids = {r[0] for r in store.run(
        con, "SELECT DISTINCT event_uid FROM incident_alerts WHERE incident_id = ?", [inc])}
    if not incident_uids:
        raise SystemExit(f"unknown incident: {inc}")
    verdict = {"m": "malicious", "b": "benign", "u": "unsure"}.get(args.verdict[:1].lower())
    techniques = [t.strip() for t in args.techniques.split(",") if t.strip() and t.strip() != "-"]
    key_events = [k.strip() for k in args.key.split(",") if k.strip()]
    key_events = [k if ":" in k else f"{inc.split('/')[0]}:{k}" for k in key_events]  # allow bare numbers
    errors = []
    if not verdict:
        errors.append("verdict must be m / b / u")
    errors += [f"bad technique {t}" for t in techniques if not TECH_RE.match(t)]
    errors += [f"event {k} is not in this incident" for k in key_events if k not in incident_uids]
    if args.severity not in L.SEVERITIES:
        errors.append(f"severity must be one of {L.SEVERITIES}")
    if not args.notes.strip():
        errors.append("notes must say why")
    if errors:
        raise SystemExit("not saved:\n  " + "\n  ".join(errors))
    labels = L.load_labels()
    labels[inc] = L.Label(incident_id=inc, fingerprint=L.fingerprint(con, inc), verdict=verdict,
                          techniques=techniques, key_events=key_events, severity=args.severity,
                          notes=args.notes.strip())
    L.save_labels(labels)
    print(f"saved {inc}: {verdict} {techniques} {args.severity}  ({len(labels)} labeled)")


def cmd_stats(_args) -> None:
    con = store.connect(read_only=True)
    labels = L.load_labels()
    ids = set(_incident_ids(con, None))
    stale = [k for k, v in labels.items() if k in ids and v.fingerprint != L.fingerprint(con, k)]
    orphan = [k for k in labels if k not in ids]
    print(f"incidents: {len(ids)}   labeled: {len(set(labels) & ids)}   left: {len(ids - set(labels))}")
    print(f"verdicts: {dict(Counter(v.verdict for v in labels.values()))}")
    print(f"severity: {dict(Counter(v.severity for v in labels.values()))}")
    if stale:
        print(f"STALE (incident's events changed since labeling): {stale}")
    if orphan:
        print(f"ORPHAN (incident no longer exists): {orphan}")


SPOTCHECK_FILE = L.LABELS_FILE.parent / "spotcheck.md"


def parse_spotcheck(text: str) -> dict[str, str | None]:
    """incident id -> the human's verdict, or None if not filled in. Headings: `## 3. <incident id>`."""
    out: dict[str, str | None] = {}
    current = None
    for line in text.splitlines():
        if m := re.match(r"##\s+\d+\.\s+(\S+)", line):
            current = m.group(1)
            out[current] = None
        elif current and (m := re.match(r"Faisla:\s*(\S+)", line)):
            v = m.group(1).strip("`*. ").lower()
            if v not in L.VERDICTS:
                raise ValueError(f"{current}: {v!r} is not one of {', '.join(L.VERDICTS)}")
            out[current] = v
    return out


def cmd_spotcheck(args) -> None:
    """Compare a human's blind verdicts with the labels. Nothing is revealed until all are filled in."""
    answers, labels = parse_spotcheck(SPOTCHECK_FILE.read_text(encoding="utf-8")), L.load_labels()
    left = [k for k, v in answers.items() if v is None]
    if left:
        print(f"{len(answers) - len(left)}/{len(answers)} filled in. Still empty: {', '.join(left)}")
        return
    same = [k for k, v in answers.items() if labels[k].verdict == v]
    print(f"agreement: {len(same)}/{len(answers)} ({len(same) / len(answers):.0%})")
    for k, v in answers.items():
        if k not in same:
            print(f"  {k}: you={v} label={labels[k].verdict}\n      {labels[k].notes}")


def register(sub) -> None:
    pl = sub.add_parser("label", help="ground truth: show / review / stats")
    lsub = pl.add_subparsers(required=True)
    ps = lsub.add_parser("show", help="print one incident with evidence and suggestion")
    ps.add_argument("incident_id")
    ps.add_argument("--events", type=int, default=12)
    ps.set_defaults(fn=cmd_show)
    pr = lsub.add_parser("review", help="label incidents interactively")
    pr.add_argument("--dataset", help="only this OTRF dataset id")
    pr.add_argument("--relabel", action="store_true", help="also revisit labeled incidents")
    pr.add_argument("--events", type=int, default=12)
    pr.set_defaults(fn=cmd_review)
    lsub.add_parser("stats", help="labeling progress").set_defaults(fn=cmd_stats)
    lsub.add_parser("spotcheck", help="agreement between labels/spotcheck.md and the labels"
                    ).set_defaults(fn=cmd_spotcheck)
    pset = lsub.add_parser("set", help="save one label without prompts")
    pset.add_argument("incident_id")
    pset.add_argument("--verdict", required=True, help="m / b / u")
    pset.add_argument("--techniques", default="", help="comma separated, e.g. T1059.001,T1033")
    pset.add_argument("--key", default="", help="key event_uids (or just their numbers), comma separated")
    pset.add_argument("--severity", required=True)
    pset.add_argument("--notes", required=True)
    pset.set_defaults(fn=cmd_set)
