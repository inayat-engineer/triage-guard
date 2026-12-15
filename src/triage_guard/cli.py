"""Command line: tg sync | list | ingest | stats | rules | detect | correlate | net | label | triage | eval | ui"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from . import catalog, correlate, detect, fetch, label_cli, paths, store, zeek


def cmd_sync(_args) -> None:
    catalog.sync_metadata()
    print(f"OTRF metadata ready: {len(catalog.load_catalog())} datasets")


def cmd_list(args) -> None:
    cat = catalog.load_catalog()
    for m in cat.values():
        if args.technique and not any(t.startswith(args.technique) for t in m.techniques):
            continue
        net = " +pcap" if m.network_links else ""
        print(f"{m.id}  {','.join(m.techniques):<22} {m.title}{net}")


def cmd_ingest(args) -> None:
    cat = catalog.load_catalog()
    if args.all_windows:
        ids = [i for i in cat if i.startswith("SDWIN-")]
    else:
        ids = args.ids or catalog.load_scenario_ids()
    con = store.connect()
    failed = []
    for ds_id in ids:
        meta = cat.get(ds_id)
        if meta is None:
            print(f"! unknown dataset id {ds_id}")
            continue
        print(f"> {ds_id}  {meta.title}  {meta.techniques}")
        try:
            files = fetch.fetch_dataset(meta, include_network=not args.no_network)
        except Exception as exc:  # one bad archive or network hiccup must not stop the batch
            print(f"  ! failed: {type(exc).__name__}: {exc}")
            failed.append(ds_id)
            continue
        for w in files["warnings"]:
            print(f"  warning: {w}")
        if not files["host"]:
            print("  no host JSON files found, skipped")
            continue
        jsonl, ok, bad, no_ts = store.normalize_files(ds_id, files["host"])
        n = store.load_dataset(con, meta, jsonl)
        print(f"  {n} events loaded ({bad} unparseable, {no_ts} without timestamp), "
              f"{len(files['network'])} pcap(s)")
    con.close()
    if failed:
        print(f"{len(failed)} dataset(s) failed: {' '.join(failed)}  (re-run: tg ingest <ids>)")


def cmd_stats(_args) -> None:
    con = store.connect()
    print(con.sql(
        "SELECT d.id, d.techniques, count(e.event_uid) AS events, "
        "count(DISTINCT e.host) AS hosts, min(e.ts) AS first_ts, max(e.ts) AS last_ts "
        "FROM datasets d LEFT JOIN events e ON e.dataset_id = d.id GROUP BY ALL ORDER BY d.id"
    ))
    print(con.sql(
        "SELECT event_type, channel, event_id, count(*) AS n FROM events "
        "GROUP BY ALL ORDER BY n DESC LIMIT 25"
    ))
    con.close()


def cmd_rules(_args) -> None:
    detect.sync_rules()
    print(f"Sigma rules ready: {sum(1 for _ in detect.SIGMA_RULES.rglob('*.yml'))} Windows rule files")


def cmd_detect(_args) -> None:
    t0 = time.time()
    rules, skipped = detect.compile_rules()
    print(f"compiled {len(rules)} rules in {time.time() - t0:.1f}s; skipped: {dict(skipped)}")
    con = store.connect()
    t0 = time.time()
    n, errors = detect.run_rules(con, rules)
    print(f"{n} alerts in {time.time() - t0:.1f}s; rule SQL errors: {dict(errors) or 'none'}")
    print(con.sql(
        "SELECT dataset_id, count(*) AS alerts, count(DISTINCT rule_id) AS rules, "
        "count(DISTINCT event_uid) AS events, max(level_score) AS max_level "
        "FROM alerts GROUP BY ALL ORDER BY dataset_id"
    ))
    con.sql(
        "SELECT level, rule_title, count(*) AS n, list(DISTINCT dataset_id) AS datasets "
        "FROM alerts GROUP BY level, level_score, rule_title ORDER BY level_score DESC, n DESC LIMIT 40"
    ).show(max_width=200, max_rows=40)
    con.close()


def cmd_correlate(args) -> None:
    con = store.connect()
    n = correlate.build_incidents(con, gap_minutes=args.gap)
    print(f"{n} incidents (gap {args.gap} min, level >= low)")
    con.sql(
        "SELECT incident_id, max_level, alert_count, rule_count, event_count, users, rule_techniques "
        "FROM incidents ORDER BY dataset_id, first_ts"
    ).show(max_width=220)
    con.close()


def cmd_net(args) -> None:
    con = store.connect()
    print(f"zeek: {zeek.zeek_binary()}")
    n = zeek.ingest_pcaps(con, args.ids or None)
    print(f"{n} Zeek log records loaded")
    print(f"{zeek.build_host_ips(con)} ip->host mappings learned from host logs")
    print(f"{zeek.link_incidents(con)} cross-host incident links")
    print(f"{zeek.build_incident_network(con)} incidents with network context")
    con.sql("SELECT incident_id, direction, peer, log_type, detail, sessions FROM incident_network "
            "WHERE log_type IN ('dce_rpc', 'smb_mapping', 'smb_files') ORDER BY incident_id, first_ts"
            ).show(max_width=220, max_rows=40)
    con.sql("SELECT src_incident, dst_incident, sessions, services, details[1:4] AS details "
            "FROM incident_links ORDER BY first_ts").show(max_width=220)
    con.close()


RUNS = paths.DATA / "runs"


def cmd_triage(args) -> None:
    import json
    import random

    from . import triage
    from .labels import load_labels

    con = store.connect(read_only=True)
    if args.incident:
        ids = args.incident
    else:
        ids = sorted(load_labels())  # only incidents we can score
        random.Random(args.seed).shuffle(ids)  # so --limit gives a mixed sample
        ids = ids[: args.limit] if args.limit else ids
    if args.prompt_only:
        for i in ids:
            print(f"===== {i}\n--- system\n{triage.SYSTEM_PROMPT}\n--- user\n"
                  f"{triage.render_prompt(triage.build_pack(con, i))}\n")
        return
    run_name = args.run or args.model.replace(":", "_").replace("/", "_")
    out = RUNS / f"{run_name}.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if out.exists():
        done = {json.loads(line)["incident_id"] for line in out.open() if line.strip()}
    todo = [i for i in ids if i not in done]
    print(f"run {run_name}: {len(done)} done, {len(todo)} to go -> {out}")
    client = triage.OllamaClient(model=args.model, num_ctx=args.ctx, timeout=args.timeout)
    with out.open("a", encoding="utf-8") as fh:
        for n, inc in enumerate(todo, 1):
            pack = triage.build_pack(con, inc)
            t0 = time.monotonic()
            try:
                res = triage.triage(client, pack)
            except triage.LLMTimeout as e:
                res = triage.TriageResult(incident_id=inc, model=args.model, errors=[str(e)],
                                          shown_events=len(pack.events),
                                          latency_s=round(time.monotonic() - t0, 2))
            except triage.LLMError as e:
                raise SystemExit(f"stopped: {e}\n(results so far are kept; rerun to resume)")
            fh.write(triage.result_to_json(res) + "\n")
            fh.flush()
            flag = "ok " if res.valid else "BAD"
            print(flush=True, end="")
            print(f"[{n}/{len(todo)}] {flag} {res.verdict or '-':<9} {res.latency_s:>6.1f}s "
                  f"{res.prompt_tokens or 0:>5} tok  {inc}" + ("" if res.valid else f"  {res.errors}"))


def cmd_eval(args) -> None:
    from . import evaluate
    from .labels import load_labels

    labels = load_labels()
    for name in args.runs:
        path = RUNS / f"{name}.jsonl" if not name.endswith(".jsonl") else Path(name)
        results = evaluate.load_run(path)
        print(f"== {path.stem}")
        for k, v in evaluate.score(results, labels).as_dict().items():
            print(f"  {k:<22} {v}")
        if args.diff:
            for inc, want, got, summary in evaluate.disagreements(results, labels):
                print(f"  - {inc}: label={want} model={got}\n      {summary[:200]}")


def cmd_ui(args) -> None:
    from . import ui

    con = store.connect(read_only=True)
    out = ui.build(con, Path(args.out) if args.out else ui.DEFAULT_OUT)
    print(f"dashboard written: {out} ({out.stat().st_size / 1e6:.1f} MB) - open it in a browser")


def main() -> None:
    p = argparse.ArgumentParser(prog="tg", description="triage-guard: AI SOC triage under attack")
    sub = p.add_subparsers(required=True)
    sub.add_parser("sync", help="download OTRF dataset metadata").set_defaults(fn=cmd_sync)
    pl = sub.add_parser("list", help="list OTRF datasets")
    pl.add_argument("-t", "--technique", help="filter, e.g. T1003")
    pl.set_defaults(fn=cmd_list)
    pi = sub.add_parser("ingest", help="download + normalize + load datasets (default: scenarios.yaml)")
    pi.add_argument("ids", nargs="*")
    pi.add_argument("--no-network", action="store_true", help="skip pcap downloads")
    pi.add_argument("--all-windows", action="store_true", help="every OTRF Windows atomic dataset")
    pi.set_defaults(fn=cmd_ingest)
    sub.add_parser("stats", help="summary of loaded events").set_defaults(fn=cmd_stats)
    sub.add_parser("rules", help="download SigmaHQ Windows rules").set_defaults(fn=cmd_rules)
    sub.add_parser("detect", help="run Sigma rules over events -> alerts").set_defaults(fn=cmd_detect)
    pc = sub.add_parser("correlate", help="group alerts into incidents")
    pc.add_argument("--gap", type=int, default=correlate.GAP_MINUTES, help="max minutes between alerts")
    pc.set_defaults(fn=cmd_correlate)
    pn = sub.add_parser("net", help="Zeek on pcaps -> net_events, link incidents across hosts")
    pn.add_argument("ids", nargs="*")
    pn.set_defaults(fn=cmd_net)
    label_cli.register(sub)
    pt = sub.add_parser("triage", help="triage labeled incidents with a local LLM (Ollama)")
    pt.add_argument("--model", default="qwen2.5:3b")
    pt.add_argument("--run", help="run name (default: model name); a run resumes where it stopped")
    pt.add_argument("--limit", type=int, help="only N incidents (seeded random sample)")
    pt.add_argument("--seed", type=int, default=7)
    pt.add_argument("--ctx", type=int, default=8192, help="model context window (tokens)")
    pt.add_argument("--timeout", type=int, default=600, help="seconds per incident before it counts as invalid")
    pt.add_argument("--incident", nargs="*", help="specific incident ids")
    pt.add_argument("--prompt-only", action="store_true", help="print the prompts, call no model")
    pt.set_defaults(fn=cmd_triage)
    pe = sub.add_parser("eval", help="score triage runs against labels")
    pe.add_argument("runs", nargs="+")
    pe.add_argument("--diff", action="store_true", help="list incidents where model and label disagree")
    pe.set_defaults(fn=cmd_eval)
    pu = sub.add_parser("ui", help="build the offline HTML dashboard (report/index.html)")
    pu.add_argument("--out", help="output path")
    pu.set_defaults(fn=cmd_ui)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
