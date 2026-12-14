"""Command line: tg sync | list | ingest | stats | rules | detect | correlate | net"""

from __future__ import annotations

import argparse
import time

from . import catalog, correlate, detect, fetch, label_cli, store, zeek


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
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
