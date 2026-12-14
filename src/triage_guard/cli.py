"""Command line: tg sync | list | ingest | stats"""

from __future__ import annotations

import argparse

from . import catalog, fetch, store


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
    ids = args.ids or catalog.load_scenario_ids()
    con = store.connect()
    for ds_id in ids:
        meta = cat.get(ds_id)
        if meta is None:
            print(f"! unknown dataset id {ds_id}")
            continue
        print(f"> {ds_id}  {meta.title}  {meta.techniques}")
        files = fetch.fetch_dataset(meta, include_network=not args.no_network)
        if not files["host"]:
            print("  no host JSON files found, skipped")
            continue
        jsonl, ok, bad = store.normalize_files(ds_id, files["host"])
        n = store.load_dataset(con, meta, jsonl)
        print(f"  {n} events loaded ({bad} unparseable lines), {len(files['network'])} pcap(s)")
    con.close()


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
    pi.set_defaults(fn=cmd_ingest)
    sub.add_parser("stats", help="summary of loaded events").set_defaults(fn=cmd_stats)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
