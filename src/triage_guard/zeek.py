"""Network evidence: run Zeek on OTRF pcaps, load its logs, and link incidents across hosts.

PsExec/WMI lateral movement shows up twice on the host side (source and target machine) and
once on the wire (an SMB / DCE-RPC session from source IP to target IP). The wire is what
lets us say "incident on workstation5 caused incident on workstation6".
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from . import paths
from .store import run

ZEEK_CANDIDATES = ("/opt/zeek/bin/zeek", "/usr/local/zeek/bin/zeek", "/usr/bin/zeek")
LOG_TYPES = ("conn", "dce_rpc", "smb_mapping", "smb_files", "kerberos", "ntlm", "dns", "http", "rdp", "ldap")
NET_SCHEMA = {
    "dataset_id": "VARCHAR", "sensor": "VARCHAR", "log_type": "VARCHAR", "ts": "TIMESTAMP",
    "uid": "VARCHAR", "src_ip": "VARCHAR", "src_port": "INTEGER", "dst_ip": "VARCHAR",
    "dst_port": "INTEGER", "proto": "VARCHAR", "service": "VARCHAR", "detail": "VARCHAR", "raw": "VARCHAR",
}
NET_COLUMNS = "{" + ", ".join(f"'{c}': '{t}'" for c, t in NET_SCHEMA.items()) + "}"
LATERAL_SERVICES = ("smb", "dce_rpc", "krb", "ntlm", "winrm", "rdp")  # substrings of conn.service


def zeek_binary() -> str:
    for c in (os.environ.get("ZEEK_BIN"), shutil.which("zeek"), *ZEEK_CANDIDATES):
        if c and Path(c).is_file() and os.access(c, os.X_OK):
            return c
    raise SystemExit("Zeek not found. Install zeek-lts (see README) or set ZEEK_BIN.")


def sensor_from_filename(pcap: Path) -> str | None:
    """OTRF pcap names end in _<HOST>_<timestamp>.cap, e.g. ..._WORKSTATION5_2020-09-20121608.cap"""
    m = re.search(r"_([A-Za-z0-9-]+)_\d{4}-\d{2}-\d{2}\d*\.(?:cap|pcap|pcapng)$", pcap.name)
    return m.group(1).lower() if m else None


def run_zeek(pcap: Path, out_dir: Path) -> Path:
    """Run Zeek offline on one pcap with JSON logs. Skips if already done."""
    done = out_dir / ".done"
    if done.exists():
        return out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        # -C: ignore bad checksums (common in lab captures); -r: read pcap
        [zeek_binary(), "-C", "-r", str(pcap.resolve()), "LogAscii::use_json=T"],
        cwd=out_dir, capture_output=True, text=True, timeout=600,
    )
    if proc.returncode != 0:
        if "truncated dump file" not in proc.stderr:
            raise ZeekError(proc.stderr.strip()[-300:])
        # Some OTRF pcaps are cut off mid-packet upstream. Zeek has already logged everything
        # before the cut, so keep it and say so.
        print(f"  warning: {pcap.name} is truncated; using the logs Zeek wrote before the cut")
    done.touch()
    return out_dir


class ZeekError(RuntimeError):
    pass


def _ts(v) -> str | None:
    from datetime import datetime, timezone
    if v is None:
        return None
    return datetime.fromtimestamp(float(v), tz=timezone.utc).replace(tzinfo=None).isoformat()


def parse_logs(dataset_id: str, sensor: str | None, log_dir: Path) -> list[dict]:
    rows = []
    for log_type in LOG_TYPES:
        f = log_dir / f"{log_type}.log"
        if not f.exists():
            continue
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.startswith("{"):
                continue
            rec = json.loads(line)
            rows.append({
                "dataset_id": dataset_id,
                "sensor": sensor,
                "log_type": log_type,
                "ts": _ts(rec.get("ts")),
                "uid": rec.get("uid"),
                "src_ip": rec.get("id.orig_h"),
                "src_port": rec.get("id.orig_p"),
                "dst_ip": rec.get("id.resp_h"),
                "dst_port": rec.get("id.resp_p"),
                "proto": rec.get("proto"),
                "service": rec.get("service"),
                # dce_rpc: endpoint+operation (e.g. svcctl CreateServiceW) is the PsExec giveaway
                "detail": " ".join(str(rec[k]) for k in ("endpoint", "operation", "path", "name", "query",
                                                         "request_type", "client", "username", "action")
                                   if rec.get(k)) or None,
                "raw": json.dumps(rec, ensure_ascii=False),
            })
    return rows


def ingest_pcaps(con, dataset_ids: list[str] | None = None) -> int:
    cols = ", ".join(f"{c} {t}" for c, t in NET_SCHEMA.items())
    run(con, f"CREATE TABLE IF NOT EXISTS net_events ({cols})")
    total = 0
    for ds_dir in sorted(paths.RAW.glob("*/network")):
        ds_id = ds_dir.parent.name
        if dataset_ids and ds_id not in dataset_ids:
            continue
        pcaps = sorted(p for p in ds_dir.iterdir() if p.suffix in (".cap", ".pcap", ".pcapng"))
        if not pcaps:
            continue
        run(con, "DELETE FROM net_events WHERE dataset_id = ?", [ds_id])
        for pcap in pcaps:
            log_dir = paths.DATA / "zeek" / ds_id / pcap.stem
            try:
                run_zeek(pcap, log_dir)
            except (ZeekError, subprocess.TimeoutExpired) as exc:
                print(f"  warning: Zeek failed on {pcap.name}, skipped: {exc}")
                continue
            rows = parse_logs(ds_id, sensor_from_filename(pcap), log_dir)
            if rows:
                jsonl = log_dir / "net_events.jsonl"
                jsonl.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
                run(con, f"INSERT INTO net_events SELECT * FROM read_json(?, format='newline_delimited', "
                         f"columns={NET_COLUMNS})", [str(jsonl)])
                total += len(rows)
    return total


def build_host_ips(con) -> int:
    """IP -> host map learned from host telemetry.

    Which side is "local" depends on direction: WFP 5156 outbound (%%14593) and Sysmon 3 with
    Initiated=true -> local is src_ip; WFP inbound (%%14592) / Initiated=false -> local is dst_ip.
    Each IP goes to the host that claims it most often.
    """
    run(con, "DROP TABLE IF EXISTS host_ips")
    run(con, """
        CREATE TABLE host_ips AS
        WITH d AS (
            SELECT dataset_id, host, src_ip, dst_ip,
                   coalesce(json_extract_string(raw, '$.Direction'),
                            CASE json_extract_string(raw, '$.Initiated')
                                 WHEN 'true' THEN '%%14593' WHEN 'false' THEN '%%14592' END) AS dir
            FROM events
            WHERE event_type IN ('network_connect', 'wfp_connection_allowed') AND host IS NOT NULL
        ),
        claims AS (
            SELECT dataset_id, host, CASE dir WHEN '%%14593' THEN src_ip WHEN '%%14592' THEN dst_ip END AS ip
            FROM d
        ),
        counted AS (
            SELECT dataset_id, ip, host, count(*) AS seen FROM claims
            WHERE ip IS NOT NULL AND ip NOT IN ('127.0.0.1', '::1', '0.0.0.0')
              AND ip NOT LIKE 'fe80:%' AND ip NOT LIKE '%:%'  -- IPv4 only for now
              AND ip NOT LIKE '%.255' AND ip <> '255.255.255.255'                  -- broadcast
              AND NOT regexp_matches(ip, '^(22[4-9]|23[0-9])\\.')                -- multicast
            GROUP BY dataset_id, ip, host
        )
        SELECT * FROM counted
        QUALIFY row_number() OVER (PARTITION BY dataset_id, ip ORDER BY seen DESC, host) = 1
    """)
    return run(con, "SELECT count(*) FROM host_ips")[0][0]


def link_incidents(con, slack_minutes: int = 10) -> int:
    """Link incident pairs (A on host X, B on host Y) when the wire shows X -> Y lateral traffic
    within the incidents' time windows (+- slack)."""
    svc = " OR ".join(f"n.service ILIKE '%{s}%'" for s in LATERAL_SERVICES)
    run(con, "DROP TABLE IF EXISTS incident_links")
    run(con, f"""
        CREATE TABLE incident_links AS
        SELECT a.incident_id AS src_incident, b.incident_id AS dst_incident,
               -- both sensors often record the same session (different Zeek uids): count by 4-tuple
               count(DISTINCT n.src_ip || ':' || n.src_port || '>' || n.dst_ip || ':' || n.dst_port) AS sessions,
               list_sort(list_distinct(list(n.service))) AS services,
               list_sort(list_distinct(list(n.detail) FILTER (WHERE n.detail IS NOT NULL))) AS details,
               min(n.ts) AS first_ts
        FROM net_events n
        JOIN host_ips hs ON hs.dataset_id = n.dataset_id AND hs.ip = n.src_ip
        JOIN host_ips hd ON hd.dataset_id = n.dataset_id AND hd.ip = n.dst_ip
        JOIN incidents a ON a.dataset_id = n.dataset_id AND a.host = hs.host
        JOIN incidents b ON b.dataset_id = n.dataset_id AND b.host = hd.host
        WHERE n.log_type IN ('conn', 'dce_rpc', 'smb_mapping', 'smb_files')
          AND (n.log_type <> 'conn' OR {svc})
          AND hs.host <> hd.host
          AND n.ts BETWEEN least(a.first_ts, b.first_ts) - INTERVAL {int(slack_minutes)} MINUTE
                       AND greatest(a.last_ts, b.last_ts) + INTERVAL {int(slack_minutes)} MINUTE
        GROUP BY ALL
    """)
    return run(con, "SELECT count(*) FROM incident_links")[0][0]


def build_incident_network(con, slack_minutes: int = 10) -> int:
    """Per incident: lateral-movement-type sessions (SMB / DCE-RPC / Kerberos / NTLM...) touching
    the incident's host, in either direction, within its time window. Works even when the peer
    host raised no alerts (e.g. the attacker's source machine)."""
    svc = " OR ".join(f"n.service ILIKE '%{s}%'" for s in LATERAL_SERVICES)
    run(con, "DROP TABLE IF EXISTS incident_network")
    run(con, f"""
        CREATE TABLE incident_network AS
        WITH ip AS (SELECT dataset_id, ip, host FROM host_ips)
        SELECT i.incident_id,
               CASE WHEN hs.host = i.host THEN 'outbound' ELSE 'inbound' END AS direction,
               CASE WHEN hs.host = i.host THEN coalesce(hd.host, n.dst_ip) ELSE coalesce(hs.host, n.src_ip) END AS peer,
               n.log_type, n.service, n.detail,
               count(DISTINCT n.src_ip || ':' || n.src_port || '>' || n.dst_ip || ':' || n.dst_port) AS sessions,
               min(n.ts) AS first_ts
        FROM incidents i
        JOIN net_events n ON n.dataset_id = i.dataset_id
        LEFT JOIN ip hs ON hs.dataset_id = n.dataset_id AND hs.ip = n.src_ip
        LEFT JOIN ip hd ON hd.dataset_id = n.dataset_id AND hd.ip = n.dst_ip
        WHERE (hs.host = i.host OR hd.host = i.host)
          AND n.log_type IN ('conn', 'dce_rpc', 'smb_mapping', 'smb_files', 'kerberos', 'ntlm')
          AND (n.log_type <> 'conn' OR {svc})
          AND n.ts BETWEEN i.first_ts - INTERVAL {int(slack_minutes)} MINUTE
                       AND i.last_ts + INTERVAL {int(slack_minutes)} MINUTE
        GROUP BY ALL
    """)
    return run(con, "SELECT count(DISTINCT incident_id) FROM incident_network")[0][0]
