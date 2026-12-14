"""Group alerts into incidents.

v1 rule (deliberately simple, explainable): alerts of level low+ on the same host are one
incident while consecutive alerts are at most GAP apart. Informational alerts stay in the
alerts table but never open an incident.

Cross-host links (e.g. PsExec from workstation5 to workstation6) come later from network data.
"""

from __future__ import annotations

from .store import run

GAP_MINUTES = 30
MIN_LEVEL_SCORE = 2  # low


def build_incidents(con, gap_minutes: int = GAP_MINUTES, min_level: int = MIN_LEVEL_SCORE) -> int:
    run(con, "DROP TABLE IF EXISTS incident_alerts")
    run(con, "DROP TABLE IF EXISTS incidents")
    run(
        con,
        f"""
        CREATE TABLE incident_alerts AS
        WITH a AS (
            SELECT *, lag(ts) OVER (PARTITION BY dataset_id, host ORDER BY ts, alert_id) AS prev_ts
            FROM alerts WHERE level_score >= {int(min_level)}
        ),
        s AS (
            SELECT *, sum(CASE WHEN prev_ts IS NULL OR ts - prev_ts > INTERVAL {int(gap_minutes)} MINUTE
                               THEN 1 ELSE 0 END)
                      OVER (PARTITION BY dataset_id, host ORDER BY ts, alert_id ROWS UNBOUNDED PRECEDING) AS seg
            FROM a
        )
        SELECT dataset_id || '/' || coalesce(host, 'unknown') || '/' || seg AS incident_id,
               alert_id, rule_id, event_uid
        FROM s
        """,
    )
    run(
        con,
        """
        CREATE TABLE incidents AS
        SELECT ia.incident_id,
               any_value(a.dataset_id)                         AS dataset_id,
               any_value(a.host)                               AS host,
               min(a.ts)                                       AS first_ts,
               max(a.ts)                                       AS last_ts,
               count(*)                                        AS alert_count,
               count(DISTINCT a.rule_id)                       AS rule_count,
               count(DISTINCT a.event_uid)                     AS event_count,
               max(a.level_score)                              AS max_level_score,
               arg_max(a.level, a.level_score)                 AS max_level,
               list_sort(list_distinct(flatten(list(a.techniques)))) AS rule_techniques,
               list_sort(list_distinct(list(a."user") FILTER (WHERE a."user" IS NOT NULL))) AS users,
               list_sort(list_distinct(list(a.rule_title)))   AS rule_titles
        FROM incident_alerts ia JOIN alerts a USING (alert_id)
        GROUP BY ia.incident_id
        """,
    )
    return run(con, "SELECT count(*) FROM incidents")[0][0]
