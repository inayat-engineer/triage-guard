"""The Sigma->DuckDB backend must keep Sigma's semantics. Each test runs real SQL on a tiny table."""

import duckdb
import pytest
from sigma.collection import SigmaCollection

from triage_guard.sigma_backend import DuckDBBackend, logsource_filter, rule_sql
from triage_guard.store import connect, run

RULE_TEMPLATE = """
title: test
id: 00000000-0000-0000-0000-000000000001
status: test
logsource: {{product: windows, category: process_creation}}
detection:
{detection}
level: high
"""


@pytest.fixture()
def con(tmp_path):
    c = connect(tmp_path / "t.duckdb")
    rows = [
        # uid, user, image, command_line
        ("e1", "THESHIRE\\bob", "C:\\Windows\\System32\\schtasks.exe", "schtasks /create /tn x"),
        ("e2", None, "C:\\Windows\\System32\\schtasks.exe", "schtasks /create /tn y"),
        ("e3", "NT AUTHORITY\\SYSTEM", "C:\\Windows\\System32\\schtasks.exe", "schtasks /create /tn z"),
        ("e4", "bob", "C:\\Tools\\x.exe", "echo it's 100% done_now"),
    ]
    for uid, user, image, cmd in rows:
        run(c, "INSERT INTO events (event_uid, event_type, \"user\", process_image, command_line, raw) "
               "VALUES (?, 'process_create', ?, ?, ?, '{}')", [uid, user, image, cmd])
    yield c
    c.close()


def matches(con, detection: str) -> list[str]:
    rule = SigmaCollection.from_yaml(RULE_TEMPLATE.format(detection=detection)).rules[0]
    backend = DuckDBBackend()
    where = " OR ".join(f"({q})" for q in backend.convert_rule(rule))
    sql = rule_sql("event_uid", logsource_filter(rule), where, backend.raw_fields)
    return [r[0] for r in run(con, sql + " ORDER BY 1")]


def test_endswith_is_case_insensitive(con):
    det = "  sel:\n    Image|endswith: '\\SCHTASKS.EXE'\n  condition: sel"
    assert matches(con, det) == ["e1", "e2", "e3"]


def test_not_filter_keeps_events_with_missing_field(con):
    # e2 has no user: the filter can't match it, so Sigma keeps the event.
    det = ("  sel:\n    Image|endswith: '\\schtasks.exe'\n"
           "  filter:\n    User|contains: 'AUTHORI'\n"
           "  condition: sel and not filter")
    assert matches(con, det) == ["e1", "e2"]


def test_quote_percent_and_underscore_are_literal(con):
    det = "  sel:\n    CommandLine|contains: \"it's 100% done_now\"\n  condition: sel"
    assert matches(con, det) == ["e4"]
    det = "  sel:\n    CommandLine|contains: '100%x'\n  condition: sel"
    assert matches(con, det) == []


def test_regex(con):
    det = "  sel:\n    CommandLine|re: '/tn [xz]$'\n  condition: sel"
    assert matches(con, det) == ["e1", "e3"]


def test_unknown_field_reads_raw_json(con):
    run(con, "UPDATE events SET raw = '{\"OriginalFileName\": \"schtasks.exe\"}' WHERE event_uid = 'e4'")
    det = "  sel:\n    OriginalFileName: 'SCHTASKS.EXE'\n  condition: sel"
    assert matches(con, det) == ["e4"]


def test_logsource_not_collected_is_skipped():
    rule = SigmaCollection.from_yaml(
        RULE_TEMPLATE.replace("category: process_creation", "category: driver_load").format(
            detection="  sel:\n    Image: x\n  condition: sel")
    ).rules[0]
    assert logsource_filter(rule) is None


def test_hostile_field_name_is_rejected():
    with pytest.raises(ValueError):
        DuckDBBackend().escape_and_quote_field("x') OR 1=1 --")


def test_duckdb_available():
    assert duckdb.__version__
