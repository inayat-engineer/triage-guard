from triage_guard import labels as L
from triage_guard.store import connect, run


def _incident(con, inc, uids):
    for i, u in enumerate(uids):
        run(con, "INSERT INTO incident_alerts VALUES (?, ?, ?, ?)", [inc, f"a{i}{u}", "r", u])


def _con(tmp_path):
    con = connect(tmp_path / "t.duckdb")
    run(con, "CREATE TABLE incident_alerts (incident_id VARCHAR, alert_id VARCHAR, rule_id VARCHAR, event_uid VARCHAR)")
    return con


def test_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "LABELS_FILE", tmp_path / "labels" / "incidents.yaml")
    lbl = L.Label(incident_id="D/ws6/1", fingerprint="abc", verdict="malicious",
                  techniques=["T1569.002"], key_events=["D:1"], severity="high", notes="psexec")
    L.save_labels({lbl.incident_id: lbl})
    got = L.load_labels()
    assert got == {"D/ws6/1": lbl}


def test_fingerprint_changes_when_events_change(tmp_path):
    con = _con(tmp_path)
    _incident(con, "I", ["D:1", "D:2"])
    before = L.fingerprint(con, "I")
    _incident(con, "I", ["D:3"])
    assert L.fingerprint(con, "I") != before


def test_fingerprint_ignores_order_and_duplicates(tmp_path):
    a, b = _con(tmp_path / "a"), _con(tmp_path / "b")
    _incident(a, "I", ["D:2", "D:1", "D:1"])
    _incident(b, "I", ["D:1", "D:2"])
    assert L.fingerprint(a, "I") == L.fingerprint(b, "I")


def _view(rules, dataset_techs):
    return L.IncidentView("I", "D", "t", dataset_techs, "", "ws", "", "", "high", rules,
                          [("D:1", None, "process_create", None, None, None, None, None, "high")], [])


def test_suggestion_matches_parent_technique():
    s = L.suggest(_view([("medium", "r", 1, ["T1021.002"])], ["T1021"]))
    assert s["verdict"] == "malicious" and s["techniques"] == ["T1021"]


def test_suggestion_unsure_for_unrelated_medium_noise():
    s = L.suggest(_view([("medium", "Alternate PowerShell Hosts", 274, ["T1059.001"])], ["T1047"]))
    assert s["verdict"] == "unsure" and s["techniques"] == []


def test_spotcheck_parsing():
    import pytest

    from triage_guard.label_cli import parse_spotcheck

    got = parse_spotcheck("Faisla: malicious\n## 1. D/ws5/1\ntext\nFaisla: Benign\n## 2. D/ws6/1\nFaisla:\n")
    assert got == {"D/ws5/1": "benign", "D/ws6/1": None}
    with pytest.raises(ValueError):
        parse_spotcheck("## 1. D/ws5/1\nFaisla: haan\n")
