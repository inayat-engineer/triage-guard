import json
from pathlib import Path

from triage_guard import zeek
from triage_guard.store import connect, run


def test_sensor_from_filename():
    assert zeek.sensor_from_filename(
        Path("empire_psexec_dcerpc_tcp_svcctl_WORKSTATION5_2020-09-20121608.cap")) == "workstation5"
    assert zeek.sensor_from_filename(Path("random.cap")) is None


def test_parse_logs_reads_dce_rpc_detail(tmp_path):
    rec = {"ts": 1600618618.5, "uid": "C1", "id.orig_h": "10.0.0.5", "id.orig_p": 50000,
           "id.resp_h": "10.0.0.6", "id.resp_p": 135, "endpoint": "svcctl", "operation": "CreateServiceA"}
    (tmp_path / "dce_rpc.log").write_text(json.dumps(rec) + "\n")
    rows = zeek.parse_logs("D", "ws5", tmp_path)
    assert len(rows) == 1
    assert rows[0]["detail"] == "svcctl CreateServiceA"
    assert rows[0]["ts"] == "2020-09-20T16:16:58.500000"


def _event(con, uid, host, event_type, src, dst, raw):
    run(con, 'INSERT INTO events (event_uid, dataset_id, host, event_type, src_ip, dst_ip, raw) '
             'VALUES (?, ?, ?, ?, ?, ?, ?)', [uid, "D", host, event_type, src, dst, json.dumps(raw)])


def test_host_ips_respect_direction_and_skip_broadcast(tmp_path):
    con = connect(tmp_path / "t.duckdb")
    # DC sees an INBOUND connection from the workstation: src_ip is the workstation, not the DC.
    for i in range(3):
        _event(con, f"a{i}", "dc", "wfp_connection_allowed", "10.0.0.5", "10.0.0.1", {"Direction": "%%14592"})
    _event(con, "b", "ws5", "wfp_connection_allowed", "10.0.0.5", "10.0.0.1", {"Direction": "%%14593"})
    _event(con, "c", "ws6", "network_connect", "10.0.0.5", "10.0.0.6", {"Initiated": "false"})
    _event(con, "d", "ws6", "wfp_connection_allowed", "10.0.0.255", "10.0.0.9", {"Direction": "%%14593"})
    zeek.build_host_ips(con)
    got = dict(run(con, "SELECT ip, host FROM host_ips ORDER BY ip"))
    assert got == {"10.0.0.1": "dc", "10.0.0.5": "ws5", "10.0.0.6": "ws6"}
