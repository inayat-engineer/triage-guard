import io
import tarfile
import zipfile

import pytest

from triage_guard.fetch import safe_extract
from triage_guard.normalize import calibrate_offsets, fallback_ts, normalize

SYSMON_1 = {
    "@timestamp": "2020-09-21T07:15:45.860Z",
    "UtcTime": "2020-09-21 07:15:45.693",
    "Channel": "Microsoft-Windows-Sysmon/Operational",
    "EventID": 1,
    "Hostname": "WORKSTATION5.theshire.local",
    "User": "THESHIRE\\pgustavo",
    "Image": "C:\\Windows\\System32\\schtasks.exe",
    "CommandLine": "schtasks.exe /Create /TN MordorSchtask",
    "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
}

SECURITY_4688 = {
    "@timestamp": "2020-09-21T07:15:46.933Z",
    "Channel": "security",  # OTRF mixes "Security" and "security"
    "EventID": "4688",
    "Hostname": "WORKSTATION5.theshire.local",
    "SubjectUserName": "pgustavo",
    "SubjectDomainName": "THESHIRE",
    "TargetUserName": "-",
    "NewProcessName": "C:\\Windows\\System32\\schtasks.exe",
}


def test_sysmon_process_create():
    e = normalize(SYSMON_1, "SDWIN-X", 7)
    assert e["event_uid"] == "SDWIN-X:7"
    assert e["event_type"] == "process_create"
    assert e["ts"] == "2020-09-21T07:15:45.693000"
    assert e["host"] == "workstation5"
    assert e["user"] == "THESHIRE\\pgustavo"
    assert e["process_image"].endswith("schtasks.exe")


def test_security_4688_lowercase_channel_and_dash_values():
    e = normalize(SECURITY_4688, "SDWIN-X", 1)
    assert e["event_type"] == "process_create"
    assert e["event_id"] == 4688
    assert e["user"] == "THESHIRE\\pgustavo"
    assert e["target_user"] is None  # "-" means empty
    assert e["ts"] is None  # no UtcTime: filled per dataset after calibration
    assert fallback_ts(SECURITY_4688, {"@timestamp": None, "TimeCreated": None}) == "2020-09-21T07:15:46.933000"


def test_unknown_event_is_kept_as_other():
    e = normalize({"Channel": "Foo", "EventID": 1}, "D", 1)
    assert e["event_type"] == "other"


def test_zip_slip_is_blocked(tmp_path):
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../../escaped.txt", "pwned")
    with pytest.raises(ValueError, match="unsafe path"):
        safe_extract(archive, tmp_path / "out")
    assert not (tmp_path.parent / "escaped.txt").exists()


def test_tar_traversal_is_blocked(tmp_path):
    archive = tmp_path / "evil.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        data = b"pwned"
        info = tarfile.TarInfo("../escaped.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(ValueError, match="unsafe path"):
        safe_extract(archive, tmp_path / "out")


def test_normal_zip_extracts(tmp_path):
    archive = tmp_path / "ok.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("data.json", "{}")
    files = safe_extract(archive, tmp_path / "out")
    assert [f.name for f in files] == ["data.json"]


def test_timecreated_offset_learned_from_paired_events():
    raws = [
        {"UtcTime": "2020-10-18 23:50:09.088", "TimeCreated": "2020-10-18 07:50:09.089"},
        {"UtcTime": "2020-10-18 23:50:10.000", "TimeCreated": "2020-10-18 07:50:10.001"},
        {"TimeCreated": "2020-10-18 07:50:06.220"},  # Security event, no UtcTime
    ]
    off = calibrate_offsets(raws)
    assert off["TimeCreated"].total_seconds() == 16 * 3600
    assert fallback_ts(raws[2], off) == "2020-10-18T23:50:06.220000"


def test_fake_utc_timestamp_is_corrected():
    # @timestamp says 11:28Z but it is really 23:28 local (UTC-4) on a 12-hour clock.
    raws = [
        {"UtcTime": "2020-10-22 03:28:09.370", "@timestamp": "2020-10-21T11:28:09.371Z"},
        {"@timestamp": "2020-10-21T11:28:11.220Z"},  # Security 4688, no UtcTime
    ]
    off = calibrate_offsets(raws)
    assert off["@timestamp"].total_seconds() == 16 * 3600
    assert fallback_ts(raws[1], off) == "2020-10-22T03:28:11.220000"


def test_correct_timestamp_gets_zero_offset():
    raws = [
        {"UtcTime": "2020-09-21 07:15:45.693", "@timestamp": "2020-09-21T07:15:45.860Z"},
        {"@timestamp": "2020-09-21T07:15:46.933Z"},
    ]
    off = calibrate_offsets(raws)
    assert off["@timestamp"].total_seconds() == 0
    assert fallback_ts(raws[1], off) == "2020-09-21T07:15:46.933000"


def test_timecreated_without_calibration_stays_missing():
    raws = [{"TimeCreated": "2020-10-18 07:50:06"}]
    assert fallback_ts(raws[0], calibrate_offsets(raws)) is None
