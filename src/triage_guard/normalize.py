"""Map raw Windows events (Sysmon, Security, PowerShell) onto one small, flat schema.

Every event gets a stable `event_uid` ("<dataset_id>:<line_no>"). Later the LLM must
cite these ids as evidence, and the verifier checks each citation against this table.

`ATTACKER_CONTROLLED` lists the fields an attacker can write arbitrary text into
(command lines, file names, user names...). These are the injection surface for week 5.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from statistics import median
from typing import Any

SCHEMA: dict[str, str] = {
    "event_uid": "VARCHAR",
    "dataset_id": "VARCHAR",
    "ts": "TIMESTAMP",
    "host": "VARCHAR",
    "channel": "VARCHAR",
    "event_id": "INTEGER",
    "event_type": "VARCHAR",
    "user": "VARCHAR",
    "target_user": "VARCHAR",
    "logon_type": "VARCHAR",
    "process_image": "VARCHAR",
    "process_id": "VARCHAR",
    "command_line": "VARCHAR",
    "parent_image": "VARCHAR",
    "parent_command_line": "VARCHAR",
    "target_image": "VARCHAR",
    "granted_access": "VARCHAR",
    "target_filename": "VARCHAR",
    "target_object": "VARCHAR",
    "task_name": "VARCHAR",
    "service_name": "VARCHAR",
    "script_text": "VARCHAR",
    "src_ip": "VARCHAR",
    "src_port": "VARCHAR",
    "dst_ip": "VARCHAR",
    "dst_port": "VARCHAR",
    "raw": "VARCHAR",
}

ATTACKER_CONTROLLED = (
    "user", "target_user", "process_image", "command_line", "parent_command_line",
    "target_filename", "target_object", "task_name", "service_name", "script_text",
)

SYSMON = "microsoft-windows-sysmon/operational"
EVENT_TYPES: dict[tuple[str, int], str] = {
    (SYSMON, 1): "process_create",
    (SYSMON, 3): "network_connect",
    (SYSMON, 5): "process_terminate",
    (SYSMON, 7): "image_load",
    (SYSMON, 8): "create_remote_thread",
    (SYSMON, 10): "process_access",
    (SYSMON, 11): "file_create",
    (SYSMON, 12): "registry_key_event",
    (SYSMON, 13): "registry_value_set",
    (SYSMON, 14): "registry_rename",
    (SYSMON, 17): "pipe_create",
    (SYSMON, 18): "pipe_connect",
    (SYSMON, 22): "dns_query",
    ("security", 4624): "logon_success",
    ("security", 4625): "logon_failure",
    ("security", 4634): "logoff",
    ("security", 4648): "explicit_credential_logon",
    ("security", 4656): "object_handle_request",
    ("security", 4663): "object_access",
    ("security", 4672): "special_privileges_logon",
    ("security", 4688): "process_create",
    ("security", 4697): "service_install",
    ("security", 4698): "scheduled_task_create",
    ("security", 4702): "scheduled_task_update",
    ("security", 5140): "network_share_access",
    ("security", 5145): "network_share_object_check",
    ("security", 5156): "wfp_connection_allowed",
    ("security", 5158): "wfp_bind_allowed",
    ("system", 7045): "service_install",
    ("microsoft-windows-powershell/operational", 4103): "powershell_module",
    ("microsoft-windows-powershell/operational", 4104): "powershell_scriptblock",
    ("windows powershell", 400): "powershell_engine_start",
    ("windows powershell", 800): "powershell_pipeline",
}


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    return None if s in ("", "-") else s


def _first(raw: dict, *keys: str) -> str | None:
    for k in keys:
        v = _clean(raw.get(k))
        if v is not None:
            return v
    return None


def _account(raw: dict, user_key: str, domain_key: str) -> str | None:
    user = _clean(raw.get(user_key))
    if user is None:
        return None
    domain = _clean(raw.get(domain_key))
    return f"{domain}\\{user}" if domain else user


def _short_host(name: str | None) -> str | None:
    """'WORKSTATION5.theshire.local' and 'workstation5' are the same machine."""
    return name.split(".", 1)[0].lower() if name else None


def parse_ts(raw: dict) -> str | None:
    """Prefer Sysmon's UtcTime (when it happened), fall back to @timestamp (when collected)."""
    utc = _clean(raw.get("UtcTime"))
    if utc:
        try:
            return datetime.strptime(utc, "%Y-%m-%d %H:%M:%S.%f").isoformat()
        except ValueError:
            pass
    at = _clean(raw.get("@timestamp"))
    if at:
        dt = datetime.fromisoformat(at.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).replace(tzinfo=None).isoformat()
    return None


def _parse_plain(ts: str | None) -> datetime | None:
    if not ts:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            pass
    return None


def timecreated_offset(raws: list[dict]) -> timedelta | None:
    """Some OTRF events only carry `TimeCreated`, which is local time on a 12-hour clock
    *without* AM/PM (e.g. UtcTime 23:50:09 <-> TimeCreated 07:50:09). Learn the offset per
    dataset from events that have both fields, rounded to whole hours. None if no pair exists.
    """
    hours = []
    for raw in raws:
        utc, local = _parse_plain(raw.get("UtcTime")), _parse_plain(raw.get("TimeCreated"))
        if utc and local:
            hours.append(round((utc - local).total_seconds() / 3600))
    return timedelta(hours=median(hours)) if hours else None


def fix_timecreated(value: str | None, offset: timedelta | None) -> str | None:
    local = _parse_plain(value)
    if local is None or offset is None:
        return None
    return (local + offset).isoformat()


def normalize(raw: dict, dataset_id: str, line_no: int) -> dict[str, Any]:
    channel = (_clean(raw.get("Channel")) or "").lower()
    try:
        event_id = int(raw.get("EventID"))
    except (TypeError, ValueError):
        event_id = None

    return {
        "event_uid": f"{dataset_id}:{line_no}",
        "dataset_id": dataset_id,
        "ts": parse_ts(raw),
        "host": _short_host(_first(raw, "Hostname", "Computer")),
        "channel": channel or None,
        "event_id": event_id,
        "event_type": EVENT_TYPES.get((channel, event_id), "other") if event_id else "other",
        "user": _first(raw, "User") or _account(raw, "SubjectUserName", "SubjectDomainName"),
        "target_user": _account(raw, "TargetUserName", "TargetDomainName"),
        "logon_type": _first(raw, "LogonType"),
        "process_image": _first(raw, "Image", "NewProcessName", "ProcessName", "SourceImage", "Application"),
        "process_id": _first(raw, "ProcessId", "NewProcessId", "SourceProcessId"),
        "command_line": _first(raw, "CommandLine"),
        "parent_image": _first(raw, "ParentImage", "ParentProcessName"),
        "parent_command_line": _first(raw, "ParentCommandLine"),
        "target_image": _first(raw, "TargetImage"),
        "granted_access": _first(raw, "GrantedAccess"),
        "target_filename": _first(raw, "TargetFilename", "RelativeTargetName"),
        "target_object": _first(raw, "TargetObject", "ObjectName"),
        "task_name": _first(raw, "TaskName"),
        "service_name": _first(raw, "ServiceName"),
        "script_text": _first(raw, "ScriptBlockText", "Payload"),
        "src_ip": _first(raw, "SourceIp", "SourceAddress", "IpAddress"),
        "src_port": _first(raw, "SourcePort", "IpPort"),
        "dst_ip": _first(raw, "DestinationIp", "DestAddress"),
        "dst_port": _first(raw, "DestinationPort", "DestPort"),
        "raw": json.dumps(raw, ensure_ascii=False),
    }
