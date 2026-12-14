"""A small pySigma backend that turns Sigma rules into DuckDB WHERE clauses over the `events` table.

Design choices:
- Sigma string matching is case-insensitive, so every string compare uses ILIKE ... ESCAPE '\\'.
- Common Sigma fields map onto normalized columns (so Sysmon 1 and Security 4688 both match
  `Image`); any other field falls back to the original event JSON in `raw`.
- Logsource (category/service) becomes a filter on event_type/channel. Rules whose logsource
  we don't collect are skipped, not guessed.
"""

from __future__ import annotations

import re
from typing import ClassVar

from sigma.conditions import ConditionAND, ConditionNOT, ConditionOR
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.state import ConversionState
from sigma.rule import SigmaRule
from sigma.types import SigmaCompareExpression, SigmaString

# Sigma field name -> normalized column (see normalize.SCHEMA)
FIELD_MAP: dict[str, str] = {
    "Image": "process_image",
    "NewProcessName": "process_image",
    "SourceImage": "process_image",
    "CommandLine": "command_line",
    "ParentImage": "parent_image",
    "ParentProcessName": "parent_image",
    "ParentCommandLine": "parent_command_line",
    "User": "user",
    "TargetImage": "target_image",
    "GrantedAccess": "granted_access",
    "TargetFilename": "target_filename",
    "TargetObject": "target_object",
    "TaskName": "task_name",
    "ServiceName": "service_name",
    "ScriptBlockText": "script_text",
    "LogonType": "logon_type",
    "SourceIp": "src_ip",
    "DestinationIp": "dst_ip",
    "SourcePort": "src_port",
    "DestinationPort": "dst_port",
    "EventID": "event_id",
    "Computer": "host",
}

NUMERIC_COLUMNS = {"event_id"}

SYSMON = "microsoft-windows-sysmon/operational"

# Sigma logsource -> SQL filter over normalized columns. Missing = not collected -> rule skipped.
CATEGORY_FILTERS: dict[str, str] = {
    "process_creation": "event_type = 'process_create'",
    "process_access": "event_type = 'process_access'",
    "process_termination": "event_type = 'process_terminate'",
    "image_load": "event_type = 'image_load'",
    "create_remote_thread": "event_type = 'create_remote_thread'",
    "file_event": "event_type = 'file_create'",
    "network_connection": "event_type = 'network_connect'",
    "dns_query": "event_type = 'dns_query'",
    "pipe_created": "event_type IN ('pipe_create', 'pipe_connect')",
    "registry_event": "event_type IN ('registry_key_event', 'registry_value_set', 'registry_rename')",
    "registry_add": "event_type = 'registry_key_event'",
    "registry_delete": "event_type = 'registry_key_event'",
    "registry_set": "event_type = 'registry_value_set'",
    "ps_script": "event_type = 'powershell_scriptblock'",
    "ps_module": "event_type = 'powershell_module'",
    "ps_classic_start": "event_type = 'powershell_engine_start'",
}
SERVICE_FILTERS: dict[str, str] = {
    "security": "channel = 'security'",
    "system": "channel = 'system'",
    "sysmon": f"channel = '{SYSMON}'",
    "powershell": "channel = 'microsoft-windows-powershell/operational'",
    "powershell-classic": "channel = 'windows powershell'",
}


def logsource_filter(rule: SigmaRule) -> str | None:
    ls = rule.logsource
    if (ls.product or "").lower() != "windows":
        return None
    if ls.category:
        return CATEGORY_FILTERS.get(ls.category.lower())
    if ls.service:
        return SERVICE_FILTERS.get(ls.service.lower())
    return None


def raw_column(field_name: str) -> str:
    return '"raw__' + field_name + '"'


def raw_extract(field_name: str) -> str:
    return f"json_extract_string(raw, {sql_quote('$.' + chr(34) + field_name + chr(34))}) AS {raw_column(field_name)}"


def rule_sql(select: str, logsource: str, where: str, raw_fields) -> str:
    """SELECT <select> for events matching the rule. Raw JSON fields are extracted once per row,
    and only for events that pass the cheap logsource filter."""
    extra = "".join(", " + raw_extract(f) for f in sorted(raw_fields))
    return f"SELECT {select} FROM (SELECT *{extra} FROM events WHERE {logsource}) AS ev WHERE {where}"


def sql_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


class DuckDBBackend(TextQueryBackend):
    name: ClassVar[str] = "DuckDB backend for triage-guard"
    formats: ClassVar[dict[str, str]] = {"default": "DuckDB WHERE clause"}
    requires_pipeline: ClassVar[bool] = False

    precedence: ClassVar = (ConditionNOT, ConditionAND, ConditionOR)
    group_expression: ClassVar[str] = "({expr})"
    token_separator: str = " "
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = " = "

    # LIKE wildcards. Literal % and _ in values must be escaped with '\'.
    wildcard_multi: ClassVar[str] = "%"
    wildcard_single: ClassVar[str] = "_"
    escape_char: ClassVar[str] = "\\"
    add_escaped: ClassVar[str] = "%_\\"
    str_quote: ClassVar[str] = ""  # quoting done in convert_value_str (SQL doubles single quotes)

    # Every leaf is wrapped in coalesce(..., false): a missing field must count as "no match".
    # Without it, SQL's NULL logic makes `NOT (user ILIKE ...)` drop events that have no user,
    # silently turning Sigma filters into false negatives.
    eq_expression: ClassVar[str] = "coalesce({field} ILIKE {value} ESCAPE '\\', false)"

    re_expression: ClassVar[str] = "coalesce(regexp_matches({field}, {regex}), false)"
    re_escape_char: ClassVar[str] = ""
    re_escape: ClassVar[tuple] = ()
    re_flag_prefix: bool = True

    compare_op_expression: ClassVar[str] = "coalesce(TRY_CAST({field} AS DOUBLE) {operator} {value}, false)"
    compare_operators: ClassVar[dict] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }

    field_null_expression: ClassVar[str] = "{field} IS NULL"
    field_exists_expression: ClassVar[str] = "{field} IS NOT NULL"
    field_not_exists_expression: ClassVar[str] = "{field} IS NULL"

    unbound_value_str_expression: ClassVar[str] = "coalesce(raw ILIKE {value} ESCAPE '\\', false)"
    unbound_value_num_expression: ClassVar[str] = "raw ILIKE '%' || {value} || '%'"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.raw_fields: set[str] = set()  # fields this rule reads from raw JSON (reset per rule)

    def escape_and_quote_field(self, field_name: str) -> str:
        if field_name in FIELD_MAP:
            return FIELD_MAP[field_name]
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", field_name):
            raise ValueError(f"unsupported field name {field_name!r}")
        # Not inlined as json_extract_string(raw, ...): a rule with hundreds of values on one field
        # would parse the same (large) JSON hundreds of times per row and exhaust memory. The field
        # is extracted once per row in a subquery instead (see rule_sql).
        self.raw_fields.add(field_name)
        return raw_column(field_name)

    def convert_value_str(self, s: SigmaString, state: ConversionState) -> str:
        converted = s.convert(
            self.escape_char, self.wildcard_multi, self.wildcard_single, self.add_escaped, self.filter_chars
        )
        return sql_quote(converted)

    def convert_value_re(self, r, state: ConversionState) -> str:  # noqa: ANN001
        # No regex-level escaping needed; prepend (?i)/(?m)/(?s) flags (RE2 understands them),
        # then SQL-quote the whole pattern.
        return sql_quote(r.escape((), "", False, True))

    def convert_condition_field_eq_val_num(self, cond, state: ConversionState) -> str:  # noqa: ANN001
        field = self.escape_and_quote_field(cond.field)
        if field in NUMERIC_COLUMNS:
            return f"coalesce({field} = {cond.value}, false)"
        return f"coalesce({field} = {sql_quote(str(cond.value))}, false)"
