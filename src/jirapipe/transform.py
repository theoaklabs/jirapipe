"""Normalize Jira Cloud v3 issues, changelogs, sprints, worklogs, custom fields, and JSM SLAs."""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any

CUSTOMFIELD_COL_RE = re.compile(r"\Acustomfield_[0-9]+\Z")
_STRICT_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
CORE_TRACKED_FIELDS = ("status", "priority", "assignee", "issuetype")
_FREE_TEXT_HISTORY_FIELDS = frozenset({"description", "summary", "comment"})
_PII_HISTORY_FIELDS = frozenset({"assignee", "reporter", "creator"})
_MAX_SAFE_INT_FOR_FLOAT64 = 1 << 53


def _strip_nul(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, str):
        return val.replace("\x00", "")
    return val


def _sanitize_json_value(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int)):
        return val
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, str):
        return val.replace("\x00", "")
    if isinstance(val, dict):
        return {str(k).replace("\x00", ""): _sanitize_json_value(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_sanitize_json_value(item) for item in val]
    return str(val).replace("\x00", "")


def _safe_json_dumps(val: Any, **kwargs: Any) -> str:
    return json.dumps(_sanitize_json_value(val), allow_nan=False, **kwargs)


def _hash_pii(val: str | None, salt: str) -> str | None:
    if val is None or val == "":
        return val
    digest = hashlib.sha256(f"{salt}:{val}".encode("utf-8")).hexdigest()[:16]
    return f"pii_{digest}"


def parse_jira_timestamp(raw: Any) -> datetime | None:
    """Parse ISO-8601 Jira timestamps (including -0500 / +0000 / Z) into UTC datetime."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def extract_adf_text(node: Any, _max_depth: int = 64) -> str | None:
    """Flatten Atlassian Document Format (ADF) or plain text into clean readable text."""
    if node is None:
        return None
    if isinstance(node, str):
        return node.replace("\x00", "")
    if not isinstance(node, dict):
        return str(node).replace("\x00", "")

    parts: list[str] = []

    def walk(cur: Any, depth: int) -> None:
        if depth > _max_depth:
            return
        if isinstance(cur, dict):
            ntype = cur.get("type")
            attrs = cur.get("attrs") if isinstance(cur.get("attrs"), dict) else {}
            if ntype == "text" and "text" in cur:
                parts.append(str(cur["text"]).replace("\x00", ""))
            elif ntype == "hardBreak":
                parts.append("\n")
            elif ntype == "mention":
                mention_txt = attrs.get("text")
                if mention_txt:
                    parts.append(str(mention_txt).replace("\x00", ""))
            elif ntype == "inlineCard":
                card_url = attrs.get("url")
                if card_url:
                    parts.append(str(card_url).replace("\x00", ""))
            elif ntype == "status":
                status_txt = attrs.get("text")
                if status_txt:
                    parts.append(str(status_txt).replace("\x00", ""))
            elif ntype == "emoji":
                emoji_txt = attrs.get("text") or attrs.get("shortName")
                if emoji_txt:
                    parts.append(str(emoji_txt).replace("\x00", ""))
            elif ntype == "date":
                ts = attrs.get("timestamp")
                if ts is not None:
                    try:
                        ms = int(ts)
                        dt = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
                        parts.append(dt.date().isoformat())
                    except (TypeError, ValueError, OSError, OverflowError):
                        parts.append(str(ts).replace("\x00", ""))
            for child in cur.get("content") or []:
                walk(child, depth + 1)
            if ntype in {"paragraph", "heading", "listItem"}:
                parts.append("\n")
        elif isinstance(cur, list):
            for item in cur:
                walk(item, depth + 1)

    walk(node, 0)
    text = "".join(parts).replace("\x00", "").strip()
    return text or None


def find_sprint_field_id(fields_meta: list[dict[str, Any]]) -> str:
    """Find the active Jira Software sprint custom field id from /rest/api/3/field metadata."""
    for meta in fields_meta:
        schema = meta.get("schema") or {}
        if schema.get("custom") == "com.pyxis.greenhopper.jira:gh-sprint":
            fid = str(meta.get("id") or "")
            if fid:
                return fid
    return "customfield_10020"


def extract_custom_fields_catalog(
    fields_meta: list[dict[str, Any]],
    synced_at: datetime,
) -> list[dict[str, Any]]:
    """Build normalized rows for the `custom_fields` catalog table."""
    rows: list[dict[str, Any]] = []
    for meta in fields_meta:
        field_id = str(meta.get("id") or "")
        if not field_id:
            continue
        is_custom = bool(meta.get("custom")) or field_id.startswith("customfield_")
        if not is_custom:
            continue
        schema = meta.get("schema") or {}
        rows.append(
            {
                "field_id": _strip_nul(field_id),
                "name": _strip_nul(str(meta.get("name") or field_id)),
                "schema_type": _strip_nul(str(schema.get("type") or "string")),
                "schema_custom": _strip_nul(str(schema.get("custom") or "") or None),
                "is_array": schema.get("type") == "array",
                "synced_at": synced_at,
            }
        )
    return rows


def normalize_customfield_value(value: Any) -> Any:
    """Normalize arbitrary Jira customfield_* values into scalar primitives or JSON strings."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        if value.get("type") == "doc" and "content" in value:
            return extract_adf_text(value)
        if (
            "value" in value
            and value["value"] is not None
            and not isinstance(value["value"], (dict, list))
            and isinstance(value.get("child"), dict)
            and value["child"].get("value") is not None
            and not isinstance(value["child"]["value"], (dict, list))
        ):
            return _strip_nul(f"{value['value']} - {value['child']['value']}")
        for key in ("value", "name", "displayName", "key", "id"):
            if key in value and value[key] is not None and not isinstance(value[key], (dict, list)):
                return _strip_nul(str(value[key]))
        return _safe_json_dumps(value, separators=(",", ":"), sort_keys=True)
    if isinstance(value, list):
        if not value:
            return None
        normalized_items = [normalize_customfield_value(item) for item in value]
        return _safe_json_dumps(normalized_items, separators=(",", ":"))
    return _strip_nul(str(value))


def infer_sql_type(schema_type: str | None, value: Any = None) -> str:
    """Infer deterministic Postgres/SQL column type from Jira /rest/api/3/field schema metadata."""
    st = (schema_type or "").strip().lower()
    if st in {"number", "float"}:
        return "DOUBLE PRECISION"
    if st == "date":
        return "DATE"
    if st == "datetime":
        return "TIMESTAMPTZ"
    return "TEXT"


def _current_core_field_pair(fields: dict[str, Any], field_id: str) -> tuple[str | None, str | None]:
    if field_id == "status":
        obj = fields.get("status") or {}
        return (str(obj.get("id")) if obj.get("id") is not None else None, obj.get("name"))
    if field_id == "priority":
        obj = fields.get("priority") or {}
        return (str(obj.get("id")) if obj.get("id") is not None else None, obj.get("name"))
    if field_id == "assignee":
        obj = fields.get("assignee") or {}
        return (obj.get("accountId"), obj.get("displayName"))
    if field_id == "issuetype":
        obj = fields.get("issuetype") or {}
        return (str(obj.get("id")) if obj.get("id") is not None else None, obj.get("name"))
    return (None, None)


def _format_history_id_part(raw_hist_id: str) -> str:
    if raw_hist_id.isdigit():
        return f"{int(raw_hist_id):012d}"
    return raw_hist_id


def reconstruct_field_history(
    issue: dict[str, Any],
    histories: list[dict[str, Any]],
    synced_at: datetime,
    exclude_free_text: bool = False,
    hash_user_pii: bool = False,
    pii_salt: str | None = None,
) -> list[dict[str, Any]]:
    """Emit full field-history rows including synthesized initial `issue_created` state."""
    issue_id = str(issue.get("id") or "")
    issue_key = str(issue.get("key") or "")
    stable_ref = issue_id or issue_key
    fields = issue.get("fields") or {}
    created_at = parse_jira_timestamp(fields.get("created")) or synced_at
    creator = fields.get("creator") or fields.get("reporter") or {}
    creator_id = _strip_nul(creator.get("accountId"))
    creator_name = _strip_nul(creator.get("displayName"))
    active_salt = pii_salt if (hash_user_pii and pii_salt) else None
    if active_salt and creator_name is not None:
        creator_name = _hash_pii(str(creator_name), active_salt)

    def sort_key(h: dict[str, Any]) -> tuple[datetime, int, str]:
        dt = parse_jira_timestamp(h.get("created")) or created_at
        raw_id = str(h.get("id") or "")
        try:
            hid = int(raw_id)
        except (TypeError, ValueError):
            hid = 0
        return (dt, hid, raw_id)

    sorted_histories = sorted(histories, key=sort_key)
    earliest_by_field: dict[str, dict[str, Any]] = {}
    events: list[dict[str, Any]] = []

    for hist in sorted_histories:
        raw_hist_id = str(hist.get("id") or "")
        hist_part = _format_history_id_part(raw_hist_id)
        changed_at = parse_jira_timestamp(hist.get("created")) or created_at
        author = hist.get("author") or {}
        author_id = _strip_nul(author.get("accountId"))
        author_name = _strip_nul(author.get("displayName"))
        if active_salt and author_name is not None:
            author_name = _hash_pii(str(author_name), active_salt)

        for idx, item in enumerate(hist.get("items") or []):
            field_id = _strip_nul(str(item.get("fieldId") or item.get("field") or f"unknown_{idx}"))
            field_name = _strip_nul(str(item.get("field") or field_id))
            from_val = _strip_nul(str(item.get("from"))) if item.get("from") is not None else None
            from_str = _strip_nul(str(item.get("fromString"))) if item.get("fromString") is not None else None
            to_val = _strip_nul(str(item.get("to"))) if item.get("to") is not None else None
            to_str = _strip_nul(str(item.get("toString"))) if item.get("toString") is not None else None

            if field_id not in earliest_by_field:
                earliest_by_field[field_id] = {
                    "field_name": field_name,
                    "from_value": from_val,
                    "from_string": from_str,
                }

            lower_fid = field_id.lower()
            if exclude_free_text and lower_fid in _FREE_TEXT_HISTORY_FIELDS:
                from_val = None
                from_str = None
                to_val = None
                to_str = None
            elif active_salt and lower_fid in _PII_HISTORY_FIELDS:
                if from_str is not None:
                    from_str = _hash_pii(from_str, active_salt)
                if to_str is not None:
                    to_str = _hash_pii(to_str, active_salt)

            events.append(
                {
                    "history_id": f"{stable_ref}:{hist_part}:{idx:04d}",
                    "issue_id": issue_id,
                    "issue_key": issue_key,
                    "field_id": field_id,
                    "field_name": field_name,
                    "from_value": from_val,
                    "from_string": from_str,
                    "to_value": to_val,
                    "to_string": to_str,
                    "author_account_id": author_id,
                    "author_display_name": author_name,
                    "changed_at": changed_at,
                    "is_initial_state": False,
                    "synced_at": synced_at,
                }
            )

    synthesized: list[dict[str, Any]] = []
    # 1. Reconstruct initial values for every field touched in changelog.
    for field_id, first in earliest_by_field.items():
        from_val = first["from_value"]
        from_str = first["from_string"]
        if (from_val is None or from_val == "") and (from_str is None or from_str == ""):
            continue
        lower_fid = field_id.lower()
        to_val_out = from_val
        to_str_out = from_str
        if exclude_free_text and lower_fid in _FREE_TEXT_HISTORY_FIELDS:
            to_val_out = None
            to_str_out = None
        elif active_salt and lower_fid in _PII_HISTORY_FIELDS and to_str_out is not None:
            to_str_out = _hash_pii(to_str_out, active_salt)
        synthesized.append(
            {
                "history_id": f"{stable_ref}:created:{field_id}",
                "issue_id": issue_id,
                "issue_key": issue_key,
                "field_id": field_id,
                "field_name": first["field_name"],
                "from_value": None,
                "from_string": None,
                "to_value": to_val_out,
                "to_string": to_str_out,
                "author_account_id": creator_id,
                "author_display_name": creator_name,
                "changed_at": created_at,
                "is_initial_state": True,
                "synced_at": synced_at,
            }
        )

    # 2. For core tracked fields never changed after creation, snapshot current value as initial state.
    for core_field in CORE_TRACKED_FIELDS:
        if core_field in earliest_by_field:
            continue
        cur_val, cur_str = _current_core_field_pair(fields, core_field)
        cur_val = _strip_nul(str(cur_val)) if cur_val is not None else None
        cur_str = _strip_nul(str(cur_str)) if cur_str is not None else None
        if (cur_val is None or cur_val == "") and (cur_str is None or cur_str == ""):
            continue
        if active_salt and core_field.lower() in _PII_HISTORY_FIELDS and cur_str is not None:
            cur_str = _hash_pii(cur_str, active_salt)
        synthesized.append(
            {
                "history_id": f"{stable_ref}:created:{core_field}",
                "issue_id": issue_id,
                "issue_key": issue_key,
                "field_id": core_field,
                "field_name": core_field,
                "from_value": None,
                "from_string": None,
                "to_value": cur_val,
                "to_string": cur_str,
                "author_account_id": creator_id,
                "author_display_name": creator_name,
                "changed_at": created_at,
                "is_initial_state": True,
                "synced_at": synced_at,
            }
        )

    return synthesized + events


@dataclass
class SyncBatch:
    issues: list[dict[str, Any]] = field(default_factory=list)
    issue_field_history: list[dict[str, Any]] = field(default_factory=list)
    sprints: list[dict[str, Any]] = field(default_factory=list)
    worklogs: list[dict[str, Any]] = field(default_factory=list)
    custom_fields: list[dict[str, Any]] = field(default_factory=list)
    jsm_sla_cycles: list[dict[str, Any]] = field(default_factory=list)
    customfield_types: dict[str, str] = field(default_factory=dict)
    max_updated_utc: datetime | None = None


def transform_issue_batch(
    issues_with_details: list[dict[str, Any]],
    fields_meta: list[dict[str, Any]],
    synced_at: datetime | None = None,
    include_changelog_history: bool = True,
    include_customfield_ddl: bool = True,
    include_jsm_slas: bool = True,
    max_custom_field_columns: int = 150,
    exclude_free_text: bool = False,
    hash_user_pii: bool = False,
    pii_salt: str | None = None,
) -> SyncBatch:
    """Transform raw Jira Cloud issues + sub-paginated details into normalized table batches."""
    now = synced_at or datetime.now(timezone.utc)
    sprint_field_id = find_sprint_field_id(fields_meta)
    meta_by_id = {str(m.get("id")): m for m in fields_meta if m.get("id")}
    active_salt = pii_salt if (hash_user_pii and pii_salt) else None

    # Deterministically cap promoted customfield_* DDL columns to avoid Postgres 1,600-col limit.
    allowed_ddl_fields: set[str] = set()
    if include_customfield_ddl and max_custom_field_columns > 0:
        candidate_fids: set[str] = {
            fid for fid in meta_by_id.keys() if CUSTOMFIELD_COL_RE.match(fid)
        }
        for entry in issues_with_details:
            for fid in (entry["issue"].get("fields") or {}).keys():
                if CUSTOMFIELD_COL_RE.match(fid):
                    candidate_fids.add(fid)
        allowed_ddl_fields = set(sorted(candidate_fids)[:max_custom_field_columns])

    batch = SyncBatch(
        custom_fields=extract_custom_fields_catalog(fields_meta, now),
    )
    seen_sprints: dict[str, dict[str, Any]] = {}

    for entry in issues_with_details:
        issue = entry["issue"]
        histories = entry.get("histories") or []
        worklogs = entry.get("worklogs") or []
        slas = entry.get("slas") or []

        issue_id = str(issue.get("id") or "")
        issue_key = str(issue.get("key") or "")
        stable_ref = issue_id or issue_key
        fields = issue.get("fields") or {}

        created_at = parse_jira_timestamp(fields.get("created"))
        updated_at = parse_jira_timestamp(fields.get("updated"))
        resolved_at = parse_jira_timestamp(fields.get("resolutiondate"))
        if updated_at and (batch.max_updated_utc is None or updated_at > batch.max_updated_utc):
            batch.max_updated_utc = updated_at

        project = fields.get("project") or {}
        issuetype = fields.get("issuetype") or {}
        status = fields.get("status") or {}
        priority = fields.get("priority") or {}
        assignee = fields.get("assignee") or {}
        reporter = fields.get("reporter") or {}
        parent = fields.get("parent") or {}
        resolution = fields.get("resolution") or {}

        # Extract sprints
        sprint_list = fields.get(sprint_field_id) or []
        sprint_ids: list[str] = []
        active_sprint_id: str | None = None
        if isinstance(sprint_list, list):
            for sp in sprint_list:
                if not isinstance(sp, dict) or sp.get("id") is None:
                    continue
                sp_id = _strip_nul(str(sp["id"]))
                sprint_ids.append(sp_id)
                if sp.get("state") == "active":
                    active_sprint_id = sp_id
                seen_sprints[sp_id] = {
                    "sprint_id": sp_id,
                    "name": _strip_nul(str(sp.get("name") or sp_id)),
                    "state": _strip_nul(str(sp.get("state") or "") or None),
                    "board_id": str(sp.get("boardId")) if sp.get("boardId") is not None else None,
                    "goal": None if exclude_free_text else _strip_nul(sp.get("goal")),
                    "start_date": parse_jira_timestamp(sp.get("startDate")),
                    "end_date": parse_jira_timestamp(sp.get("endDate")),
                    "complete_date": parse_jira_timestamp(sp.get("completeDate")),
                    "synced_at": now,
                }
        if active_sprint_id is None and sprint_ids:
            active_sprint_id = sprint_ids[-1]

        # Extract customfield_* values cleanly
        custom_map: dict[str, Any] = {}
        dynamic_cols: dict[str, Any] = {}
        for fid, raw_val in fields.items():
            if not CUSTOMFIELD_COL_RE.match(fid) or raw_val is None:
                continue
            norm_val = normalize_customfield_value(raw_val)
            if norm_val is None:
                continue
            custom_map[fid] = norm_val
            if include_customfield_ddl and fid in allowed_ddl_fields:
                meta = meta_by_id.get(fid) or {}
                schema_type = (meta.get("schema") or {}).get("type")
                sql_type = infer_sql_type(schema_type, norm_val)
                if sql_type == "DOUBLE PRECISION":
                    if isinstance(norm_val, int) and not isinstance(norm_val, bool):
                        if abs(norm_val) > _MAX_SAFE_INT_FOR_FLOAT64:
                            sql_type = "TEXT"
                            dynamic_cols[fid] = str(norm_val)
                        else:
                            dynamic_cols[fid] = float(norm_val)
                    elif isinstance(norm_val, float) and math.isfinite(norm_val):
                        dynamic_cols[fid] = norm_val
                    else:
                        sql_type = "TEXT"
                        dynamic_cols[fid] = str(norm_val)
                elif sql_type == "BOOLEAN" and isinstance(norm_val, bool):
                    dynamic_cols[fid] = norm_val
                elif sql_type == "TIMESTAMPTZ":
                    parsed_dt = parse_jira_timestamp(norm_val) if isinstance(norm_val, str) else None
                    if parsed_dt is not None:
                        dynamic_cols[fid] = parsed_dt
                    else:
                        sql_type = "TEXT"
                        dynamic_cols[fid] = str(norm_val)
                elif sql_type == "DATE":
                    valid_date = False
                    if isinstance(norm_val, str):
                        cand = norm_val.strip()
                        if _STRICT_DATE_RE.match(cand):
                            try:
                                date.fromisoformat(cand)
                                valid_date = True
                            except ValueError:
                                valid_date = False
                    if valid_date:
                        dynamic_cols[fid] = norm_val.strip()
                    else:
                        sql_type = "TEXT"
                        dynamic_cols[fid] = str(norm_val)
                else:
                    sql_type = "TEXT"
                    dynamic_cols[fid] = str(norm_val) if not isinstance(norm_val, str) else norm_val
                prev_type = batch.customfield_types.get(fid)
                if prev_type is None or prev_type == sql_type:
                    batch.customfield_types[fid] = sql_type
                else:
                    batch.customfield_types[fid] = "TEXT"
                    val = dynamic_cols[fid]
                    dynamic_cols[fid] = val.isoformat() if isinstance(val, datetime) else str(val)

        assignee_name = _strip_nul(assignee.get("displayName"))
        reporter_name = _strip_nul(reporter.get("displayName"))
        if active_salt:
            if assignee_name is not None:
                assignee_name = _hash_pii(str(assignee_name), active_salt)
            if reporter_name is not None:
                reporter_name = _hash_pii(str(reporter_name), active_salt)

        due_date_raw = fields.get("duedate")
        due_date_out: str | None = None
        if isinstance(due_date_raw, str):
            cand = due_date_raw.strip()
            if _STRICT_DATE_RE.match(cand):
                try:
                    date.fromisoformat(cand)
                    due_date_out = cand
                except ValueError:
                    due_date_out = None

        issue_row: dict[str, Any] = {
            "issue_id": issue_id,
            "issue_key": _strip_nul(issue_key),
            "project_key": _strip_nul(str(project.get("key") or "")),
            "project_name": _strip_nul(project.get("name")),
            "issue_type": _strip_nul(issuetype.get("name")),
            "is_subtask": bool(issuetype.get("subtask", False)),
            "status_name": _strip_nul(status.get("name")),
            "status_category": _strip_nul((status.get("statusCategory") or {}).get("name")),
            "priority_name": _strip_nul(priority.get("name")),
            "resolution_name": _strip_nul(resolution.get("name")),
            "summary": None if exclude_free_text else _strip_nul(fields.get("summary")),
            "description_text": None if exclude_free_text else extract_adf_text(fields.get("description")),
            "assignee_account_id": _strip_nul(assignee.get("accountId")),
            "assignee_display_name": assignee_name,
            "reporter_account_id": _strip_nul(reporter.get("accountId")),
            "reporter_display_name": reporter_name,
            "parent_key": _strip_nul(parent.get("key")),
            "sprint_id": active_sprint_id,
            "due_date": due_date_out,
            "labels_json": _safe_json_dumps(fields.get("labels") or []),
            "custom_fields_json": _safe_json_dumps(custom_map, separators=(",", ":"), sort_keys=True),
            "created_at": created_at,
            "updated_at": updated_at,
            "resolved_at": resolved_at,
            "synced_at": now,
        }
        issue_row.update(dynamic_cols)
        batch.issues.append(issue_row)

        if include_changelog_history:
            batch.issue_field_history.extend(
                reconstruct_field_history(
                    issue,
                    histories,
                    now,
                    exclude_free_text=exclude_free_text,
                    hash_user_pii=hash_user_pii,
                    pii_salt=pii_salt,
                )
            )

        for wl in worklogs:
            wl_id = str(wl.get("id") or "")
            if not wl_id:
                continue
            wl_author = wl.get("author") or {}
            wl_author_name = _strip_nul(wl_author.get("displayName"))
            if active_salt and wl_author_name is not None:
                wl_author_name = _hash_pii(str(wl_author_name), active_salt)
            batch.worklogs.append(
                {
                    "worklog_id": f"{stable_ref}:{wl_id}",
                    "issue_id": issue_id,
                    "issue_key": _strip_nul(issue_key),
                    "author_account_id": _strip_nul(wl_author.get("accountId")),
                    "author_display_name": wl_author_name,
                    "time_spent_seconds": int(wl.get("timeSpentSeconds") or 0),
                    "comment_text": None if exclude_free_text else extract_adf_text(wl.get("comment")),
                    "started_at": parse_jira_timestamp(wl.get("started")),
                    "updated_at": parse_jira_timestamp(wl.get("updated")),
                    "synced_at": now,
                }
            )

        if include_jsm_slas:
            for sla in slas:
                sla_id = _strip_nul(str(sla.get("id") or sla.get("name") or ""))
                sla_name = _strip_nul(str(sla.get("name") or sla_id))
                ongoing = sla.get("ongoingCycle")
                completed = list(sla.get("completedCycles") or [])
                cycles: list[tuple[int, bool, dict[str, Any]]] = [
                    (idx, True, cyc) for idx, cyc in enumerate(completed)
                ]
                if isinstance(ongoing, dict):
                    cycles.append((len(completed), False, ongoing))
                for cyc_idx, is_completed, cyc in cycles:
                    elapsed_ms = (cyc.get("elapsedTime") or {}).get("millis")
                    goal_ms = (cyc.get("goalDuration") or {}).get("millis")
                    batch.jsm_sla_cycles.append(
                        {
                            "sla_cycle_id": f"{stable_ref}:{sla_id}:{cyc_idx}",
                            "issue_id": issue_id,
                            "issue_key": _strip_nul(issue_key),
                            "sla_name": sla_name,
                            "is_completed": is_completed,
                            "breached": bool(cyc.get("breached", False)),
                            "paused": bool(cyc.get("paused", False)),
                            "elapsed_millis": int(elapsed_ms) if elapsed_ms is not None else None,
                            "goal_millis": int(goal_ms) if goal_ms is not None else None,
                            "start_time": parse_jira_timestamp((cyc.get("startTime") or {}).get("iso8601")),
                            "stop_time": parse_jira_timestamp((cyc.get("stopTime") or {}).get("iso8601")),
                            "synced_at": now,
                        }
                    )

    # Ensure any customfield_* that fell back to TEXT mid-batch is coerced uniformly across earlier rows.
    text_customfields = [fid for fid, t in batch.customfield_types.items() if t == "TEXT"]
    if text_customfields:
        for row in batch.issues:
            for fid in text_customfields:
                if fid in row and row[fid] is not None and not isinstance(row[fid], str):
                    val = row[fid]
                    row[fid] = val.isoformat() if isinstance(val, datetime) else str(val)

    batch.sprints = list(seen_sprints.values())
    return batch
