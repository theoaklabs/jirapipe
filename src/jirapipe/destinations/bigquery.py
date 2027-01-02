"""BigQuery destination writer with SchemaField evolution and staging-table MERGE upserts."""

from __future__ import annotations

import inspect
import math
import re
import sys
import uuid
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

from google.cloud import bigquery

from jirapipe.destinations.parquet import (
    _encode_bytes_for_text,
    _extract_pk_ci,
    _pk_str,
    _strip_trailing_zeros_exact,
)
from jirapipe.transform import (
    CUSTOMFIELD_COL_RE,
    SyncBatch,
    _clean_json_str,
    _safe_json_dumps,
    _safe_str,
    parse_jira_timestamp,
)

_BQ_INT64_MIN = -(1 << 63)
_BQ_INT64_MAX = (1 << 63) - 1
_BQ_BIGNUMERIC_MAX = Decimal(
    "578960446186580977117854925043439539266.34992332820282019728792003956564819967"
)
_BQ_BIGNUMERIC_MIN = Decimal(
    "-578960446186580977117854925043439539266.34992332820282019728792003956564819968"
)
_STRICT_INT_STR_RE = re.compile(r"\A([+-]?)([0-9]+)\Z", re.ASCII)
_BQ_TYPE_ALIASES: dict[str, str] = {
    "FLOAT": "FLOAT64",
    "BOOLEAN": "BOOL",
    "INTEGER": "INT64",
    "DECIMAL": "NUMERIC",
    "BIGDECIMAL": "BIGNUMERIC",
}


def _parse_strict_int_str(raw: str, min_v: int, max_v: int) -> int | None:
    s_val = raw.strip()
    m = _STRICT_INT_STR_RE.match(s_val)
    if not m:
        return None
    sign, digits = m.group(1), m.group(2).lstrip("0") or "0"
    if len(digits) > 45:
        return None
    iv = int(sign + digits)
    return iv if (min_v <= iv <= max_v) else None


def _serialize_bq_numeric(
    val: Any,
    ftype: str,
    *,
    precision: int | None = None,
    scale: int | None = None,
) -> str | None:
    if isinstance(val, (bool, bytes, bytearray)):
        return None
    if isinstance(val, int):
        if val.bit_length() > 260:
            return None
        d = Decimal(val)
    elif isinstance(val, float):
        if not math.isfinite(val):
            return None
        d = Decimal(str(val))
    elif isinstance(val, Decimal):
        d = val
    elif isinstance(val, str):
        s_val = val.strip()
        if not s_val or len(s_val) > 100 or "_" in s_val or not s_val.isascii():
            return None
        try:
            d = Decimal(s_val)
        except (InvalidOperation, ValueError):
            return None
    else:
        s_val = _safe_str(val).strip()
        if not s_val or len(s_val) > 100 or "_" in s_val or not s_val.isascii():
            return None
        try:
            d = Decimal(s_val)
        except (InvalidOperation, ValueError):
            return None
    if not d.is_finite():
        return None
    max_prec = 38 if ftype == "NUMERIC" else 77
    max_adj = 28 if ftype == "NUMERIC" else 38
    max_scale = 9 if ftype == "NUMERIC" else 38
    eff_scale = max_scale
    if scale is not None:
        if isinstance(scale, bool) or not isinstance(scale, int) or scale < 0 or scale > max_scale:
            return None
        eff_scale = scale
    if precision is not None:
        if isinstance(precision, bool) or not isinstance(precision, int) or precision <= 0 or precision > max_prec:
            return None
        p_scale = eff_scale if scale is not None else 0
        if p_scale > precision:
            return None
        max_adj = min(max_adj, precision - p_scale - 1)
        eff_scale = p_scale
    if d.is_zero():
        return "0"
    adj = d.adjusted()
    if adj > max_adj or adj < -eff_scale:
        return None
    exp = d.as_tuple().exponent
    dn = _strip_trailing_zeros_exact(d) if (isinstance(exp, int) and exp < -eff_scale) else d
    nexp = dn.as_tuple().exponent
    if not isinstance(nexp, int) or nexp < -eff_scale:
        return None
    if ftype == "BIGNUMERIC" and (dn > _BQ_BIGNUMERIC_MAX or dn < _BQ_BIGNUMERIC_MIN):
        return None
    return format(dn, "f")


def _safe_decimal_to_int(val: Decimal, min_v: int, max_v: int) -> int | None:
    if not val.is_finite():
        return None
    if val.is_zero():
        return 0
    if val.adjusted() > 40:
        return None
    dn = _strip_trailing_zeros_exact(val)
    nexp = dn.as_tuple().exponent
    if not isinstance(nexp, int) or nexp < 0:
        return None
    try:
        iv = int(dn)
    except (ValueError, OverflowError):
        return None
    return iv if (min_v <= iv <= max_v) else None

BQ_PROJECT_RE = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")
BQ_DATASET_RE = re.compile(r"\A[A-Za-z0-9_]{1,1024}\Z")
BQ_LOCATION_RE = re.compile(r"\A[A-Za-z0-9_-]{2,64}\Z")
_STRICT_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)

SQL_TO_BQ_TYPE: dict[str, str] = {
    "TEXT": "STRING",
    "DOUBLE PRECISION": "FLOAT64",
    "BOOLEAN": "BOOL",
    "TIMESTAMPTZ": "TIMESTAMP",
    "DATE": "DATE",
    "JSONB": "STRING",
}

BQ_TABLE_SCHEMAS: dict[str, tuple[str, list[tuple[str, str]]]] = {
    "issues": (
        "issue_id",
        [
            ("issue_id", "STRING"),
            ("issue_key", "STRING"),
            ("project_key", "STRING"),
            ("project_name", "STRING"),
            ("issue_type", "STRING"),
            ("is_subtask", "BOOL"),
            ("status_name", "STRING"),
            ("status_category", "STRING"),
            ("priority_name", "STRING"),
            ("resolution_name", "STRING"),
            ("summary", "STRING"),
            ("description_text", "STRING"),
            ("assignee_account_id", "STRING"),
            ("assignee_display_name", "STRING"),
            ("reporter_account_id", "STRING"),
            ("reporter_display_name", "STRING"),
            ("parent_key", "STRING"),
            ("sprint_id", "STRING"),
            ("due_date", "STRING"),
            ("labels_json", "STRING"),
            ("custom_fields_json", "STRING"),
            ("created_at", "TIMESTAMP"),
            ("updated_at", "TIMESTAMP"),
            ("resolved_at", "TIMESTAMP"),
            ("synced_at", "TIMESTAMP"),
        ],
    ),
    "issue_field_history": (
        "history_id",
        [
            ("history_id", "STRING"),
            ("issue_id", "STRING"),
            ("issue_key", "STRING"),
            ("field_id", "STRING"),
            ("field_name", "STRING"),
            ("from_value", "STRING"),
            ("from_string", "STRING"),
            ("to_value", "STRING"),
            ("to_string", "STRING"),
            ("author_account_id", "STRING"),
            ("author_display_name", "STRING"),
            ("changed_at", "TIMESTAMP"),
            ("is_initial_state", "BOOL"),
            ("synced_at", "TIMESTAMP"),
        ],
    ),
    "sprints": (
        "sprint_id",
        [
            ("sprint_id", "STRING"),
            ("name", "STRING"),
            ("state", "STRING"),
            ("board_id", "STRING"),
            ("goal", "STRING"),
            ("start_date", "TIMESTAMP"),
            ("end_date", "TIMESTAMP"),
            ("complete_date", "TIMESTAMP"),
            ("synced_at", "TIMESTAMP"),
        ],
    ),
    "worklogs": (
        "worklog_id",
        [
            ("worklog_id", "STRING"),
            ("issue_id", "STRING"),
            ("issue_key", "STRING"),
            ("author_account_id", "STRING"),
            ("author_display_name", "STRING"),
            ("time_spent_seconds", "INT64"),
            ("comment_text", "STRING"),
            ("started_at", "TIMESTAMP"),
            ("updated_at", "TIMESTAMP"),
            ("synced_at", "TIMESTAMP"),
        ],
    ),
    "custom_fields": (
        "field_id",
        [
            ("field_id", "STRING"),
            ("name", "STRING"),
            ("schema_type", "STRING"),
            ("schema_custom", "STRING"),
            ("is_array", "BOOL"),
            ("synced_at", "TIMESTAMP"),
        ],
    ),
    "jsm_sla_cycles": (
        "sla_cycle_id",
        [
            ("sla_cycle_id", "STRING"),
            ("issue_id", "STRING"),
            ("issue_key", "STRING"),
            ("sla_name", "STRING"),
            ("is_completed", "BOOL"),
            ("breached", "BOOL"),
            ("paused", "BOOL"),
            ("elapsed_millis", "INT64"),
            ("goal_millis", "INT64"),
            ("start_time", "TIMESTAMP"),
            ("stop_time", "TIMESTAMP"),
            ("synced_at", "TIMESTAMP"),
        ],
    ),
}

STATE_SCHEMA = [
    bigquery.SchemaField("source_key", "STRING", mode="REQUIRED"),
    bigquery.SchemaField("watermark_utc", "TIMESTAMP", mode="REQUIRED"),
    bigquery.SchemaField("updated_at", "TIMESTAMP", mode="REQUIRED"),
    bigquery.SchemaField("last_run_issues", "INT64", mode="REQUIRED"),
    bigquery.SchemaField("tier", "STRING"),
    bigquery.SchemaField("is_partial", "BOOL"),
    bigquery.SchemaField("since_days", "INT64"),
    bigquery.SchemaField("site_host", "STRING"),
]


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    try:
        return dt.astimezone(timezone.utc)
    except OverflowError:
        return (
            datetime.min.replace(tzinfo=timezone.utc)
            if dt.year == 1
            else datetime.max.replace(tzinfo=timezone.utc)
        )


def _accepts_kwarg(fn: Any, name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return name in sig.parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    )


def _escape_bq_ident(name: str) -> str:
    return name.replace("\\", "\\\\").replace("`", "\\`")


def _is_nonempty_pk_val(v: Any) -> bool:
    return bool(_pk_str(v))


def _serialize_bq_row(
    row: dict[str, Any],
    schema_fields: list[bigquery.SchemaField],
    *,
    pk: str | None = None,
) -> dict[str, Any]:
    lower_row: dict[str, Any] = {}
    lower_nonempty_row: dict[str, Any] = {}
    lower_nonempty_pk: dict[str, Any] = {}
    pk_low = pk.lower() if pk is not None else None
    for k, v in row.items():
        kl = _safe_str(k).lower()
        lower_row.setdefault(kl, v)
        if v is not None and (not isinstance(v, str) or _clean_json_str(v).strip() != ""):
            lower_nonempty_row.setdefault(kl, v)
        if pk_low is not None and kl == pk_low and _is_nonempty_pk_val(v):
            lower_nonempty_pk.setdefault(kl, v)
    out: dict[str, Any] = {}
    for sf in schema_fields:
        sf_low = sf.name.lower()
        is_pk_col = pk_low is not None and sf_low == pk_low
        if is_pk_col:
            if pk is not None and pk in row and _is_nonempty_pk_val(row[pk]):
                val = row[pk]
            else:
                val = lower_nonempty_pk.get(sf_low, lower_row.get(sf_low))
        elif sf.name in row:
            val = row[sf.name]
            if (val is None or (isinstance(val, str) and _clean_json_str(val).strip() == "")) and sf_low in lower_nonempty_row:
                val = lower_nonempty_row[sf_low]
        else:
            val = lower_nonempty_row.get(sf_low, lower_row.get(sf_low))
        if val is None:
            out[sf.name] = None
            continue
        raw_ftype = (sf.field_type or "").upper()
        ftype = _BQ_TYPE_ALIASES.get(raw_ftype, raw_ftype)
        if ftype == "STRING":
            if isinstance(val, datetime):
                out[sf.name] = _normalize_utc(val).isoformat()
            elif isinstance(val, (dict, list, tuple)):
                out[sf.name] = _safe_json_dumps(val, separators=(",", ":"), sort_keys=True)
            elif isinstance(val, (bytes, bytearray)):
                out[sf.name] = _encode_bytes_for_text(bytes(val))
            else:
                out[sf.name] = _clean_json_str(_safe_str(val))
        elif ftype == "BYTES":
            import base64

            raw_b = bytes(val) if isinstance(val, (bytes, bytearray)) else _safe_str(val).encode("utf-8", "replace")
            out[sf.name] = base64.b64encode(raw_b).decode("ascii")
        elif ftype == "TIMESTAMP":
            if isinstance(val, datetime):
                out[sf.name] = _normalize_utc(val).isoformat()
            else:
                parsed_ts = parse_jira_timestamp(_safe_str(val))
                out[sf.name] = parsed_ts.isoformat() if parsed_ts is not None else None
        elif ftype == "DATE":
            if isinstance(val, datetime):
                out[sf.name] = _normalize_utc(val).date().isoformat()
            elif isinstance(val, date):
                out[sf.name] = val.isoformat()
            else:
                cand = _safe_str(val).strip()
                if _STRICT_DATE_RE.match(cand):
                    try:
                        date.fromisoformat(cand)
                        out[sf.name] = cand
                    except ValueError:
                        out[sf.name] = None
                else:
                    out[sf.name] = None
        elif ftype in {"NUMERIC", "BIGNUMERIC"}:
            out[sf.name] = _serialize_bq_numeric(
                val,
                ftype,
                precision=getattr(sf, "precision", None),
                scale=getattr(sf, "scale", None),
            )
        elif ftype == "FLOAT64":
            if isinstance(val, (bool, bytes, bytearray)):
                out[sf.name] = None
            else:
                s_val: str | None = None
                if isinstance(val, str):
                    s_val = val.strip()
                    if not s_val or "_" in s_val or not s_val.isascii():
                        out[sf.name] = None
                        continue
                try:
                    fval = float(s_val if s_val is not None else val)
                    if not math.isfinite(fval):
                        out[sf.name] = None
                    elif fval == 0.0 and isinstance(val, Decimal) and not val.is_zero():
                        out[sf.name] = None
                    elif fval == 0.0 and s_val is not None:
                        try:
                            dval = Decimal(s_val)
                        except (InvalidOperation, ValueError):
                            out[sf.name] = None
                        else:
                            out[sf.name] = fval if (dval.is_finite() and dval.is_zero()) else None
                    else:
                        out[sf.name] = fval
                except (TypeError, ValueError, OverflowError):
                    out[sf.name] = None
        elif ftype == "INT64":
            if isinstance(val, (bool, bytes, bytearray)):
                out[sf.name] = None
            elif isinstance(val, float):
                if math.isfinite(val) and val.is_integer():
                    iv = int(val)
                    out[sf.name] = iv if (_BQ_INT64_MIN <= iv <= _BQ_INT64_MAX) else None
                else:
                    out[sf.name] = None
            elif isinstance(val, Decimal):
                out[sf.name] = _safe_decimal_to_int(val, _BQ_INT64_MIN, _BQ_INT64_MAX)
            elif isinstance(val, str):
                out[sf.name] = _parse_strict_int_str(val, _BQ_INT64_MIN, _BQ_INT64_MAX)
            else:
                try:
                    iv = int(val)
                    out[sf.name] = iv if (_BQ_INT64_MIN <= iv <= _BQ_INT64_MAX) else None
                except (TypeError, ValueError, OverflowError):
                    out[sf.name] = None
        elif ftype == "BOOL":
            if isinstance(val, bool):
                out[sf.name] = val
            elif isinstance(val, int) and val in (0, 1):
                out[sf.name] = bool(val)
            elif isinstance(val, str):
                low = val.strip().lower()
                if low in {"true", "1", "yes"}:
                    out[sf.name] = True
                elif low in {"false", "0", "no"}:
                    out[sf.name] = False
                else:
                    out[sf.name] = None
            else:
                out[sf.name] = None
        elif isinstance(val, (dict, list, tuple)):
            out[sf.name] = _safe_json_dumps(val, separators=(",", ":"), sort_keys=True)
        elif isinstance(val, (bytes, bytearray)):
            out[sf.name] = _encode_bytes_for_text(bytes(val))
        else:
            if isinstance(val, datetime):
                out[sf.name] = _normalize_utc(val).isoformat()
            elif isinstance(val, date):
                out[sf.name] = val.isoformat()
            elif isinstance(val, Decimal):
                if not val.is_finite():
                    out[sf.name] = None
                elif -1000 <= val.adjusted() <= 1000:
                    out[sf.name] = format(val, "f")
                else:
                    out[sf.name] = str(val)
            elif isinstance(val, float):
                out[sf.name] = val if math.isfinite(val) else None
            elif isinstance(val, bool):
                out[sf.name] = val
            elif isinstance(val, int):
                out[sf.name] = val if val.bit_length() <= 14280 else _safe_str(val)
            elif isinstance(val, str):
                out[sf.name] = _clean_json_str(val)
            else:
                out[sf.name] = _clean_json_str(_safe_str(val))
    return out


class BigQueryDestination:
    """Idempotent BigQuery destination using SchemaField evolution and single-pass MERGE upserts."""

    def __init__(
        self,
        project_id: str,
        dataset_id: str,
        location: str = "US",
        client: bigquery.Client | None = None,
        deferred_merge: bool = False,
        load_chunk_size: int = 5000,
    ) -> None:
        if not BQ_PROJECT_RE.match(project_id):
            raise ValueError(f"Invalid BigQuery project_id '{project_id}'.")
        if not BQ_DATASET_RE.match(dataset_id):
            raise ValueError(f"Invalid BigQuery dataset_id '{dataset_id}'.")
        if not BQ_LOCATION_RE.match(location):
            raise ValueError(f"Invalid BigQuery location '{location}'.")
        self.project_id = project_id
        self.dataset_id = dataset_id
        self.location = location
        self._owns_client = client is None
        self.client = client or bigquery.Client(project=project_id, location=location)
        self.deferred_merge = deferred_merge
        self.defers_commit = deferred_merge
        self.load_chunk_size = max(1, load_chunk_size)
        self._pending_rows: dict[str, list[dict[str, Any]]] = {}
        self._pending_customfield_types: dict[str, str] = {}
        try:
            self.ensure_schema()
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        if self._owns_client:
            close_fn = getattr(self.client, "close", None)
            if callable(close_fn):
                close_fn()

    def __enter__(self) -> "BigQueryDestination":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _query(self, sql_text: str, job_config: Any = None) -> Any:
        kwargs: dict[str, Any] = {}
        if job_config is not None:
            kwargs["job_config"] = job_config
        if _accepts_kwarg(self.client.query, "location"):
            kwargs["location"] = self.location
        return self.client.query(sql_text, **kwargs)

    def _load_json(self, payload: list[dict[str, Any]], table_id: str, job_config: Any) -> Any:
        kwargs: dict[str, Any] = {"job_config": job_config}
        if _accepts_kwarg(self.client.load_table_from_json, "location"):
            kwargs["location"] = self.location
        return self.client.load_table_from_json(payload, table_id, **kwargs)

    def _table_id(self, table_name: str) -> str:
        return f"{self.project_id}.{self.dataset_id}.{table_name}"

    def ensure_schema(self) -> None:
        dataset_ref = bigquery.Dataset(f"{self.project_id}.{self.dataset_id}")
        dataset_ref.location = self.location
        self.client.create_dataset(dataset_ref, exists_ok=True)

        for table_name, (_, cols) in BQ_TABLE_SCHEMAS.items():
            schema = [bigquery.SchemaField(name, ftype) for name, ftype in cols]
            tbl = bigquery.Table(self._table_id(table_name), schema=schema)
            self.client.create_table(tbl, exists_ok=True)

        state_id = self._table_id("_jirapipe_state")
        state_tbl = bigquery.Table(state_id, schema=STATE_SCHEMA)
        self.client.create_table(state_tbl, exists_ok=True)
        existing_state = self.client.get_table(state_id)
        existing_names = {f.name.lower() for f in existing_state.schema}
        missing = [sf for sf in STATE_SCHEMA if sf.name.lower() not in existing_names]
        if missing:
            existing_state.schema = list(existing_state.schema) + missing
            self.client.update_table(existing_state, ["schema"])

    def evolve_customfield_columns(self, customfield_types: dict[str, str]) -> list[bigquery.SchemaField]:
        issues_table = self.client.get_table(self._table_id("issues"))
        existing_types = {f.name.lower(): str(f.field_type).upper() for f in issues_table.schema}
        new_schema = list(issues_table.schema)
        added: list[bigquery.SchemaField] = []

        for col_name, sql_type in sorted(customfield_types.items()):
            if not CUSTOMFIELD_COL_RE.match(col_name):
                raise ValueError(f"Unsafe customfield column name '{col_name}'.")
            bq_type = SQL_TO_BQ_TYPE.get(sql_type, "STRING")
            low_col = col_name.lower()
            if low_col not in existing_types:
                sf = bigquery.SchemaField(col_name, bq_type)
                new_schema.append(sf)
                added.append(sf)
                existing_types[low_col] = bq_type
            else:
                ex_type = _BQ_TYPE_ALIASES.get(existing_types[low_col], existing_types[low_col])
                inc_type = _BQ_TYPE_ALIASES.get(bq_type, bq_type)
                if ex_type != inc_type and ex_type != "STRING":
                    print(
                        f"[JiraPipe] WARNING: BigQuery column '{col_name}' is {ex_type} but incoming batch has {inc_type}; "
                        "BigQuery does not allow in-place widening to STRING, so incompatible values will be stored as NULL.",
                        file=sys.stderr,
                    )

        if added:
            issues_table.schema = new_schema
            self.client.update_table(issues_table, ["schema"])
        return new_schema

    def list_source_keys(self) -> list[str]:
        sql = f'SELECT source_key FROM `{self._table_id("_jirapipe_state")}`'
        rows = list(self._query(sql).result())
        return [str(r["source_key"]) for r in rows if r.get("source_key") is not None]

    def get_existing_issue_ids(self) -> set[str]:
        sql = f'SELECT issue_id FROM `{self._table_id("issues")}`'
        rows = list(self._query(sql).result())
        return {str(r["issue_id"]) for r in rows if r.get("issue_id") is not None and str(r["issue_id"]) != ""}

    def get_state_metadata(self, source_key: str) -> dict[str, Any] | None:
        sql = f"""
            SELECT watermark_utc, updated_at, last_run_issues, tier, is_partial, since_days, site_host
            FROM `{self._table_id("_jirapipe_state")}`
            WHERE source_key = @source_key
            LIMIT 1
        """
        job_config = bigquery.QueryJobConfig(
            query_parameters=[bigquery.ScalarQueryParameter("source_key", "STRING", _clean_json_str(_safe_str(source_key)))]
        )
        rows = list(self._query(sql, job_config=job_config).result())
        if not rows:
            return None
        row = rows[0]
        wm = row.get("watermark_utc")
        upd = row.get("updated_at")
        return {
            "watermark_utc": _normalize_utc(wm).isoformat() if isinstance(wm, datetime) else wm,
            "updated_at": _normalize_utc(upd).isoformat() if isinstance(upd, datetime) else upd,
            "last_run_issues": row.get("last_run_issues"),
            "tier": row.get("tier"),
            "is_partial": bool(row.get("is_partial")) if row.get("is_partial") is not None else False,
            "since_days": row.get("since_days"),
            "site_host": row.get("site_host"),
        }

    def get_watermark(self, source_key: str) -> datetime | None:
        sql = f"""
            SELECT watermark_utc
            FROM `{self._table_id("_jirapipe_state")}`
            WHERE source_key = @source_key
            LIMIT 1
        """
        job_config = bigquery.QueryJobConfig(
            query_parameters=[bigquery.ScalarQueryParameter("source_key", "STRING", _clean_json_str(_safe_str(source_key)))]
        )
        rows = list(self._query(sql, job_config=job_config).result())
        if not rows:
            return None
        val = rows[0]["watermark_utc"]
        if isinstance(val, datetime):
            return _normalize_utc(val)
        return parse_jira_timestamp(_safe_str(val))

    def save_watermark(
        self,
        source_key: str,
        watermark_utc: datetime,
        synced_issues: int,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        wm_iso = _normalize_utc(watermark_utc).isoformat()
        meta = metadata or {}
        if isinstance(synced_issues, bool) or not isinstance(synced_issues, int):
            raise ValueError("synced_issues must be an integer.")
        if not (_BQ_INT64_MIN <= synced_issues <= _BQ_INT64_MAX):
            raise ValueError(f"synced_issues {_safe_str(synced_issues)} is out of INT64 range.")
        since_days_val = meta.get("since_days")
        if since_days_val is None:
            since_days = None
        elif isinstance(since_days_val, bool) or not isinstance(since_days_val, int):
            raise ValueError("since_days metadata must be an integer.")
        elif not (_BQ_INT64_MIN <= since_days_val <= _BQ_INT64_MAX):
            raise ValueError(f"since_days {_safe_str(since_days_val)} is out of INT64 range.")
        else:
            since_days = since_days_val
        clean_sk = _clean_json_str(_safe_str(source_key))
        if not clean_sk.strip():
            raise ValueError("source_key must not be empty.")
        raw_tier = meta.get("tier")
        if raw_tier is None:
            tier_out = None
        elif isinstance(raw_tier, (bytes, bytearray)):
            tier_out = _clean_json_str(_encode_bytes_for_text(bytes(raw_tier)))
        else:
            tier_out = _clean_json_str(_safe_str(raw_tier))
        raw_site = meta.get("site_host")
        if raw_site is None:
            site_out = None
        elif isinstance(raw_site, (bytes, bytearray)):
            site_out = _clean_json_str(_encode_bytes_for_text(bytes(raw_site)))
        else:
            site_out = _clean_json_str(_safe_str(raw_site))
        row = {
            "source_key": clean_sk,
            "watermark_utc": wm_iso,
            "updated_at": now_iso,
            "last_run_issues": synced_issues,
            "tier": tier_out,
            "is_partial": bool(meta.get("is_partial", False)),
            "since_days": since_days,
            "site_host": site_out,
        }
        self._merge_rows("_jirapipe_state", "source_key", STATE_SCHEMA, [row])

    def _merge_rows(
        self,
        table_name: str,
        pk: str,
        schema_fields: list[bigquery.SchemaField],
        rows: list[dict[str, Any]],
    ) -> int:
        if not rows:
            return 0
        deduped_by_pk: dict[str, dict[str, Any]] = {}
        pk_low = pk.lower()
        for row in rows:
            pk_key = _extract_pk_ci(row, pk)
            if not pk_key:
                continue
            deduped_by_pk[pk_key] = row
        deduped_rows = list(deduped_by_pk.values())
        if not deduped_rows:
            return 0

        target_id = self._table_id(table_name)
        staging_id = f"{target_id}__stg_{uuid.uuid4().hex[:10]}"
        staging_tbl = bigquery.Table(staging_id, schema=schema_fields)
        staging_tbl.expires = datetime.now(timezone.utc) + timedelta(hours=24)
        self.client.create_table(staging_tbl, exists_ok=True)
        try:
            job_cfg = bigquery.LoadJobConfig(
                schema=schema_fields,
                write_disposition=bigquery.WriteDisposition.WRITE_APPEND,
            )
            for idx in range(0, len(deduped_rows), self.load_chunk_size):
                chunk = deduped_rows[idx : idx + self.load_chunk_size]
                payload = [_serialize_bq_row(r, schema_fields, pk=pk) for r in chunk]
                self._load_json(payload, staging_id, job_config=job_cfg).result()

            cols = [sf.name for sf in schema_fields]
            non_pk = [c for c in cols if c.lower() != pk_low]
            update_clause = ", ".join(
                f"T.`{_escape_bq_ident(c)}` = S.`{_escape_bq_ident(c)}`" for c in non_pk
            )
            insert_cols = ", ".join(f"`{_escape_bq_ident(c)}`" for c in cols)
            insert_vals = ", ".join(f"S.`{_escape_bq_ident(c)}`" for c in cols)
            pk_esc = _escape_bq_ident(pk)
            matched_clause = (
                f"WHEN MATCHED THEN UPDATE SET {update_clause} " if non_pk else ""
            )
            merge_sql = (
                f"MERGE `{target_id}` T USING `{staging_id}` S ON T.`{pk_esc}` = S.`{pk_esc}` "
                f"{matched_clause}"
                f"WHEN NOT MATCHED THEN INSERT ({insert_cols}) VALUES ({insert_vals})"
            )
            self._query(merge_sql).result()
        finally:
            try:
                self.client.delete_table(staging_id, not_found_ok=True)
            except Exception as exc:
                print(
                    f"[JiraPipe] WARNING: Failed to drop BigQuery staging table '{staging_id}': {exc}",
                    file=sys.stderr,
                )
        return len(deduped_rows)

    def write_batch(self, batch: SyncBatch) -> dict[str, int]:
        counts: dict[str, int] = {}
        if self.deferred_merge:
            for fid, sql_type in batch.customfield_types.items():
                prev = self._pending_customfield_types.get(fid)
                if prev is None or prev == sql_type:
                    self._pending_customfield_types[fid] = sql_type
                else:
                    self._pending_customfield_types[fid] = "TEXT"
            if batch.issues:
                valid_issues = [r for r in batch.issues if _extract_pk_ci(r, "issue_id")]
                if valid_issues:
                    self._pending_rows.setdefault("issues", []).extend(valid_issues)
                counts["issues"] = len(valid_issues)
            for table_name, (pk, _) in BQ_TABLE_SCHEMAS.items():
                if table_name == "issues":
                    continue
                rows = [r for r in getattr(batch, table_name, []) if _extract_pk_ci(r, pk)]
                if rows:
                    self._pending_rows.setdefault(table_name, []).extend(rows)
                    counts[table_name] = len(rows)
            return counts

        issues_schema = self.evolve_customfield_columns(batch.customfield_types)
        if not issues_schema:
            issues_schema = self.client.get_table(self._table_id("issues")).schema

        if batch.issues:
            counts["issues"] = self._merge_rows("issues", "issue_id", list(issues_schema), batch.issues)

        for table_name, (pk, cols) in BQ_TABLE_SCHEMAS.items():
            if table_name == "issues":
                continue
            rows = getattr(batch, table_name, [])
            if rows:
                schema = [bigquery.SchemaField(name, ftype) for name, ftype in cols]
                counts[table_name] = self._merge_rows(table_name, pk, schema, rows)

        return counts

    def finalize(self) -> None:
        """Execute a single batched staging load and MERGE per entity table."""
        if not self._pending_rows:
            self._pending_customfield_types.clear()
            return
        try:
            issues_schema = self.evolve_customfield_columns(self._pending_customfield_types)
            if not issues_schema:
                issues_schema = self.client.get_table(self._table_id("issues")).schema

            issue_rows = self._pending_rows.get("issues", [])
            if issue_rows:
                self._merge_rows("issues", "issue_id", list(issues_schema), issue_rows)

            for table_name, (pk, cols) in BQ_TABLE_SCHEMAS.items():
                if table_name == "issues":
                    continue
                rows = self._pending_rows.get(table_name, [])
                if rows:
                    schema = [bigquery.SchemaField(name, ftype) for name, ftype in cols]
                    self._merge_rows(table_name, pk, schema, rows)
        finally:
            self._pending_rows.clear()
            self._pending_customfield_types.clear()
