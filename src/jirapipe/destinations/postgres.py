"""Idempotent PostgreSQL destination with automatic customfield_* DDL column evolution."""

from __future__ import annotations

import json
import math
import re
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

import psycopg
from psycopg import sql

from jirapipe.destinations.parquet import _encode_bytes_for_text, _pk_str, _strip_trailing_zeros_exact
from jirapipe.transform import (
    CUSTOMFIELD_COL_RE,
    SyncBatch,
    _clean_json_str,
    _safe_json_dumps,
    _safe_str,
    parse_jira_timestamp,
)

_PG_SCHEMA_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,62}\Z")
_PG_STRICT_INT_RE = re.compile(r"\A([+-]?)([0-9]+)\Z", re.ASCII)
_PG_STRICT_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)
_PG_REAL_MAX = 3.4028234663852886e38
_PG_REAL_MIN_SUBNORMAL = float.fromhex("0x1p-149")
_PG_NUMERIC_INT_MAX = 10**131072
_PG_BIGINT_MIN = -(1 << 63)
_PG_BIGINT_MAX = (1 << 63) - 1
_PG_MULTI_WORD_TYPES = (
    "DOUBLE PRECISION",
    "TIMESTAMP WITH TIME ZONE",
    "TIMESTAMP WITHOUT TIME ZONE",
    "CHARACTER VARYING",
)


def _base_type_from_col_def(col_def: str) -> str:
    up = " ".join((col_def or "").strip().upper().split())
    for mw in _PG_MULTI_WORD_TYPES:
        if up == mw or up.startswith(mw + " "):
            return mw
    return up.split(" ", 1)[0] if up else "TEXT"


def _reject_json_constant(const: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {const}")


class _JsonRawNum(Decimal):
    pass


def _parse_json_raw_num(s: str) -> Decimal:
    try:
        return _JsonRawNum(s)
    except InvalidOperation as exc:
        raise ValueError("Invalid JSON numeric literal") from exc


def _is_valid_pg_json_decimal(val: Decimal) -> bool:
    if not val.is_finite():
        return False
    exp = val.as_tuple().exponent
    if not isinstance(exp, int):
        return False
    if val == 0:
        return -16383 <= exp <= 131071
    return -16383 <= val.adjusted() <= 131071 and exp >= -16383


def _pg_json_dumps(val: Any, _depth: int = 0, _max_depth: int = 64) -> str:
    if _depth > _max_depth or val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        if val.bit_length() > 14280:
            return "null"
        return str(val)
    if isinstance(val, _JsonRawNum):
        if not val.is_finite():
            return "null"
        if not _is_valid_pg_json_decimal(val):
            return json.dumps(str(val))
        return str(val)
    if isinstance(val, Decimal):
        return json.dumps(str(val)) if val.is_finite() else "null"
    if isinstance(val, float):
        return json.dumps(val, allow_nan=False) if math.isfinite(val) else "null"
    if isinstance(val, datetime):
        return json.dumps(_normalize_utc(val).isoformat())
    if isinstance(val, date):
        return json.dumps(val.isoformat())
    if isinstance(val, (bytes, bytearray)):
        return json.dumps(_clean_json_str(_encode_bytes_for_text(bytes(val))), ensure_ascii=False)
    if isinstance(val, str):
        return json.dumps(_clean_json_str(val), ensure_ascii=False)
    if isinstance(val, dict):
        exact_clean = {k for k in val.keys() if isinstance(k, str) and _clean_json_str(k) == k}
        cleaned: dict[str, Any] = {}
        for k, v in val.items():
            ck = _clean_json_str(_safe_str(k))
            if ck in exact_clean and k != ck:
                continue
            cleaned[ck] = v
        parts = [
            f"{json.dumps(k, ensure_ascii=False)}:{_pg_json_dumps(cleaned[k], _depth=_depth + 1, _max_depth=_max_depth)}"
            for k in sorted(cleaned.keys())
        ]
        return "{" + ",".join(parts) + "}"
    if isinstance(val, (list, tuple)):
        return "[" + ",".join(
            _pg_json_dumps(item, _depth=_depth + 1, _max_depth=_max_depth) for item in val
        ) + "]"
    return json.dumps(_clean_json_str(_safe_str(val)), ensure_ascii=False)


def _prepare_pg_json_value(val: Any) -> str:
    if isinstance(val, (bytes, bytearray)):
        raw_b = bytes(val)
        try:
            decoded = raw_b.decode("utf-8")
            if "\x00" not in decoded:
                parsed = json.loads(decoded, parse_constant=_reject_json_constant, parse_float=_parse_json_raw_num)
                return _pg_json_dumps(parsed)
        except (UnicodeDecodeError, ValueError, InvalidOperation):
            pass
        return _pg_json_dumps(_encode_bytes_for_text(raw_b))
    if isinstance(val, str):
        try:
            parsed = json.loads(val, parse_constant=_reject_json_constant, parse_float=_parse_json_raw_num)
            return _pg_json_dumps(parsed)
        except (ValueError, InvalidOperation):
            return _pg_json_dumps(val)
    if isinstance(val, Decimal):
        if not val.is_finite():
            return "null"
        return str(val) if _is_valid_pg_json_decimal(val) else json.dumps(str(val))
    return _pg_json_dumps(val)

ALLOWED_SQL_TYPES = {"TEXT", "DOUBLE PRECISION", "BOOLEAN", "TIMESTAMPTZ", "DATE", "JSONB"}
_TEXT_PG_TYPES = frozenset({"TEXT", "CHARACTER VARYING", "CHARACTER"})
_EXPECTED_PG_TYPE_FAMILIES: dict[str, frozenset[str]] = {
    "DOUBLE PRECISION": frozenset({"DOUBLE PRECISION", "NUMERIC"}),
    "BOOLEAN": frozenset({"BOOLEAN"}),
    "DATE": frozenset({"DATE"}),
    "TIMESTAMPTZ": frozenset({"TIMESTAMP WITH TIME ZONE", "TIMESTAMPTZ"}),
    "TEXT": _TEXT_PG_TYPES,
    "JSONB": frozenset({"JSONB", "JSON"}),
}
NARROWER_PG_TYPES = {
    "DOUBLE PRECISION",
    "REAL",
    "SMALLINT",
    "INTEGER",
    "BIGINT",
    "NUMERIC",
    "BOOLEAN",
    "DATE",
    "TIMESTAMPTZ",
    "TIMESTAMP WITH TIME ZONE",
    "TIMESTAMP WITHOUT TIME ZONE",
    "JSONB",
    "JSON",
}

BASE_ISSUE_COLUMNS: list[tuple[str, str]] = [
    ("issue_id", "TEXT PRIMARY KEY"),
    ("issue_key", "TEXT NOT NULL"),
    ("project_key", "TEXT NOT NULL"),
    ("project_name", "TEXT"),
    ("issue_type", "TEXT"),
    ("is_subtask", "BOOLEAN NOT NULL DEFAULT FALSE"),
    ("status_name", "TEXT"),
    ("status_category", "TEXT"),
    ("priority_name", "TEXT"),
    ("resolution_name", "TEXT"),
    ("summary", "TEXT"),
    ("description_text", "TEXT"),
    ("assignee_account_id", "TEXT"),
    ("assignee_display_name", "TEXT"),
    ("reporter_account_id", "TEXT"),
    ("reporter_display_name", "TEXT"),
    ("parent_key", "TEXT"),
    ("sprint_id", "TEXT"),
    ("due_date", "TEXT"),
    ("labels_json", "TEXT"),
    ("custom_fields_json", "TEXT"),
    ("created_at", "TIMESTAMPTZ"),
    ("updated_at", "TIMESTAMPTZ"),
    ("resolved_at", "TIMESTAMPTZ"),
    ("synced_at", "TIMESTAMPTZ NOT NULL"),
]

TABLE_DEFINITIONS: dict[str, tuple[str, list[tuple[str, str]]]] = {
    "issues": ("issue_id", BASE_ISSUE_COLUMNS),
    "issue_field_history": (
        "history_id",
        [
            ("history_id", "TEXT PRIMARY KEY"),
            ("issue_id", "TEXT NOT NULL"),
            ("issue_key", "TEXT NOT NULL"),
            ("field_id", "TEXT NOT NULL"),
            ("field_name", "TEXT"),
            ("from_value", "TEXT"),
            ("from_string", "TEXT"),
            ("to_value", "TEXT"),
            ("to_string", "TEXT"),
            ("author_account_id", "TEXT"),
            ("author_display_name", "TEXT"),
            ("changed_at", "TIMESTAMPTZ NOT NULL"),
            ("is_initial_state", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("synced_at", "TIMESTAMPTZ NOT NULL"),
        ],
    ),
    "sprints": (
        "sprint_id",
        [
            ("sprint_id", "TEXT PRIMARY KEY"),
            ("name", "TEXT NOT NULL"),
            ("state", "TEXT"),
            ("board_id", "TEXT"),
            ("goal", "TEXT"),
            ("start_date", "TIMESTAMPTZ"),
            ("end_date", "TIMESTAMPTZ"),
            ("complete_date", "TIMESTAMPTZ"),
            ("synced_at", "TIMESTAMPTZ NOT NULL"),
        ],
    ),
    "worklogs": (
        "worklog_id",
        [
            ("worklog_id", "TEXT PRIMARY KEY"),
            ("issue_id", "TEXT NOT NULL"),
            ("issue_key", "TEXT NOT NULL"),
            ("author_account_id", "TEXT"),
            ("author_display_name", "TEXT"),
            ("time_spent_seconds", "BIGINT NOT NULL DEFAULT 0"),
            ("comment_text", "TEXT"),
            ("started_at", "TIMESTAMPTZ"),
            ("updated_at", "TIMESTAMPTZ"),
            ("synced_at", "TIMESTAMPTZ NOT NULL"),
        ],
    ),
    "custom_fields": (
        "field_id",
        [
            ("field_id", "TEXT PRIMARY KEY"),
            ("name", "TEXT NOT NULL"),
            ("schema_type", "TEXT"),
            ("schema_custom", "TEXT"),
            ("is_array", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("synced_at", "TIMESTAMPTZ NOT NULL"),
        ],
    ),
    "jsm_sla_cycles": (
        "sla_cycle_id",
        [
            ("sla_cycle_id", "TEXT PRIMARY KEY"),
            ("issue_id", "TEXT NOT NULL"),
            ("issue_key", "TEXT NOT NULL"),
            ("sla_name", "TEXT NOT NULL"),
            ("is_completed", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("breached", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("paused", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("elapsed_millis", "BIGINT"),
            ("goal_millis", "BIGINT"),
            ("start_time", "TIMESTAMPTZ"),
            ("stop_time", "TIMESTAMPTZ"),
            ("synced_at", "TIMESTAMPTZ NOT NULL"),
        ],
    ),
}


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


class PostgresDestination:
    """Idempotent Postgres writer using psycopg v3 upserts and customfield_* DDL evolution."""

    def __init__(self, dsn: str, schema: str = "public") -> None:
        if not _PG_SCHEMA_RE.match(schema):
            raise ValueError(f"Invalid PostgreSQL schema name '{schema}'.")
        self.dsn = dsn
        self.schema = schema
        self._conn = psycopg.connect(dsn)
        try:
            self.ensure_schema()
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "PostgresDestination":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _safe_rollback(self) -> None:
        rollback_fn = getattr(self._conn, "rollback", None)
        if callable(rollback_fn):
            try:
                rollback_fn()
            except Exception:
                pass

    def ensure_schema(self) -> None:
        try:
            with self._conn.cursor() as cur:
                cur.execute(
                    sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(self.schema))
                )
                for table_name, (_, cols) in TABLE_DEFINITIONS.items():
                    col_defs = [sql.SQL("{} {}").format(sql.Identifier(c), sql.SQL(t)) for c, t in cols]
                    cur.execute(
                        sql.SQL("CREATE TABLE IF NOT EXISTS {}.{} ({})").format(
                            sql.Identifier(self.schema),
                            sql.Identifier(table_name),
                            sql.SQL(", ").join(col_defs),
                        )
                    )
                cur.execute(
                    sql.SQL(
                        """
                        CREATE TABLE IF NOT EXISTS {}._jirapipe_state (
                            source_key TEXT PRIMARY KEY,
                            watermark_utc TIMESTAMPTZ NOT NULL,
                            updated_at TIMESTAMPTZ NOT NULL,
                            last_run_issues BIGINT NOT NULL DEFAULT 0,
                            tier TEXT,
                            is_partial BOOLEAN NOT NULL DEFAULT FALSE,
                            since_days BIGINT,
                            site_host TEXT
                        )
                        """
                    ).format(sql.Identifier(self.schema))
                )
                for col_name, col_def in (
                    ("tier", "TEXT"),
                    ("is_partial", "BOOLEAN NOT NULL DEFAULT FALSE"),
                    ("since_days", "BIGINT"),
                    ("site_host", "TEXT"),
                ):
                    cur.execute(
                        sql.SQL("ALTER TABLE {}._jirapipe_state ADD COLUMN IF NOT EXISTS {} {}").format(
                            sql.Identifier(self.schema),
                            sql.Identifier(col_name),
                            sql.SQL(col_def),
                        )
                    )
                cur.execute(
                    """
                    SELECT column_name, data_type
                    FROM information_schema.columns
                    WHERE table_schema = %s
                      AND table_name = '_jirapipe_state'
                      AND column_name IN ('last_run_issues', 'since_days')
                    """,
                    (self.schema,),
                )
                for row in cur.fetchall() or []:
                    if not row or len(row) < 2:
                        continue
                    cname = str(row[0])
                    ctype = str(row[1]).upper()
                    if cname in {"last_run_issues", "since_days"} and ctype in {"SMALLINT", "INTEGER"}:
                        cur.execute(
                            sql.SQL("ALTER TABLE {}._jirapipe_state ALTER COLUMN {} TYPE BIGINT").format(
                                sql.Identifier(self.schema),
                                sql.Identifier(cname),
                            )
                        )
                cur.execute(
                    sql.SQL(
                        "CREATE INDEX IF NOT EXISTS {} ON {}.issue_field_history (issue_id, field_id, changed_at)"
                    ).format(
                        sql.Identifier("idx_jp_hist_issue_field_ts"),
                        sql.Identifier(self.schema),
                    )
                )
                cur.execute(
                    sql.SQL("CREATE INDEX IF NOT EXISTS {} ON {}.worklogs (issue_id)").format(
                        sql.Identifier("idx_jp_worklogs_issue_id"),
                        sql.Identifier(self.schema),
                    )
                )
                cur.execute(
                    sql.SQL("CREATE INDEX IF NOT EXISTS {} ON {}.jsm_sla_cycles (issue_id)").format(
                        sql.Identifier("idx_jp_sla_issue_id"),
                        sql.Identifier(self.schema),
                    )
                )
            self._conn.commit()
        except Exception:
            self._safe_rollback()
            raise

    def list_source_keys(self) -> list[str]:
        try:
            with self._conn.cursor() as cur:
                cur.execute(
                    sql.SQL("SELECT source_key FROM {}._jirapipe_state").format(
                        sql.Identifier(self.schema)
                    )
                )
                return [str(r[0]) for r in (cur.fetchall() or []) if r and r[0] is not None]
        finally:
            self._safe_rollback()

    def get_existing_issue_ids(self) -> set[str]:
        try:
            with self._conn.cursor() as cur:
                cur.execute(
                    sql.SQL("SELECT issue_id FROM {}.issues").format(sql.Identifier(self.schema))
                )
                return {str(r[0]) for r in (cur.fetchall() or []) if r and r[0] is not None and str(r[0]) != ""}
        finally:
            self._safe_rollback()

    def get_state_metadata(self, source_key: str) -> dict[str, Any] | None:
        try:
            with self._conn.cursor() as cur:
                cur.execute(
                    sql.SQL(
                        """
                        SELECT watermark_utc, updated_at, last_run_issues, tier, is_partial, since_days, site_host
                        FROM {}._jirapipe_state
                        WHERE source_key = %s
                        """
                    ).format(sql.Identifier(self.schema)),
                    (_clean_json_str(_safe_str(source_key)),),
                )
                row = cur.fetchone()
                if not row:
                    return None
                wm = row[0]
                upd = row[1]
                return {
                    "watermark_utc": _normalize_utc(wm).isoformat() if isinstance(wm, datetime) else wm,
                    "updated_at": _normalize_utc(upd).isoformat() if isinstance(upd, datetime) else upd,
                    "last_run_issues": row[2],
                    "tier": row[3],
                    "is_partial": bool(row[4]) if row[4] is not None else False,
                    "since_days": row[5],
                    "site_host": row[6],
                }
        finally:
            self._safe_rollback()

    def get_watermark(self, source_key: str) -> datetime | None:
        try:
            with self._conn.cursor() as cur:
                cur.execute(
                    sql.SQL("SELECT watermark_utc FROM {}._jirapipe_state WHERE source_key = %s").format(
                        sql.Identifier(self.schema)
                    ),
                    (_clean_json_str(_safe_str(source_key)),),
                )
                row = cur.fetchone()
                if not row or row[0] is None:
                    return None
                dt = row[0]
                return _normalize_utc(dt)
        finally:
            self._safe_rollback()

    def save_watermark(
        self,
        source_key: str,
        watermark_utc: datetime,
        synced_issues: int,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        now = datetime.now(timezone.utc)
        meta = metadata or {}
        clean_source_key = _clean_json_str(_safe_str(source_key))
        if not clean_source_key.strip():
            raise ValueError("source_key must not be empty.")
        raw_tier = meta.get("tier")
        if raw_tier is None:
            tier = None
        elif isinstance(raw_tier, (bytes, bytearray)):
            tier = _clean_json_str(_encode_bytes_for_text(bytes(raw_tier)))
        else:
            tier = _clean_json_str(_safe_str(raw_tier))
        is_partial = bool(meta.get("is_partial", False))
        if isinstance(synced_issues, bool) or not isinstance(synced_issues, int):
            raise ValueError("synced_issues must be an integer.")
        if not (_PG_BIGINT_MIN <= synced_issues <= _PG_BIGINT_MAX):
            raise ValueError(f"synced_issues {_safe_str(synced_issues)} is out of BIGINT range.")
        since_days_val = meta.get("since_days")
        if since_days_val is None:
            since_days = None
        elif isinstance(since_days_val, bool) or not isinstance(since_days_val, int):
            raise ValueError("since_days metadata must be an integer.")
        elif not (_PG_BIGINT_MIN <= since_days_val <= _PG_BIGINT_MAX):
            raise ValueError(f"since_days {_safe_str(since_days_val)} is out of BIGINT range.")
        else:
            since_days = since_days_val
        raw_site_host = meta.get("site_host")
        if raw_site_host is None:
            site_host = None
        elif isinstance(raw_site_host, (bytes, bytearray)):
            site_host = _clean_json_str(_encode_bytes_for_text(bytes(raw_site_host)))
        else:
            site_host = _clean_json_str(_safe_str(raw_site_host))
        try:
            with self._conn.cursor() as cur:
                cur.execute(
                    sql.SQL(
                        """
                        INSERT INTO {}._jirapipe_state
                            (source_key, watermark_utc, updated_at, last_run_issues, tier, is_partial, since_days, site_host)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (source_key) DO UPDATE SET
                            watermark_utc = EXCLUDED.watermark_utc,
                            updated_at = EXCLUDED.updated_at,
                            last_run_issues = EXCLUDED.last_run_issues,
                            tier = EXCLUDED.tier,
                            is_partial = EXCLUDED.is_partial,
                            since_days = EXCLUDED.since_days,
                            site_host = EXCLUDED.site_host
                        """
                    ).format(sql.Identifier(self.schema)),
                    (
                        clean_source_key,
                        _normalize_utc(watermark_utc),
                        now,
                        synced_issues,
                        tier,
                        is_partial,
                        since_days,
                        site_host,
                    ),
                )
            self._conn.commit()
        except Exception:
            self._safe_rollback()
            raise

    def get_existing_columns(
        self,
        table_name: str,
        *,
        rollback_after: bool | None = None,
    ) -> dict[str, str]:
        do_rollback = (
            (not getattr(self, "_in_write_tx", False))
            if rollback_after is None
            else rollback_after
        )
        try:
            with self._conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT column_name, data_type
                    FROM information_schema.columns
                    WHERE table_schema = %s AND table_name = %s
                    """,
                    (self.schema, table_name),
                )
                return {str(name): str(dtype).upper() for name, dtype in cur.fetchall()}
        finally:
            if do_rollback:
                self._safe_rollback()

    def get_existing_column_constraints(
        self,
        table_name: str,
        *,
        rollback_after: bool | None = None,
    ) -> dict[str, tuple[str, int | None, int | None, int | None]]:
        do_rollback = (
            (not getattr(self, "_in_write_tx", False))
            if rollback_after is None
            else rollback_after
        )
        try:
            with self._conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT column_name, data_type, character_maximum_length, numeric_precision, numeric_scale
                    FROM information_schema.columns
                    WHERE table_schema = %s AND table_name = %s
                    """,
                    (self.schema, table_name),
                )
                out: dict[str, tuple[str, int | None, int | None, int | None]] = {}
                for row in cur.fetchall():
                    name = str(row[0])
                    dtype = str(row[1]).upper()
                    char_max = row[2] if len(row) > 2 else None
                    num_prec = row[3] if len(row) > 3 else None
                    num_scale = row[4] if len(row) > 4 else None
                    out[name] = (dtype, char_max, num_prec, num_scale)
                return out
        finally:
            if do_rollback:
                self._safe_rollback()

    def evolve_customfield_columns(
        self,
        customfield_types: dict[str, str],
        *,
        commit: bool = True,
    ) -> list[str]:
        if not customfield_types:
            return []
        prev_tx = getattr(self, "_in_write_tx", False)
        self._in_write_tx = True
        try:
            if "get_existing_columns" in self.__dict__:
                existing = self.get_existing_columns("issues")
                constraints: dict[str, tuple[str, int | None, int | None, int | None]] = {
                    k: (v, None, None, None) for k, v in existing.items()
                }
            else:
                constraints = self.get_existing_column_constraints("issues")
                existing = {k: v[0] for k, v in constraints.items()}
            added: list[str] = []
            with self._conn.cursor() as cur:
                for col_name, sql_type in sorted(customfield_types.items()):
                    if not CUSTOMFIELD_COL_RE.match(col_name):
                        raise ValueError(f"Unsafe customfield column name '{col_name}'.")
                    if sql_type not in ALLOWED_SQL_TYPES:
                        sql_type = "TEXT"
                    if col_name not in existing:
                        cur.execute(
                            sql.SQL("ALTER TABLE {}.issues ADD COLUMN IF NOT EXISTS {} {}").format(
                                sql.Identifier(self.schema),
                                sql.Identifier(col_name),
                                sql.SQL(sql_type),
                            )
                        )
                        added.append(col_name)
                    else:
                        ex_type, char_max, num_prec, num_scale = constraints[col_name]
                        expected_family = _EXPECTED_PG_TYPE_FAMILIES.get(sql_type, _TEXT_PG_TYPES)
                        if ex_type in {"CHARACTER", "CHARACTER VARYING"} and char_max is not None:
                            cur.execute(
                                sql.SQL("ALTER TABLE {}.issues ALTER COLUMN {} TYPE TEXT USING {}::TEXT").format(
                                    sql.Identifier(self.schema),
                                    sql.Identifier(col_name),
                                    sql.Identifier(col_name),
                                )
                            )
                            added.append(col_name)
                        elif ex_type == "NUMERIC" and (num_prec is not None or num_scale is not None) and sql_type == "DOUBLE PRECISION":
                            cur.execute(
                                sql.SQL("ALTER TABLE {}.issues ALTER COLUMN {} TYPE NUMERIC USING {}::NUMERIC").format(
                                    sql.Identifier(self.schema),
                                    sql.Identifier(col_name),
                                    sql.Identifier(col_name),
                                )
                            )
                            added.append(col_name)
                        elif sql_type == "DOUBLE PRECISION" and ex_type in {"SMALLINT", "INTEGER", "REAL"}:
                            cur.execute(
                                sql.SQL(
                                    "ALTER TABLE {}.issues ALTER COLUMN {} TYPE DOUBLE PRECISION USING {}::DOUBLE PRECISION"
                                ).format(
                                    sql.Identifier(self.schema),
                                    sql.Identifier(col_name),
                                    sql.Identifier(col_name),
                                )
                            )
                            added.append(col_name)
                        elif sql_type == "DOUBLE PRECISION" and ex_type == "BIGINT":
                            cur.execute(
                                sql.SQL(
                                    "ALTER TABLE {}.issues ALTER COLUMN {} TYPE NUMERIC USING {}::NUMERIC"
                                ).format(
                                    sql.Identifier(self.schema),
                                    sql.Identifier(col_name),
                                    sql.Identifier(col_name),
                                )
                            )
                            added.append(col_name)
                        elif ex_type not in _TEXT_PG_TYPES and ex_type in NARROWER_PG_TYPES and ex_type not in expected_family:
                            cur.execute(
                                sql.SQL("ALTER TABLE {}.issues ALTER COLUMN {} TYPE TEXT USING {}::TEXT").format(
                                    sql.Identifier(self.schema),
                                    sql.Identifier(col_name),
                                    sql.Identifier(col_name),
                                )
                            )
                            added.append(col_name)
            if commit:
                if added:
                    self._conn.commit()
                else:
                    self._safe_rollback()
            return added
        except Exception:
            self._safe_rollback()
            raise
        finally:
            self._in_write_tx = prev_tx

    def _upsert_rows(
        self,
        table_name: str,
        pk: str,
        columns: list[str],
        rows: list[dict[str, Any]],
        col_types: dict[str, str] | None = None,
    ) -> int:
        if not rows:
            return 0
        deduped_by_pk: dict[str, dict[str, Any]] = {}
        for row in rows:
            key = _pk_str(row.get(pk))
            if not key:
                continue
            deduped_by_pk[key] = row
        deduped_rows = list(deduped_by_pk.values())
        if not deduped_rows:
            return 0

        non_pk = [c for c in columns if c != pk]
        col_idents = sql.SQL(", ").join(sql.Identifier(c) for c in columns)
        placeholders = sql.SQL(", ").join(sql.Placeholder() for _ in columns)
        if non_pk:
            update_assignments = sql.SQL(", ").join(
                sql.SQL("{} = EXCLUDED.{}").format(sql.Identifier(c), sql.Identifier(c)) for c in non_pk
            )
            stmt = sql.SQL(
                "INSERT INTO {}.{} ({}) VALUES ({}) ON CONFLICT ({}) DO UPDATE SET {}"
            ).format(
                sql.Identifier(self.schema),
                sql.Identifier(table_name),
                col_idents,
                placeholders,
                sql.Identifier(pk),
                update_assignments,
            )
        else:
            stmt = sql.SQL(
                "INSERT INTO {}.{} ({}) VALUES ({}) ON CONFLICT ({}) DO NOTHING"
            ).format(
                sql.Identifier(self.schema),
                sql.Identifier(table_name),
                col_idents,
                placeholders,
                sql.Identifier(pk),
            )

        _numeric_pg_types = frozenset({"SMALLINT", "INTEGER", "BIGINT", "REAL", "DOUBLE PRECISION", "NUMERIC", "DECIMAL"})
        values = []
        for row in deduped_rows:
            tup: list[Any] = []
            for col in columns:
                val = row.get(col)
                pg_type = (col_types or {}).get(col, "")
                if val is not None:
                    if isinstance(val, datetime):
                        if pg_type in _numeric_pg_types or pg_type == "BOOLEAN":
                            val = None
                        else:
                            aware = _normalize_utc(val)
                            if pg_type == "DATE":
                                val = aware.date()
                            elif pg_type in _TEXT_PG_TYPES:
                                val = aware.isoformat()
                            elif pg_type in {"JSON", "JSONB"}:
                                val = _safe_json_dumps(aware.isoformat())
                            else:
                                val = aware
                    elif isinstance(val, float) and not math.isfinite(val) and pg_type not in _TEXT_PG_TYPES:
                        val = _pk_str(val) if (col == pk and not pg_type) else None
                    elif isinstance(val, Decimal) and not val.is_finite() and pg_type not in _TEXT_PG_TYPES:
                        val = _pk_str(val) if (col == pk and not pg_type) else None
                    elif pg_type in _numeric_pg_types and isinstance(val, bool):
                        val = None
                    elif pg_type in {"JSON", "JSONB"}:
                        val = _prepare_pg_json_value(val)
                    elif pg_type in _TEXT_PG_TYPES and isinstance(val, (dict, list, tuple)):
                        val = _safe_json_dumps(val, separators=(",", ":"), sort_keys=True)
                    elif pg_type in _TEXT_PG_TYPES and isinstance(val, (bytes, bytearray)):
                        val = _encode_bytes_for_text(bytes(val))
                    elif pg_type in _TEXT_PG_TYPES:
                        val = _clean_json_str(_safe_str(val))
                    elif col == pk and not pg_type and (
                        isinstance(val, (bytes, bytearray, dict, list, tuple))
                        or (isinstance(val, int) and not isinstance(val, bool) and val.bit_length() > 14280)
                    ):
                        val = _pk_str(val)
                    elif pg_type and isinstance(val, (bytes, bytearray, list, dict, tuple)):
                        val = None
                    elif pg_type in {"SMALLINT", "INTEGER", "BIGINT"} and isinstance(val, (float, Decimal)):
                        _bounds = {
                            "SMALLINT": (-32768, 32767),
                            "INTEGER": (-2147483648, 2147483647),
                            "BIGINT": (_PG_BIGINT_MIN, _PG_BIGINT_MAX),
                        }[pg_type]
                        if isinstance(val, float):
                            if math.isfinite(val) and val.is_integer():
                                ival = int(val)
                                val = ival if (_bounds[0] <= ival <= _bounds[1]) else None
                            else:
                                val = None
                        else:
                            if not val.is_finite():
                                val = None
                            else:
                                dn = _strip_trailing_zeros_exact(val)
                                nexp = dn.as_tuple().exponent
                                if isinstance(nexp, int) and nexp >= 0 and dn.adjusted() <= 20:
                                    ival = int(dn)
                                    val = ival if (_bounds[0] <= ival <= _bounds[1]) else None
                                else:
                                    val = None
                    elif (
                        pg_type == "SMALLINT"
                        and isinstance(val, int)
                        and not isinstance(val, bool)
                        and not (-32768 <= val <= 32767)
                    ):
                        val = None
                    elif (
                        pg_type == "INTEGER"
                        and isinstance(val, int)
                        and not isinstance(val, bool)
                        and not (-2147483648 <= val <= 2147483647)
                    ):
                        val = None
                    elif (
                        pg_type == "BIGINT"
                        and isinstance(val, int)
                        and not isinstance(val, bool)
                        and not (_PG_BIGINT_MIN <= val <= _PG_BIGINT_MAX)
                    ):
                        val = None
                    elif pg_type in {"SMALLINT", "INTEGER", "BIGINT"} and isinstance(val, str):
                        _bounds = {
                            "SMALLINT": (-32768, 32767),
                            "INTEGER": (-2147483648, 2147483647),
                            "BIGINT": (_PG_BIGINT_MIN, _PG_BIGINT_MAX),
                        }[pg_type]
                        m_int = _PG_STRICT_INT_RE.match(val.strip())
                        if m_int:
                            sign, digits = m_int.group(1), m_int.group(2).lstrip("0") or "0"
                            if len(digits) <= 45:
                                ival = int(sign + digits)
                                val = ival if (_bounds[0] <= ival <= _bounds[1]) else None
                            else:
                                val = None
                        else:
                            val = None
                    elif pg_type in {"SMALLINT", "INTEGER", "BIGINT"} and not isinstance(val, (int, float, Decimal, str)):
                        val = None
                    elif pg_type == "REAL" and not isinstance(val, str):
                        if isinstance(val, bool) or not isinstance(val, (int, float, Decimal)):
                            val = None
                        else:
                            try:
                                fval = float(val)
                                in_subnormal = (
                                    (not val.is_zero() if isinstance(val, Decimal) else False) is False
                                    if fval == 0.0
                                    else abs(fval) >= _PG_REAL_MIN_SUBNORMAL
                                )
                                val = (
                                    fval
                                    if (math.isfinite(fval) and abs(fval) <= _PG_REAL_MAX and in_subnormal)
                                    else None
                                )
                            except OverflowError:
                                val = None
                    elif pg_type == "DOUBLE PRECISION" and not isinstance(val, str):
                        if isinstance(val, bool) or not isinstance(val, (int, float, Decimal)):
                            val = None
                        else:
                            try:
                                fval = float(val)
                                if not math.isfinite(fval) or (
                                    fval == 0.0 and isinstance(val, Decimal) and not val.is_zero()
                                ):
                                    val = None
                                else:
                                    val = fval
                            except OverflowError:
                                val = None
                    elif pg_type in {"NUMERIC", "DECIMAL"} and isinstance(val, Decimal):
                        val = val if _is_valid_pg_json_decimal(val) else None
                    elif pg_type in {"NUMERIC", "DECIMAL"} and isinstance(val, int) and not isinstance(val, bool):
                        if val.bit_length() >= 435412 and abs(val) >= _PG_NUMERIC_INT_MAX:
                            val = None
                        elif val.bit_length() > 14280:
                            val = Decimal(val)
                    elif pg_type in {"NUMERIC", "DECIMAL"} and isinstance(val, float):
                        if math.isfinite(val):
                            dval = Decimal(str(val))
                            val = dval if _is_valid_pg_json_decimal(dval) else None
                        else:
                            val = None
                    elif pg_type in {"NUMERIC", "DECIMAL"} and not isinstance(val, str):
                        val = None
                    elif pg_type in {"REAL", "DOUBLE PRECISION"} and isinstance(val, str):
                        s_val = val.strip()
                        if not s_val or "_" in s_val or not s_val.isascii():
                            val = None
                        else:
                            try:
                                fval = float(s_val)
                                if not math.isfinite(fval):
                                    val = None
                                elif fval == 0.0:
                                    try:
                                        dval = Decimal(s_val)
                                    except (InvalidOperation, ValueError):
                                        val = None
                                    else:
                                        val = fval if (dval.is_finite() and dval.is_zero()) else None
                                else:
                                    in_rng = (
                                        abs(fval) <= _PG_REAL_MAX
                                        and abs(fval) >= _PG_REAL_MIN_SUBNORMAL
                                    ) if pg_type == "REAL" else True
                                    val = fval if in_rng else None
                            except (ValueError, OverflowError):
                                val = None
                    elif pg_type in {"NUMERIC", "DECIMAL"} and isinstance(val, str):
                        s_val = val.strip()
                        if not s_val or "_" in s_val or not s_val.isascii():
                            val = None
                        else:
                            try:
                                dval = Decimal(s_val)
                                val = dval if _is_valid_pg_json_decimal(dval) else None
                            except (InvalidOperation, ValueError):
                                val = None
                    elif pg_type == "BOOLEAN" and not isinstance(val, (bool, int, str)):
                        val = None
                    elif pg_type == "BOOLEAN" and isinstance(val, str):
                        low = val.strip().lower()
                        if low in {"true", "1", "yes"}:
                            val = True
                        elif low in {"false", "0", "no"}:
                            val = False
                        else:
                            val = None
                    elif pg_type == "BOOLEAN" and isinstance(val, int) and not isinstance(val, bool):
                        val = bool(val) if val in (0, 1) else None
                    elif pg_type == "DATE" and not isinstance(val, (date, datetime, str)):
                        val = None
                    elif pg_type == "DATE" and isinstance(val, str):
                        cand = val.strip()
                        if _PG_STRICT_DATE_RE.match(cand):
                            try:
                                date.fromisoformat(cand)
                                val = cand
                            except ValueError:
                                val = None
                        else:
                            val = None
                    elif (
                        pg_type in {"TIMESTAMP WITH TIME ZONE", "TIMESTAMPTZ", "TIMESTAMP WITHOUT TIME ZONE"}
                        and not isinstance(val, (datetime, date, str))
                    ):
                        val = None
                    elif (
                        pg_type in {"TIMESTAMP WITH TIME ZONE", "TIMESTAMPTZ", "TIMESTAMP WITHOUT TIME ZONE"}
                        and isinstance(val, str)
                    ):
                        val = parse_jira_timestamp(val)
                    elif isinstance(val, str):
                        val = _clean_json_str(val)
                tup.append(val)
            values.append(tuple(tup))

        with self._conn.cursor() as cur:
            cur.executemany(stmt, values)
        return len(deduped_rows)

    def write_batch(self, batch: SyncBatch) -> dict[str, int]:
        counts: dict[str, int] = {}
        prev_tx = getattr(self, "_in_write_tx", False)
        self._in_write_tx = True
        try:
            # Keep DDL and DML in the same transaction so rollback undoes both on error.
            self.evolve_customfield_columns(batch.customfield_types, commit=False)
            existing_issue_cols = self.get_existing_columns("issues")

            if batch.issues:
                base_cols = [c for c, _ in BASE_ISSUE_COLUMNS]
                base_col_types = {c: _base_type_from_col_def(t) for c, t in BASE_ISSUE_COLUMNS}
                merged_issue_types = {**base_col_types, **existing_issue_cols}
                # Include all existing customfield_* columns so cleared (None) fields update to NULL.
                dyn_cols = sorted(
                    k for k in existing_issue_cols.keys() if CUSTOMFIELD_COL_RE.match(k)
                )
                all_issue_cols = base_cols + dyn_cols
                counts["issues"] = self._upsert_rows(
                    "issues",
                    "issue_id",
                    all_issue_cols,
                    batch.issues,
                    col_types=merged_issue_types,
                )

            for table_name, (pk, col_defs) in TABLE_DEFINITIONS.items():
                if table_name == "issues":
                    continue
                rows = getattr(batch, table_name, [])
                if rows:
                    cols = [c for c, _ in col_defs]
                    col_types = {c: _base_type_from_col_def(t) for c, t in col_defs}
                    counts[table_name] = self._upsert_rows(
                        table_name,
                        pk,
                        cols,
                        rows,
                        col_types=col_types,
                    )

            self._conn.commit()
        except Exception:
            self._safe_rollback()
            raise
        finally:
            self._in_write_tx = prev_tx
        return counts
