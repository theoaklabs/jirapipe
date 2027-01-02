"""Snowflake destination writer supporting RSA key-pair auth, schema evolution, and single-pass MERGE."""

from __future__ import annotations

import math
import re
import sys
import uuid
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization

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

_SF_INT_MAX = 10**38 - 1
_SF_INT_MIN = -_SF_INT_MAX
_SF_NUMBER_RE = re.compile(r"\A(?:NUMBER|NUMERIC|DECIMAL|FIXED)(?:\(\s*(\d+)\s*(?:,\s*(\d+)\s*)?\))?\Z", re.ASCII)
_STRICT_INT_STR_RE = re.compile(r"\A([+-]?)([0-9]+)\Z", re.ASCII)
_SF_TYPE_ALIASES: dict[str, str] = {
    "TEXT": "VARCHAR",
    "FLOAT": "DOUBLE",
    "FLOAT4": "DOUBLE",
    "FLOAT8": "DOUBLE",
    "DOUBLE PRECISION": "DOUBLE",
    "REAL": "DOUBLE",
    "SMALLINT": "BIGINT",
    "TINYINT": "BIGINT",
    "BYTEINT": "BIGINT",
    "BOOL": "BOOLEAN",
    "DATETIME": "TIMESTAMP_NTZ",
}


def _parse_strict_sf_int_str(raw: str) -> int | None:
    s_val = raw.strip()
    m = _STRICT_INT_STR_RE.match(s_val)
    if not m:
        return None
    sign, digits = m.group(1), m.group(2).lstrip("0") or "0"
    if len(digits) > 45:
        return None
    iv = int(sign + digits)
    return iv if (_SF_INT_MIN <= iv <= _SF_INT_MAX) else None


def _serialize_sf_number(val: Any, p: int, s: int) -> int | Decimal | None:
    if isinstance(val, bool) or not (1 <= p <= 38) or not (0 <= s <= p):
        return None
    if isinstance(val, (bool, bytes, bytearray)):
        return None
    if isinstance(val, int):
        if val.bit_length() > 130:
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
    if d.is_zero():
        return 0 if s == 0 else Decimal("0")
    int_digits = p - s
    adj = d.adjusted()
    if adj >= int_digits:
        return None
    if s == 0:
        if adj < 0 or adj >= p:
            return None
        dn = _strip_trailing_zeros_exact(d)
        nexp = dn.as_tuple().exponent
        if not isinstance(nexp, int) or nexp < 0:
            return None
        iv = int(dn)
        limit = 10**p - 1
        return iv if (-limit <= iv <= limit) else None
    if adj < -s:
        return None
    exp = d.as_tuple().exponent
    if isinstance(exp, int) and exp >= -s:
        return d
    dn = _strip_trailing_zeros_exact(d)
    nexp = dn.as_tuple().exponent
    return dn if (isinstance(nexp, int) and nexp >= -s) else None


def _sf_decimal_to_int(val: Decimal) -> int | None:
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
    return iv if (_SF_INT_MIN <= iv <= _SF_INT_MAX) else None

SF_IDENT_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_$]{0,254}\Z")
_STRICT_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)

SQL_TO_SF_TYPE: dict[str, str] = {
    "TEXT": "VARCHAR",
    "DOUBLE PRECISION": "DOUBLE",
    "BOOLEAN": "BOOLEAN",
    "TIMESTAMPTZ": "TIMESTAMP_TZ",
    "DATE": "DATE",
    "JSONB": "VARCHAR",
}

SF_TABLE_SCHEMAS: dict[str, tuple[str, list[tuple[str, str]]]] = {
    "issues": (
        "issue_id",
        [
            ("issue_id", "VARCHAR"),
            ("issue_key", "VARCHAR"),
            ("project_key", "VARCHAR"),
            ("project_name", "VARCHAR"),
            ("issue_type", "VARCHAR"),
            ("is_subtask", "BOOLEAN"),
            ("status_name", "VARCHAR"),
            ("status_category", "VARCHAR"),
            ("priority_name", "VARCHAR"),
            ("resolution_name", "VARCHAR"),
            ("summary", "VARCHAR"),
            ("description_text", "VARCHAR"),
            ("assignee_account_id", "VARCHAR"),
            ("assignee_display_name", "VARCHAR"),
            ("reporter_account_id", "VARCHAR"),
            ("reporter_display_name", "VARCHAR"),
            ("parent_key", "VARCHAR"),
            ("sprint_id", "VARCHAR"),
            ("due_date", "VARCHAR"),
            ("labels_json", "VARCHAR"),
            ("custom_fields_json", "VARCHAR"),
            ("created_at", "TIMESTAMP_TZ"),
            ("updated_at", "TIMESTAMP_TZ"),
            ("resolved_at", "TIMESTAMP_TZ"),
            ("synced_at", "TIMESTAMP_TZ"),
        ],
    ),
    "issue_field_history": (
        "history_id",
        [
            ("history_id", "VARCHAR"),
            ("issue_id", "VARCHAR"),
            ("issue_key", "VARCHAR"),
            ("field_id", "VARCHAR"),
            ("field_name", "VARCHAR"),
            ("from_value", "VARCHAR"),
            ("from_string", "VARCHAR"),
            ("to_value", "VARCHAR"),
            ("to_string", "VARCHAR"),
            ("author_account_id", "VARCHAR"),
            ("author_display_name", "VARCHAR"),
            ("changed_at", "TIMESTAMP_TZ"),
            ("is_initial_state", "BOOLEAN"),
            ("synced_at", "TIMESTAMP_TZ"),
        ],
    ),
    "sprints": (
        "sprint_id",
        [
            ("sprint_id", "VARCHAR"),
            ("name", "VARCHAR"),
            ("state", "VARCHAR"),
            ("board_id", "VARCHAR"),
            ("goal", "VARCHAR"),
            ("start_date", "TIMESTAMP_TZ"),
            ("end_date", "TIMESTAMP_TZ"),
            ("complete_date", "TIMESTAMP_TZ"),
            ("synced_at", "TIMESTAMP_TZ"),
        ],
    ),
    "worklogs": (
        "worklog_id",
        [
            ("worklog_id", "VARCHAR"),
            ("issue_id", "VARCHAR"),
            ("issue_key", "VARCHAR"),
            ("author_account_id", "VARCHAR"),
            ("author_display_name", "VARCHAR"),
            ("time_spent_seconds", "BIGINT"),
            ("comment_text", "VARCHAR"),
            ("started_at", "TIMESTAMP_TZ"),
            ("updated_at", "TIMESTAMP_TZ"),
            ("synced_at", "TIMESTAMP_TZ"),
        ],
    ),
    "custom_fields": (
        "field_id",
        [
            ("field_id", "VARCHAR"),
            ("name", "VARCHAR"),
            ("schema_type", "VARCHAR"),
            ("schema_custom", "VARCHAR"),
            ("is_array", "BOOLEAN"),
            ("synced_at", "TIMESTAMP_TZ"),
        ],
    ),
    "jsm_sla_cycles": (
        "sla_cycle_id",
        [
            ("sla_cycle_id", "VARCHAR"),
            ("issue_id", "VARCHAR"),
            ("issue_key", "VARCHAR"),
            ("sla_name", "VARCHAR"),
            ("is_completed", "BOOLEAN"),
            ("breached", "BOOLEAN"),
            ("paused", "BOOLEAN"),
            ("elapsed_millis", "BIGINT"),
            ("goal_millis", "BIGINT"),
            ("start_time", "TIMESTAMP_TZ"),
            ("stop_time", "TIMESTAMP_TZ"),
            ("synced_at", "TIMESTAMP_TZ"),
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


def load_snowflake_private_key_der(
    private_key_path: str | Path | None = None,
    private_key_pem: str | None = None,
    passphrase: str | None = None,
) -> bytes:
    """Load an RSA private key (PEM) and serialize to unencrypted PKCS8 DER bytes for Snowflake."""
    raw = (
        Path(private_key_path).read_bytes()
        if private_key_path
        else (private_key_pem or "").replace("\\r\\n", "\n").replace("\\n", "\n").encode("utf-8")
    )
    if not raw.strip():
        raise ValueError("Missing Snowflake private key content.")
    pwd = passphrase.encode("utf-8") if passphrase else None
    key = serialization.load_pem_private_key(raw, password=pwd)
    return key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _validate_ident(name: str, label: str) -> str:
    if not isinstance(name, str) or not SF_IDENT_RE.match(name):
        raise ValueError(f"Invalid Snowflake {label} identifier '{name}'.")
    return name


def _serialize_sf_val(val: Any, dtype: str = "VARCHAR") -> Any:
    if val is None:
        return None
    norm_type = (dtype or "VARCHAR").strip().upper()
    norm_type = _SF_TYPE_ALIASES.get(norm_type, norm_type)
    if norm_type in {"DOUBLE", "FLOAT"}:
        if isinstance(val, (bool, bytes, bytearray)):
            return None
        s_val: str | None = None
        if isinstance(val, str):
            s_val = val.strip()
            if not s_val or "_" in s_val or not s_val.isascii():
                return None
        try:
            fval = float(s_val if s_val is not None else val)
            if not math.isfinite(fval):
                return None
            if fval == 0.0:
                if isinstance(val, Decimal) and not val.is_zero():
                    return None
                if s_val is not None:
                    try:
                        dval = Decimal(s_val)
                    except (InvalidOperation, ValueError):
                        return None
                    if not dval.is_finite() or not dval.is_zero():
                        return None
            return fval
        except (TypeError, ValueError, OverflowError):
            return None
    num_match = _SF_NUMBER_RE.match(norm_type)
    if num_match is not None:
        p = int(num_match.group(1)) if num_match.group(1) is not None else 38
        s = int(num_match.group(2)) if num_match.group(2) is not None else 0
        return _serialize_sf_number(val, p, s)
    if norm_type in {"BIGINT", "INT", "INTEGER"}:
        if isinstance(val, (bool, bytes, bytearray)):
            return None
        if isinstance(val, float):
            if math.isfinite(val) and val.is_integer():
                iv = int(val)
                return iv if (_SF_INT_MIN <= iv <= _SF_INT_MAX) else None
            return None
        if isinstance(val, Decimal):
            return _sf_decimal_to_int(val)
        if isinstance(val, str):
            return _parse_strict_sf_int_str(val)
        try:
            iv = int(val)
            return iv if (_SF_INT_MIN <= iv <= _SF_INT_MAX) else None
        except (TypeError, ValueError, OverflowError):
            return None
    if norm_type == "BOOLEAN":
        if isinstance(val, bool):
            return val
        if isinstance(val, int) and val in (0, 1):
            return bool(val)
        if isinstance(val, str):
            low = val.strip().lower()
            if low in {"true", "1", "yes"}:
                return True
            if low in {"false", "0", "no"}:
                return False
            return None
        return None
    if norm_type == "DATE":
        if isinstance(val, datetime):
            return _normalize_utc(val).date().isoformat()
        if isinstance(val, date):
            return val.isoformat()
        cand = _safe_str(val).strip()
        if _STRICT_DATE_RE.match(cand):
            try:
                date.fromisoformat(cand)
                return cand
            except ValueError:
                return None
        return None
    if norm_type.startswith("TIMESTAMP"):
        if isinstance(val, datetime):
            return _normalize_utc(val).isoformat()
        parsed_ts = parse_jira_timestamp(_safe_str(val))
        return parsed_ts.isoformat() if parsed_ts is not None else None
    if isinstance(val, datetime):
        return _normalize_utc(val).isoformat()
    if isinstance(val, (dict, list, tuple)):
        return _safe_json_dumps(val, separators=(",", ":"), sort_keys=True)
    if isinstance(val, (bytes, bytearray)):
        return _encode_bytes_for_text(bytes(val))
    return _clean_json_str(_safe_str(val))


class SnowflakeDestination:
    """Idempotent Snowflake destination with RSA key-pair auth and single-pass MERGE.

    All identifiers are normalized to UPPERCASE so unquoted SQL starter pack queries
    work out of the box in Snowflake.
    """

    def __init__(
        self,
        account: str,
        user: str,
        database: str,
        schema: str = "PUBLIC",
        warehouse: str | None = None,
        role: str | None = None,
        password: str | None = None,
        private_key_path: str | None = None,
        private_key_pem: str | None = None,
        private_key_passphrase: str | None = None,
        conn: Any = None,
        deferred_merge: bool = True,
    ) -> None:
        self.database = _validate_ident(database, "database").upper()
        self.schema = _validate_ident(schema, "schema").upper()
        if warehouse:
            _validate_ident(warehouse, "warehouse")
        if role:
            _validate_ident(role, "role")

        self.deferred_merge = deferred_merge
        self.defers_commit = deferred_merge
        self._pending_rows: dict[str, list[dict[str, Any]]] = {}
        self._pending_customfield_types: dict[str, str] = {}
        self._owns_conn = conn is None

        if conn is not None:
            self.conn = conn
        else:
            if not (account and account.strip()):
                raise ValueError("Snowflake account must not be empty.")
            if not (user and user.strip()):
                raise ValueError("Snowflake user must not be empty.")
            import snowflake.connector  # lazy import so base image remains lean if Snowflake unused

            connect_kwargs: dict[str, Any] = {
                "account": account.strip(),
                "user": user.strip(),
                "database": self.database,
                "schema": self.schema,
            }
            if warehouse:
                connect_kwargs["warehouse"] = warehouse.upper()
            if role:
                connect_kwargs["role"] = role.upper()
            if private_key_path or private_key_pem:
                connect_kwargs["private_key"] = load_snowflake_private_key_der(
                    private_key_path=private_key_path,
                    private_key_pem=private_key_pem,
                    passphrase=private_key_passphrase,
                )
            elif password:
                connect_kwargs["password"] = password
            else:
                raise ValueError("Snowflake requires either private key (--sf-private-key-path) or --sf-password.")

            self.conn = snowflake.connector.connect(**connect_kwargs)

        self._issue_columns: dict[str, str] = {col: dtype for col, dtype in SF_TABLE_SCHEMAS["issues"][1]}
        try:
            self.ensure_schema()
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        if self._owns_conn and self.conn is not None:
            self.conn.close()

    def __enter__(self) -> "SnowflakeDestination":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _safe_commit(self) -> None:
        commit_fn = getattr(self.conn, "commit", None)
        if callable(commit_fn):
            commit_fn()

    def _safe_rollback(self) -> None:
        rollback_fn = getattr(self.conn, "rollback", None)
        if callable(rollback_fn):
            try:
                rollback_fn()
            except Exception:
                pass

    def _fq(self, table_name: str) -> str:
        return f'"{self.database}"."{self.schema}"."{table_name.upper()}"'

    def ensure_schema(self) -> None:
        cur = self.conn.cursor()
        try:
            cur.execute(f'CREATE SCHEMA IF NOT EXISTS "{self.database}"."{self.schema}"')
            for table_name, (pk, cols) in SF_TABLE_SCHEMAS.items():
                col_defs = ", ".join(
                    f'"{c.upper()}" {dtype}' + (" PRIMARY KEY" if c == pk else "") for c, dtype in cols
                )
                cur.execute(f"CREATE TABLE IF NOT EXISTS {self._fq(table_name)} ({col_defs})")
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self._fq("_JIRAPIPE_STATE")} (
                    "SOURCE_KEY" VARCHAR PRIMARY KEY,
                    "WATERMARK_UTC" TIMESTAMP_TZ NOT NULL,
                    "UPDATED_AT" TIMESTAMP_TZ NOT NULL,
                    "LAST_RUN_ISSUES" BIGINT NOT NULL,
                    "TIER" VARCHAR,
                    "IS_PARTIAL" BOOLEAN,
                    "SINCE_DAYS" BIGINT,
                    "SITE_HOST" VARCHAR
                )
                """
            )
            for col_name, col_type in (
                ("TIER", "VARCHAR"),
                ("IS_PARTIAL", "BOOLEAN"),
                ("SINCE_DAYS", "BIGINT"),
                ("SITE_HOST", "VARCHAR"),
            ):
                cur.execute(
                    f'ALTER TABLE {self._fq("_JIRAPIPE_STATE")} ADD COLUMN IF NOT EXISTS "{col_name}" {col_type}'
                )
            cur.execute(
                f"""
                SELECT COLUMN_NAME, DATA_TYPE, NUMERIC_PRECISION, NUMERIC_SCALE
                FROM "{self.database}".INFORMATION_SCHEMA.COLUMNS
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                """,
                (self.schema, "ISSUES"),
            )
            for row in cur.fetchall() or []:
                col_name = str(row[0]).lower()
                dtype = str(row[1]).upper()
                if dtype in {"NUMBER", "NUMERIC", "DECIMAL", "FIXED"}:
                    if len(row) >= 4 and row[2] is not None and row[3] is not None:
                        dtype = f"NUMBER({int(row[2])},{int(row[3])})"
                    else:
                        dtype = "DOUBLE"
                else:
                    dtype = _SF_TYPE_ALIASES.get(dtype, dtype)
                self._issue_columns[col_name] = dtype
            self._safe_commit()
        except Exception:
            self._safe_rollback()
            raise
        finally:
            cur.close()

    def evolve_customfield_columns(self, customfield_types: dict[str, str]) -> None:
        cur = self.conn.cursor()
        pending_cols: dict[str, str] = {}
        try:
            for col_name, sql_type in sorted(customfield_types.items()):
                if not CUSTOMFIELD_COL_RE.match(col_name):
                    raise ValueError(f"Unsafe customfield column name '{col_name}'.")
                sf_type = SQL_TO_SF_TYPE.get(sql_type, "VARCHAR")
                if col_name not in self._issue_columns:
                    cur.execute(
                        f'ALTER TABLE {self._fq("ISSUES")} ADD COLUMN IF NOT EXISTS "{col_name.upper()}" {sf_type}'
                    )
                    pending_cols[col_name] = sf_type
                else:
                    ex_type = self._issue_columns[col_name]
                    if ex_type != sf_type and ex_type != "VARCHAR":
                        print(
                            f"[JiraPipe] WARNING: Snowflake column '{col_name}' is {ex_type} but incoming batch has {sf_type}; "
                            "incompatible values may be stored as NULL or lose precision.",
                            file=sys.stderr,
                        )
            self._safe_commit()
            self._issue_columns.update(pending_cols)
        except Exception:
            self._safe_rollback()
            raise
        finally:
            cur.close()

    def list_source_keys(self) -> list[str]:
        cur = self.conn.cursor()
        try:
            cur.execute(f'SELECT "SOURCE_KEY" FROM {self._fq("_JIRAPIPE_STATE")}')
            return [str(r[0]) for r in (cur.fetchall() or []) if r and r[0] is not None]
        finally:
            cur.close()

    def get_existing_issue_ids(self) -> set[str]:
        cur = self.conn.cursor()
        try:
            cur.execute(f'SELECT "ISSUE_ID" FROM {self._fq("ISSUES")}')
            return {str(r[0]) for r in (cur.fetchall() or []) if r and r[0] is not None and str(r[0]) != ""}
        finally:
            cur.close()

    def get_state_metadata(self, source_key: str) -> dict[str, Any] | None:
        cur = self.conn.cursor()
        try:
            cur.execute(
                f"""
                SELECT "WATERMARK_UTC", "UPDATED_AT", "LAST_RUN_ISSUES", "TIER", "IS_PARTIAL", "SINCE_DAYS", "SITE_HOST"
                FROM {self._fq("_JIRAPIPE_STATE")}
                WHERE "SOURCE_KEY" = %s
                LIMIT 1
                """,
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
            cur.close()

    def get_watermark(self, source_key: str) -> datetime | None:
        cur = self.conn.cursor()
        try:
            cur.execute(
                f'SELECT "WATERMARK_UTC" FROM {self._fq("_JIRAPIPE_STATE")} WHERE "SOURCE_KEY" = %s LIMIT 1',
                (_clean_json_str(_safe_str(source_key)),),
            )
            row = cur.fetchone()
            if not row or not row[0]:
                return None
            val = row[0]
            if isinstance(val, datetime):
                return _normalize_utc(val)
            return parse_jira_timestamp(_safe_str(val))
        finally:
            cur.close()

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
        if not (_SF_INT_MIN <= synced_issues <= _SF_INT_MAX):
            raise ValueError(f"synced_issues {_safe_str(synced_issues)} is out of NUMBER(38,0) range.")
        since_days_val = meta.get("since_days")
        if since_days_val is None:
            since_days = None
        elif isinstance(since_days_val, bool) or not isinstance(since_days_val, int):
            raise ValueError("since_days metadata must be an integer.")
        elif not (_SF_INT_MIN <= since_days_val <= _SF_INT_MAX):
            raise ValueError(f"since_days {_safe_str(since_days_val)} is out of NUMBER(38,0) range.")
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
        cols = [
            ("source_key", "VARCHAR"),
            ("watermark_utc", "TIMESTAMP_TZ"),
            ("updated_at", "TIMESTAMP_TZ"),
            ("last_run_issues", "BIGINT"),
            ("tier", "VARCHAR"),
            ("is_partial", "BOOLEAN"),
            ("since_days", "BIGINT"),
            ("site_host", "VARCHAR"),
        ]
        self._merge_table("_jirapipe_state", "source_key", cols, [row])

    def _merge_table(
        self,
        table_name: str,
        pk: str,
        cols: list[tuple[str, str]],
        rows: list[dict[str, Any]],
    ) -> int:
        if not rows:
            return 0
        deduped_by_pk: dict[str, dict[str, Any]] = {}
        for r in rows:
            pk_key = _extract_pk_ci(r, pk)
            if not pk_key:
                continue
            deduped_by_pk[pk_key] = r
        deduped = list(deduped_by_pk.values())
        if not deduped:
            return 0

        stg_name = f"STG_{table_name.upper()}_{uuid.uuid4().hex[:8].upper()}"
        stg_fq = self._fq(stg_name)
        pk_up = pk.upper().replace('"', '""')
        col_defs = ", ".join(f'"{c.upper().replace(chr(34), chr(34) * 2)}" {dtype}' for c, dtype in cols)
        col_names = [c for c, _ in cols]
        col_list = ", ".join(f'"{c.upper().replace(chr(34), chr(34) * 2)}"' for c in col_names)
        placeholders = ", ".join(["%s"] * len(col_names))
        non_pk = [c for c in col_names if c.lower() != pk.lower()]
        update_set = ", ".join(
            f'T."{c.upper().replace(chr(34), chr(34) * 2)}" = S."{c.upper().replace(chr(34), chr(34) * 2)}"'
            for c in non_pk
        )
        insert_vals = ", ".join(f'S."{c.upper().replace(chr(34), chr(34) * 2)}"' for c in col_names)
        chunk_size = max(1, min(1000, 100_000 // max(1, len(col_names))))

        def _is_nonempty_pk_val(v: Any) -> bool:
            return bool(_pk_str(v))

        pk_low = pk.lower()
        cur = self.conn.cursor()
        try:
            cur.execute(f"CREATE OR REPLACE TEMPORARY TABLE {stg_fq} ({col_defs})")
            values = []
            for r in deduped:
                lower_row: dict[str, Any] = {}
                lower_nonempty_row: dict[str, Any] = {}
                lower_nonempty_pk: dict[str, Any] = {}
                for k, v in r.items():
                    kl = _safe_str(k).lower()
                    lower_row.setdefault(kl, v)
                    if v is not None and (not isinstance(v, str) or _clean_json_str(v).strip() != ""):
                        lower_nonempty_row.setdefault(kl, v)
                    if kl == pk_low and _is_nonempty_pk_val(v):
                        lower_nonempty_pk.setdefault(kl, v)
                row_vals = []
                for c, dtype in cols:
                    c_low = c.lower()
                    if c_low == pk_low:
                        if pk in r and _is_nonempty_pk_val(r[pk]):
                            val = r[pk]
                        elif c_low in lower_nonempty_pk:
                            val = lower_nonempty_pk[c_low]
                        else:
                            val = r.get(c, lower_row.get(c_low))
                    elif (
                        c in r
                        and r[c] is not None
                        and (not isinstance(r[c], str) or _clean_json_str(r[c]).strip() != "")
                    ):
                        val = r[c]
                    elif c_low in lower_nonempty_row:
                        val = lower_nonempty_row[c_low]
                    else:
                        val = r.get(c)
                        if val is None:
                            val = lower_row.get(c_low)
                    row_vals.append(_serialize_sf_val(val, dtype))
                values.append(tuple(row_vals))
            insert_sql = f"INSERT INTO {stg_fq} ({col_list}) VALUES ({placeholders})"
            for idx in range(0, len(values), chunk_size):
                cur.executemany(insert_sql, values[idx : idx + chunk_size])
            matched_clause = (
                f"WHEN MATCHED THEN UPDATE SET {update_set}" if non_pk else ""
            )
            cur.execute(
                f"""
                MERGE INTO {self._fq(table_name)} AS T
                USING {stg_fq} AS S
                ON T."{pk_up}" = S."{pk_up}"
                {matched_clause}
                WHEN NOT MATCHED THEN INSERT ({col_list}) VALUES ({insert_vals})
                """
            )
            self._safe_commit()
        except Exception:
            self._safe_rollback()
            raise
        finally:
            try:
                cur.execute(f"DROP TABLE IF EXISTS {stg_fq}")
            except Exception as exc:
                print(
                    f"[JiraPipe] WARNING: Failed to drop Snowflake staging table '{stg_fq}': {exc}",
                    file=sys.stderr,
                )
            cur.close()
        return len(deduped)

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
            for table_name, (pk, _) in SF_TABLE_SCHEMAS.items():
                if table_name == "issues":
                    continue
                rows = [r for r in getattr(batch, table_name, []) if _extract_pk_ci(r, pk)]
                if rows:
                    self._pending_rows.setdefault(table_name, []).extend(rows)
                    counts[table_name] = len(rows)
            return counts

        self.evolve_customfield_columns(batch.customfield_types)
        if batch.issues:
            issue_cols = list(self._issue_columns.items())
            counts["issues"] = self._merge_table("issues", "issue_id", issue_cols, batch.issues)
        for table_name, (pk, cols) in SF_TABLE_SCHEMAS.items():
            if table_name == "issues":
                continue
            rows = getattr(batch, table_name, [])
            if rows:
                counts[table_name] = self._merge_table(table_name, pk, cols, rows)
        return counts

    def finalize(self) -> None:
        """Evolve dynamic columns and execute one staging MERGE per table."""
        if not self._pending_rows:
            self._pending_customfield_types.clear()
            return
        try:
            self.evolve_customfield_columns(self._pending_customfield_types)
            issue_rows = self._pending_rows.get("issues", [])
            if issue_rows:
                issue_cols = list(self._issue_columns.items())
                self._merge_table("issues", "issue_id", issue_cols, issue_rows)
            for table_name, (pk, cols) in SF_TABLE_SCHEMAS.items():
                if table_name == "issues":
                    continue
                rows = self._pending_rows.get(table_name, [])
                if rows:
                    self._merge_table(table_name, pk, cols, rows)
        finally:
            self._pending_rows.clear()
            self._pending_customfield_types.clear()
