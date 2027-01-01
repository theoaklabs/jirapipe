"""Snowflake destination writer supporting RSA key-pair auth, schema evolution, and single-pass MERGE."""

from __future__ import annotations

import math
import re
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization

from jirapipe.transform import CUSTOMFIELD_COL_RE, SyncBatch, parse_jira_timestamp

SF_IDENT_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_$]{0,254}\Z")
_STRICT_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")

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


def load_snowflake_private_key_der(
    private_key_path: str | Path | None = None,
    private_key_pem: str | None = None,
    passphrase: str | None = None,
) -> bytes:
    """Load an RSA private key (PEM) and serialize to unencrypted PKCS8 DER bytes for Snowflake."""
    raw = (
        Path(private_key_path).read_bytes()
        if private_key_path
        else (private_key_pem or "").replace("\\n", "\n").encode("utf-8")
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
    if norm_type in {"DOUBLE", "FLOAT", "NUMBER"}:
        if isinstance(val, bool):
            return None
        try:
            fval = float(val)
            return fval if math.isfinite(fval) else None
        except (TypeError, ValueError):
            return None
    if norm_type in {"BIGINT", "INT", "INTEGER"}:
        if isinstance(val, bool):
            return None
        try:
            return int(val)
        except (TypeError, ValueError):
            return None
    if norm_type == "BOOLEAN":
        if isinstance(val, bool):
            return val
        if isinstance(val, str):
            low = val.strip().lower()
            if low in {"true", "1", "yes"}:
                return True
            if low in {"false", "0", "no"}:
                return False
            return None
        return bool(val)
    if norm_type == "DATE":
        if isinstance(val, datetime):
            return val.date().isoformat()
        if isinstance(val, date):
            return val.isoformat()
        cand = str(val).strip()
        if _STRICT_DATE_RE.match(cand):
            try:
                date.fromisoformat(cand)
                return cand
            except ValueError:
                return None
        return None
    if norm_type.startswith("TIMESTAMP"):
        if isinstance(val, datetime):
            aware = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
            return aware.isoformat()
        parsed_ts = parse_jira_timestamp(str(val))
        return parsed_ts.isoformat() if parsed_ts is not None else None
    if isinstance(val, datetime):
        aware = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
        return aware.isoformat()
    return val if isinstance(val, str) else str(val)


class SnowflakeDestination:
    """Idempotent Snowflake destination with RSA key-pair auth and single-pass MERGE."""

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
        self.database = _validate_ident(database, "database")
        self.schema = _validate_ident(schema, "schema")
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
                connect_kwargs["warehouse"] = warehouse
            if role:
                connect_kwargs["role"] = role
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
        self.ensure_schema()

    def close(self) -> None:
        if self._owns_conn and self.conn is not None:
            self.conn.close()

    def __enter__(self) -> "SnowflakeDestination":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _fq(self, table_name: str) -> str:
        return f'"{self.database}"."{self.schema}"."{table_name}"'

    def ensure_schema(self) -> None:
        cur = self.conn.cursor()
        try:
            cur.execute(f'CREATE SCHEMA IF NOT EXISTS "{self.database}"."{self.schema}"')
            for table_name, (pk, cols) in SF_TABLE_SCHEMAS.items():
                col_defs = ", ".join(
                    f'"{c}" {dtype}' + (" PRIMARY KEY" if c == pk else "") for c, dtype in cols
                )
                cur.execute(f"CREATE TABLE IF NOT EXISTS {self._fq(table_name)} ({col_defs})")
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self._fq("_jirapipe_state")} (
                    "source_key" VARCHAR PRIMARY KEY,
                    "watermark_utc" TIMESTAMP_TZ NOT NULL,
                    "updated_at" TIMESTAMP_TZ NOT NULL,
                    "last_run_issues" BIGINT NOT NULL,
                    "tier" VARCHAR,
                    "is_partial" BOOLEAN,
                    "since_days" BIGINT,
                    "site_host" VARCHAR
                )
                """
            )
            for col_name, col_type in (
                ("tier", "VARCHAR"),
                ("is_partial", "BOOLEAN"),
                ("since_days", "BIGINT"),
                ("site_host", "VARCHAR"),
            ):
                cur.execute(
                    f'ALTER TABLE {self._fq("_jirapipe_state")} ADD COLUMN IF NOT EXISTS "{col_name}" {col_type}'
                )
            cur.execute(
                """
                SELECT column_name, data_type
                FROM information_schema.columns
                WHERE table_catalog = %s AND table_schema = %s AND LOWER(table_name) = 'issues'
                """,
                (self.database, self.schema),
            )
            for col_name, dtype in cur.fetchall() or []:
                self._issue_columns[str(col_name).lower()] = str(dtype)
        finally:
            cur.close()

    def evolve_customfield_columns(self, customfield_types: dict[str, str]) -> None:
        cur = self.conn.cursor()
        try:
            for col_name, sql_type in sorted(customfield_types.items()):
                if not CUSTOMFIELD_COL_RE.match(col_name):
                    raise ValueError(f"Unsafe customfield column name '{col_name}'.")
                sf_type = SQL_TO_SF_TYPE.get(sql_type, "VARCHAR")
                if col_name not in self._issue_columns:
                    cur.execute(
                        f'ALTER TABLE {self._fq("issues")} ADD COLUMN IF NOT EXISTS "{col_name}" {sf_type}'
                    )
                    self._issue_columns[col_name] = sf_type
        finally:
            cur.close()

    def list_source_keys(self) -> list[str]:
        cur = self.conn.cursor()
        try:
            cur.execute(f'SELECT "source_key" FROM {self._fq("_jirapipe_state")}')
            return [str(r[0]) for r in (cur.fetchall() or []) if r and r[0] is not None]
        finally:
            cur.close()

    def get_state_metadata(self, source_key: str) -> dict[str, Any] | None:
        cur = self.conn.cursor()
        try:
            cur.execute(
                f"""
                SELECT "watermark_utc", "updated_at", "last_run_issues", "tier", "is_partial", "since_days", "site_host"
                FROM {self._fq("_jirapipe_state")}
                WHERE "source_key" = %s
                LIMIT 1
                """,
                (source_key,),
            )
            row = cur.fetchone()
            if not row:
                return None
            wm = row[0]
            upd = row[1]
            return {
                "watermark_utc": (
                    (wm.astimezone(timezone.utc) if wm.tzinfo else wm.replace(tzinfo=timezone.utc)).isoformat()
                    if isinstance(wm, datetime)
                    else wm
                ),
                "updated_at": (
                    (upd.astimezone(timezone.utc) if upd.tzinfo else upd.replace(tzinfo=timezone.utc)).isoformat()
                    if isinstance(upd, datetime)
                    else upd
                ),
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
                f'SELECT "watermark_utc" FROM {self._fq("_jirapipe_state")} WHERE "source_key" = %s LIMIT 1',
                (source_key,),
            )
            row = cur.fetchone()
            if not row or not row[0]:
                return None
            val = row[0]
            if isinstance(val, datetime):
                return val.astimezone(timezone.utc) if val.tzinfo else val.replace(tzinfo=timezone.utc)
            return parse_jira_timestamp(str(val))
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
        wm_iso = watermark_utc.astimezone(timezone.utc).isoformat()
        meta = metadata or {}
        row = {
            "source_key": source_key,
            "watermark_utc": wm_iso,
            "updated_at": now_iso,
            "last_run_issues": synced_issues,
            "tier": str(meta["tier"]) if meta.get("tier") is not None else None,
            "is_partial": bool(meta.get("is_partial", False)),
            "since_days": (
                int(meta["since_days"])
                if isinstance(meta.get("since_days"), int) and not isinstance(meta.get("since_days"), bool)
                else None
            ),
            "site_host": str(meta["site_host"]) if meta.get("site_host") is not None else None,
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
            key = str(r.get(pk) or "")
            if key:
                deduped_by_pk[key] = r
        deduped = list(deduped_by_pk.values())
        if not deduped:
            return 0

        stg_name = f"stg_{table_name}_{uuid.uuid4().hex[:8]}"
        col_defs = ", ".join(f'"{c}" {dtype}' for c, dtype in cols)
        col_names = [c for c, _ in cols]
        col_list = ", ".join(f'"{c}"' for c in col_names)
        placeholders = ", ".join(["%s"] * len(col_names))
        non_pk = [c for c in col_names if c != pk]
        update_set = ", ".join(f'T."{c}" = S."{c}"' for c in non_pk)
        insert_vals = ", ".join(f'S."{c}"' for c in col_names)
        chunk_size = max(1, min(1000, 100_000 // max(1, len(col_names))))

        cur = self.conn.cursor()
        try:
            cur.execute(f'CREATE OR REPLACE TEMPORARY TABLE "{stg_name}" ({col_defs})')
            values = [
                tuple(_serialize_sf_val(r.get(c), dtype) for c, dtype in cols)
                for r in deduped
            ]
            insert_sql = f'INSERT INTO "{stg_name}" ({col_list}) VALUES ({placeholders})'
            for idx in range(0, len(values), chunk_size):
                cur.executemany(insert_sql, values[idx : idx + chunk_size])
            cur.execute(
                f"""
                MERGE INTO {self._fq(table_name)} AS T
                USING "{stg_name}" AS S
                ON T."{pk}" = S."{pk}"
                WHEN MATCHED THEN UPDATE SET {update_set}
                WHEN NOT MATCHED THEN INSERT ({col_list}) VALUES ({insert_vals})
                """
            )
        finally:
            try:
                cur.execute(f'DROP TABLE IF EXISTS "{stg_name}"')
            except Exception:
                pass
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
                self._pending_rows.setdefault("issues", []).extend(batch.issues)
                counts["issues"] = len(batch.issues)
            for table_name in SF_TABLE_SCHEMAS:
                if table_name == "issues":
                    continue
                rows = getattr(batch, table_name, [])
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
