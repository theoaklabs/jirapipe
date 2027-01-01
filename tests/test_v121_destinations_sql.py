"""Regression tests for JiraPipe v1.2.1 Batch 2 (all 5 destinations + SQL starter pack)."""

from __future__ import annotations

import math
import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pyarrow as pa
import pyarrow.fs as pafs
import pyarrow.parquet as pq
import pytest
from google.cloud import bigquery

from jirapipe.destinations.bigquery import BigQueryDestination, _serialize_bq_row
from jirapipe.destinations.parquet import ParquetDestination, rows_to_aligned_arrow_table
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination, parse_s3_uri
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_val
from jirapipe.transform import SyncBatch

ROOT = Path(__file__).resolve().parent.parent


def test_parquet_widens_mixed_types_sanitizes_partitions_and_prunes_moved_issues(tmp_path):
    # Cross-batch and existing-schema type drift widens cleanly to string
    t1 = rows_to_aligned_arrow_table(
        [
            {"issue_id": "1", "cf_num": 5.0, "cf_bool": True, "cf_ts": datetime(2026, 12, 1, 12, 0)},
        ]
    )
    t2 = rows_to_aligned_arrow_table(
        [
            {"issue_id": "2", "cf_num": "not-a-number", "cf_bool": "maybe", "cf_ts": "bad-ts"},
        ],
        existing_schema=t1.schema,
    )
    assert pa.types.is_string(t2.schema.field("cf_num").type)
    assert pa.types.is_string(t2.schema.field("cf_bool").type)
    assert pa.types.is_string(t2.schema.field("cf_ts").type)

    # Moved issue partition deduplication + path traversal sanitization
    dest = ParquetDestination(tmp_path, partition_issues_by_project=True, deferred_compaction=True)
    dest.write_batch(
        SyncBatch(
            issues=[
                {"issue_id": "10", "issue_key": "OLD-10", "project_key": "OLD"},
                {"issue_id": "11", "issue_key": "OLD-11", "project_key": "../EVIL"},
            ]
        )
    )
    dest.finalize()
    assert (tmp_path / "issues" / "project=EVIL" / "part-00000.parquet").exists()
    assert not any(".." in p.name for p in (tmp_path / "issues").iterdir())

    # Move issue 10 from OLD -> NEW
    dest2 = ParquetDestination(tmp_path, partition_issues_by_project=True, deferred_compaction=True)
    dest2.write_batch(
        SyncBatch(issues=[{"issue_id": "10", "issue_key": "NEW-10", "project_key": "NEW"}])
    )
    dest2.finalize()
    assert not (tmp_path / "issues" / "project=OLD" / "part-00000.parquet").exists()
    new_rows = pq.read_table(tmp_path / "issues" / "project=NEW" / "part-00000.parquet").to_pylist()
    assert [r["issue_id"] for r in new_rows] == ["10"]

    # close() cleans up staging dir on abort
    with ParquetDestination(tmp_path, deferred_compaction=True) as d3:
        d3.write_batch(SyncBatch(issues=[{"issue_id": "99", "project_key": "X"}]))
        assert any(p.name.startswith(".staging_") for p in tmp_path.iterdir())
    assert not any(p.name.startswith(".staging_") for p in tmp_path.iterdir())

    # Corrupt state raises clear ValueError
    (tmp_path / "_jirapipe_state.json").write_text("{bad json", encoding="utf-8")
    with pytest.raises(ValueError, match="Corrupt _jirapipe_state.json"):
        dest.get_watermark("any")


def test_s3_parquet_uri_validation_and_moved_issue_pruning(tmp_path):
    for bad in ["s3://bucket/a/../b", "s3://user:pass@bucket/p", "s3://bucket/p?x=1", "s3://bucket/has space"]:
        with pytest.raises(ValueError):
            parse_s3_uri(bad)

    with pytest.raises(ValueError, match="userinfo"):
        S3ParquetDestination("s3://bucket/p", endpoint_url="https://u:p@r2.example.com")

    root = tmp_path / "s3"
    root.mkdir()
    fs = pafs.SubTreeFileSystem(str(root), pafs.LocalFileSystem())
    with S3ParquetDestination("s3://bkt/jp", partition_issues_by_project=True, filesystem=fs) as d1:
        d1.write_batch(SyncBatch(issues=[{"issue_id": "7", "issue_key": "OLD-7", "project_key": "OLD"}]))
        d1.finalize()
    with S3ParquetDestination("s3://bkt/jp", partition_issues_by_project=True, filesystem=fs) as d2:
        d2.write_batch(SyncBatch(issues=[{"issue_id": "7", "issue_key": "NEW-7", "project_key": "NEW"}]))
        d2.finalize()

    assert not (root / "bkt" / "jp" / "issues" / "project=OLD" / "part-00000.parquet").exists()
    rows = pq.read_table(root / "bkt" / "jp" / "issues" / "project=NEW" / "part-00000.parquet").to_pylist()
    assert [r["issue_id"] for r in rows] == ["7"]

    # Corrupt state raises clear ValueError
    state_file = root / "bkt" / "jp" / "_jirapipe_state.json"
    state_file.write_text("[]", encoding="utf-8")
    with S3ParquetDestination("s3://bkt/jp", filesystem=fs) as d3:
        with pytest.raises(ValueError, match="Corrupt _jirapipe_state.json"):
            d3.list_source_keys()


def test_postgres_schema_validation_dedup_drift_metadata_and_rollback(monkeypatch):
    executed: list[tuple[str, object]] = []
    rollbacks = {"n": 0}
    state_row = {
        "row": None,
        "keys": [],
    }
    should_fail_upsert = {"flag": False}

    class FakeCursor:
        def __init__(self):
            self._rows = []
            self._one = None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, stmt, params=None):
            rendered = stmt.as_string(None) if hasattr(stmt, "as_string") else str(stmt)
            executed.append(("execute", rendered))
            if "INSERT INTO" in rendered and "_jirapipe_state" in rendered and params:
                state_row["row"] = (params[1], params[2], params[3], params[4], params[5], params[6], params[7])
                state_row["keys"] = [(params[0],)]
            elif "SELECT source_key FROM" in rendered:
                self._rows = list(state_row["keys"])
            elif "SELECT watermark_utc, updated_at" in rendered:
                self._one = state_row["row"]
            elif "information_schema.columns" in rendered:
                self._rows = [("issue_id", "text"), ("customfield_10010", "double precision")]

        def executemany(self, stmt, values):
            if should_fail_upsert["flag"]:
                raise RuntimeError("boom")
            rendered = stmt.as_string(None) if hasattr(stmt, "as_string") else str(stmt)
            executed.append(("executemany", (rendered, list(values))))

        def fetchall(self):
            return self._rows

        def fetchone(self):
            return self._one

    class FakeConn:
        def cursor(self):
            return FakeCursor()

        def commit(self):
            pass

        def rollback(self):
            rollbacks["n"] += 1

        def close(self):
            pass

    monkeypatch.setattr("jirapipe.destinations.postgres.psycopg.connect", lambda dsn: FakeConn())

    with pytest.raises(ValueError, match="Invalid PostgreSQL schema"):
        PostgresDestination("postgresql://localhost/db", schema="bad;schema")

    dest = PostgresDestination("postgresql://localhost/db", schema="jira_sync")
    # Indexes created
    ddl_all = "\n".join(s for op, s in executed if op == "execute")
    assert "CREATE INDEX IF NOT EXISTS" in ddl_all
    assert "BIGINT NOT NULL DEFAULT 0" in ddl_all

    # State metadata round-trip
    wm = datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc)
    dest.save_watermark(
        "https://acme.atlassian.net::ENG",
        wm,
        12,
        metadata={"tier": "starter", "is_partial": False, "since_days": 14, "site_host": "acme.atlassian.net"},
    )
    assert dest.list_source_keys() == ["https://acme.atlassian.net::ENG"]
    meta = dest.get_state_metadata("https://acme.atlassian.net::ENG")
    assert meta is not None and meta["tier"] == "starter" and meta["since_days"] == 14

    # Incompatible non-TEXT drift (DOUBLE PRECISION -> DATE) widens to TEXT
    changed = dest.evolve_customfield_columns({"customfield_10010": "DATE"})
    assert changed == ["customfield_10010"]
    assert any("ALTER COLUMN" in s and "TYPE TEXT USING" in s for op, s in executed if op == "execute")

    # Duplicate PKs deduplicated before executemany (keeping latest)
    dest.write_batch(
        SyncBatch(
            issues=[
                {"issue_id": "1", "issue_key": "ENG-1", "project_key": "ENG", "summary": "old"},
                {"issue_id": "1", "issue_key": "ENG-1", "project_key": "ENG", "summary": "new"},
                {"issue_id": "", "issue_key": "DROP-ME", "project_key": "ENG"},
            ]
        )
    )
    many = [val for op, val in executed if op == "executemany" and "issues" in val[0]][-1][1]
    assert len(many) == 1

    # Rollback invoked on error (prior read-only SELECTs also end tx cleanly with rollback)
    before_rb = rollbacks["n"]
    should_fail_upsert["flag"] = True
    with pytest.raises(RuntimeError, match="boom"):
        dest.write_batch(SyncBatch(issues=[{"issue_id": "2", "issue_key": "ENG-2", "project_key": "ENG"}]))
    assert rollbacks["n"] == before_rb + 1


def test_bigquery_strict_regex_state_metadata_serialization_and_staging_expiry():
    class FakeBQ:
        def __init__(self):
            self.tables = {}
            self.queries = []
            self.loaded = []
            self.closed = False

        def create_dataset(self, ds, exists_ok=True):
            return ds

        def create_table(self, table, exists_ok=True):
            tid = f"{table.project}.{table.dataset_id}.{table.table_id}"
            self.tables[tid] = table
            return table

        def get_table(self, tid):
            return self.tables[tid]

        def update_table(self, table, fields):
            self.tables[f"{table.project}.{table.dataset_id}.{table.table_id}"] = table
            return table

        def load_table_from_json(self, rows, tid, job_config=None):
            self.loaded.append((tid, rows, job_config))
            return SimpleNamespace(result=lambda: None)

        def query(self, sql, job_config=None):
            self.queries.append(sql)
            if "SELECT source_key FROM" in sql:
                return SimpleNamespace(result=lambda: [{"source_key": "https://a.atlassian.net::ENG"}])
            if "SELECT watermark_utc, updated_at" in sql:
                return SimpleNamespace(
                    result=lambda: [
                        {
                            "watermark_utc": datetime(2026, 12, 5, 0, 0, tzinfo=timezone.utc),
                            "updated_at": datetime(2026, 12, 5, 1, 0, tzinfo=timezone.utc),
                            "last_run_issues": 5,
                            "tier": "team",
                            "is_partial": False,
                            "since_days": None,
                            "site_host": "a.atlassian.net",
                        }
                    ]
                )
            return SimpleNamespace(result=lambda: [])

        def delete_table(self, tid, not_found_ok=True):
            pass

        def close(self):
            self.closed = True

    fake = FakeBQ()
    with pytest.raises(ValueError, match="project_id"):
        BigQueryDestination("proj\n", "ds", client=fake)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="dataset_id"):
        BigQueryDestination("proj", "ds\n", client=fake)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="location"):
        BigQueryDestination("proj", "ds", location="US;DROP", client=fake)  # type: ignore[arg-type]

    with BigQueryDestination("my-gcp", "jp", client=fake) as dest:  # type: ignore[arg-type]
        assert dest.list_source_keys() == ["https://a.atlassian.net::ENG"]
        meta = dest.get_state_metadata("https://a.atlassian.net::ENG")
        assert meta is not None and meta["tier"] == "team"

        dest.write_batch(
            SyncBatch(
                issues=[
                    {"issue_id": "", "issue_key": "EMPTY"},
                    {"issue_id": "1", "issue_key": "ENG-1"},
                ]
            )
        )
        # Empty-PK row dropped; staging table has expiration set
        stg_tables = [t for tid, t in fake.tables.items() if "__stg_" in tid]
        assert stg_tables and stg_tables[0].expires is not None
        assert len(fake.loaded[-1][1]) == 1

    # Borrowed client is not closed by destination.close()
    assert fake.closed is False

    # Serialization edge cases
    fields = [
        bigquery.SchemaField("f", "FLOAT64"),
        bigquery.SchemaField("b", "BOOL"),
        bigquery.SchemaField("d", "DATE"),
        bigquery.SchemaField("t", "TIMESTAMP"),
        bigquery.SchemaField("i", "INT64"),
    ]
    out = _serialize_bq_row(
        {
            "f": math.nan,
            "b": "false",
            "d": "2026-W01-1",
            "t": datetime(2026, 12, 1, 10, 0),
            "i": True,
        },
        fields,
    )
    assert out["f"] is None
    assert out["b"] is False
    assert out["d"] is None
    assert out["t"].endswith("+00:00")
    assert out["i"] is None


def test_snowflake_ident_chunking_temp_drop_and_serialization():
    class FakeCur:
        def __init__(self, conn):
            self.conn = conn
            self._rows = []
            self._one = None

        def execute(self, sql, params=None):
            self.conn.executed.append((sql.strip(), params))
            if 'SELECT "SOURCE_KEY" FROM' in sql:
                self._rows = [("https://a.atlassian.net::ENG",)]
            elif 'SELECT "WATERMARK_UTC", "UPDATED_AT"' in sql:
                self._one = (
                    datetime(2026, 12, 5, 0, 0, tzinfo=timezone.utc),
                    datetime(2026, 12, 5, 1, 0, tzinfo=timezone.utc),
                    3,
                    "scale",
                    False,
                    None,
                    "a.atlassian.net",
                )
            elif self.conn.fail_merge and "MERGE INTO" in sql:
                raise RuntimeError("merge failed")

        def executemany(self, sql, values):
            self.conn.batches.append(len(values))

        def fetchall(self):
            return self._rows

        def fetchone(self):
            return self._one

        def close(self):
            pass

    class FakeConn:
        def __init__(self):
            self.executed = []
            self.batches = []
            self.fail_merge = False

        def cursor(self):
            return FakeCur(self)

        def close(self):
            pass

    conn = FakeConn()
    with pytest.raises(ValueError, match="database"):
        SnowflakeDestination("acct", "usr", "DB\n", conn=conn)

    dest = SnowflakeDestination("acct", "usr", "DB", schema="JP", conn=conn, deferred_merge=True)
    # INFORMATION_SCHEMA scoped by database catalog
    assert any('INFORMATION_SCHEMA.COLUMNS' in s for s, _ in conn.executed)
    assert dest.list_source_keys() == ["https://a.atlassian.net::ENG"]
    assert dest.get_state_metadata("https://a.atlassian.net::ENG")["tier"] == "scale"

    # Chunking > 1000 rows
    many_issues = [{"issue_id": str(i), "issue_key": f"ENG-{i}"} for i in range(1250)]
    dest.write_batch(SyncBatch(issues=many_issues))
    dest.finalize()
    assert conn.batches == [1000, 250]
    assert any('DROP TABLE IF EXISTS "DB"."JP"."STG_ISSUES_' in s for s, _ in conn.executed)

    # Temp table dropped even when MERGE raises
    conn.fail_merge = True
    drops_before = sum(1 for s, _ in conn.executed if 'DROP TABLE IF EXISTS "DB"."JP"."STG_ISSUES_' in s)
    with pytest.raises(RuntimeError, match="merge failed"):
        dest.write_batch(SyncBatch(issues=[{"issue_id": "1"}]))
        dest.finalize()
    drops_after = sum(1 for s, _ in conn.executed if 'DROP TABLE IF EXISTS "DB"."JP"."STG_ISSUES_' in s)
    assert drops_after == drops_before + 1

    # Serialization edge cases
    assert _serialize_sf_val(math.inf, "DOUBLE") is None
    assert _serialize_sf_val("false", "BOOLEAN") is False
    assert _serialize_sf_val("2026-W01-1", "DATE") is None
    assert _serialize_sf_val(date(2026, 12, 1), "DATE") == "2026-12-01"
    assert _serialize_sf_val(datetime(2026, 12, 1, 8, 0), "TIMESTAMP_TZ").endswith("+00:00")


def test_sql_starter_pack_fixes_verified_with_sqlite():
    sql_dir = ROOT / "sql"
    tis = (sql_dir / "time_in_status.sql").read_text(encoding="utf-8")
    assert "COALESCE(i.issue_key, e.issue_key) AS issue_key" in tis

    clt = (sql_dir / "cycle_and_lead_time.sql").read_text(encoding="utf-8")
    assert "i.resolved_at >= i.created_at" in clt

    sla = (sql_dir / "jsm_sla_compliance.sql").read_text(encoding="utf-8")
    assert "AVG(CASE WHEN c.is_completed THEN c.elapsed_millis END)" in sla

    # Run sprint_velocity_carryover.sql directly in SQLite to verify empty sprint -> 0 carryover
    sprint_sql = (sql_dir / "sprint_velocity_carryover.sql").read_text(encoding="utf-8")
    con = sqlite3.connect(":memory:")
    con.executescript(
        """
        CREATE TABLE sprints (sprint_id TEXT, name TEXT, state TEXT, start_date TEXT, end_date TEXT, complete_date TEXT);
        CREATE TABLE issues (issue_id TEXT, sprint_id TEXT, status_category TEXT);
        CREATE TABLE worklogs (issue_id TEXT, time_spent_seconds INTEGER);
        INSERT INTO sprints VALUES ('s1', 'Empty Sprint', 'future', '2026-12-01', '2026-12-14', NULL);
        INSERT INTO sprints VALUES ('s2', 'Active Sprint', 'active', '2026-12-15', '2026-12-28', NULL);
        INSERT INTO issues VALUES ('i1', 's2', 'Done');
        INSERT INTO issues VALUES ('i2', 's2', 'In Progress');
        INSERT INTO worklogs VALUES ('i1', 3600);
        """
    )
    rows = {r[0]: r for r in con.execute(sprint_sql).fetchall()}
    assert rows["s1"][6:10] == (0, 0, 0, None)  # total, completed, carryover, completion_rate_pct
    assert rows["s2"][6:10] == (2, 1, 1, 50.0)
    assert rows["s2"][10] == 1.0
