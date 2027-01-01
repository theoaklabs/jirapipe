"""Regression tests for Pass-4 audit fixes in JiraPipe v1.2.4."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import socket
import stat
from unittest.mock import MagicMock, patch

import httpcore
import httpx
import pyarrow as pa
import pyarrow.parquet as pq
import pytest
import respx

from jirapipe.audit import run_audit
from jirapipe.cli import _extract_dsn_secrets, _redact_secrets
from jirapipe.destinations.bigquery import BigQueryDestination, _serialize_bq_row
from jirapipe.destinations.parquet import (
    ParquetDestination,
    merge_arrow_tables,
    rows_to_aligned_arrow_table,
)
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination, parse_s3_uri
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_val
from jirapipe.jira_client import (
    JiraApiError,
    JiraClient,
    _PublicIPSyncBackend,
    _assert_host_resolves_public,
    _validate_api_path,
    _validate_issue_ref,
    _validate_site_url,
)
from jirapipe.license import _extract_host
from jirapipe.pipeline import run_sync
from jirapipe.transform import (
    SyncBatch,
    _redact_nested_pii,
    normalize_customfield_value,
    reconstruct_field_history,
    transform_issue_batch,
)


def _import_keygen():
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "scripts" / "keygen.py"
    spec = importlib.util.spec_from_file_location("jirapipe_keygen", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_ssrf_dns_fail_closed_backend_path_and_issue_ref():
    with patch("jirapipe.jira_client.socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
        with pytest.raises(ValueError, match="DNS resolution failed"):
            _assert_host_resolves_public("no-such-host.example")
        backend = _PublicIPSyncBackend()
        with pytest.raises(httpcore.ConnectError, match="DNS resolution failed"):
            backend.connect_tcp("no-such-host.example", 443)

    # Pinning connects to resolved public IP literal
    backend = _PublicIPSyncBackend()
    fake_stream = MagicMock()
    with (
        patch(
            "jirapipe.jira_client.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
        ),
        patch.object(httpcore.SyncBackend, "connect_tcp", return_value=fake_stream) as super_conn,
    ):
        assert backend.connect_tcp("example.com", 443) is fake_stream
        assert super_conn.call_args.args[0] == "93.184.216.34"

    # Blocks private resolution in backend
    with patch(
        "jirapipe.jira_client.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    ):
        with pytest.raises(httpcore.ConnectError):
            backend.connect_tcp("evil.example", 443)

    # Double-encoded traversal, %2f, ..; rejected
    for bad_path in (
        "/rest/api/3/issue/%252e%252e/x",
        "/rest/api/3/issue/%255cfoo",
        "/rest/api/3/issue/..;/",
        "/rest/api/3/issue/a%2fb",
    ):
        with pytest.raises(JiraApiError):
            _validate_api_path(bad_path)

    # Unsafe site_url chars and ORCHIDv2 rejected
    for bad_url in (
        r"https://foo.atlassian.net\bar.com",
        "https://foo.atlassian.net%00.evil.com",
        "https://foo.atlassian.net;params",
        "https://[2600::1%25eth0]",
        "https://[2001:20::1]",
    ):
        with pytest.raises(ValueError):
            _validate_site_url(bad_url)

    assert _validate_issue_ref(0) == "0"


def test_transform_system_name_collision_and_pii_hardening():
    salt = "pass4-salt"
    meta = [
        {
            "id": "customfield_10010",
            "name": "Status",
            "custom": True,
            "schema": {"type": "string", "custom": "com.atlassian.jira.plugin.system.customfieldtypes:textarea"},
        },
        {
            "id": "customfield_10011",
            "name": "Owner",
            "custom": True,
            "schema": {"type": "user"},
        },
        {
            "id": "customfield_10012",
            "name": "Owner",
            "custom": True,
            "schema": {"type": "string", "custom": "com.atlassian.jira.plugin.system.customfieldtypes:select"},
        },
        {
            "id": "customfield_10013",
            "name": "Plain Note",
            "custom": True,
            "schema": {"type": "string"},
        },
    ]
    entry = {
        "issue": {
            "id": "1",
            "key": "ENG-1",
            "fields": {
                "created": "2026-12-01T00:00:00Z",
                "updated": "2026-12-01T01:00:00Z",
                "project": {"key": "ENG"},
                "status": {"id": "1", "name": "Open"},
                "issuetype": {"id": "1", "name": "Task"},
                "customfield_10013": "plain free text",
                "customfield_10099": {"displayName": "Alice Secret", "emailAddress": "alice@corp.com", "accountId": "712020:abc"},
            },
        },
        "histories": [
            {
                "id": "10",
                "created": "2026-12-01T00:30:00Z",
                "items": [
                    {"field": "status", "fromString": "Open", "toString": "Done"},
                    {"field": "Owner", "fieldId": "customfield_10012", "fromString": "TeamA", "toString": "TeamB"},
                ],
            }
        ],
        "worklogs": [],
        "slas": [
            {"id": 0, "name": "TTFR", "completedCycles": [{"breached": False}]},
            {"completedCycles": [{"breached": True}]},
        ],
    }
    batch = transform_issue_batch(
        [entry],
        meta,
        exclude_free_text=True,
        hash_user_pii=True,
        pii_salt=salt,
    )
    # Built-in status history must NOT be wiped by textarea custom field named "Status"
    status_hist = [h for h in batch.issue_field_history if h["field_id"].lower() == "status" and not h["is_initial_state"]]
    assert status_hist and status_hist[0]["to_string"] == "Done"
    # Non-user customfield_10012 with fieldId must NOT be hashed even though named "Owner"
    owner_hist = [h for h in batch.issue_field_history if h["field_id"] == "customfield_10012" and not h["is_initial_state"]]
    assert owner_hist and owner_hist[0]["to_string"] == "TeamB"
    # Plain string custom field excluded under exclude_free_text
    assert "plain free text" not in str(batch.issues[0])
    # User-like dict inside untyped customfield_10099 hashed
    assert "Alice Secret" not in str(batch.issues[0])
    # SLA id 0 preserved and unnamed SLA uses __sla_idx_
    sla_ids = [s["sla_cycle_id"] for s in batch.jsm_sla_cycles]
    assert any(":0:0" in s for s in sla_ids)
    assert any(":__sla_idx_1:0" in s for s in sla_ids)

    # Nested PII: self accountId query param and ADF mention redacted
    nested = _redact_nested_pii(
        {
            "self": "https://foo.atlassian.net/rest/api/3/user?accountId=712020:abc",
            "email": "bob@corp.com",
            "nested": {"type": "doc", "content": [{"type": "mention", "attrs": {"text": "@Alice", "id": "acc1"}}]},
        },
        salt,
    )
    s_nested = json.dumps(nested)
    assert "712020:abc" not in s_nested
    assert "bob@corp.com" not in s_nested
    assert "@Alice" not in s_nested
    assert "acc1" not in s_nested

    # Direct untyped user dict via normalize_customfield_value
    assert "Alice Secret" not in str(
        normalize_customfield_value({"displayName": "Alice Secret", "emailAddress": "a@b.com"}, pii_salt=salt)
    )


def test_license_keygen_audit_and_pipeline_hardening(tmp_path: Path):
    keygen = _import_keygen()
    assert _extract_host(r"https://foo.atlassian.net\evil") == ""
    assert _extract_host("https://foo.atlassian.net%00.evil") == ""
    for bad in (r"https://foo.atlassian.net\evil", "https://localhost", "https://127.0.0.1", "https://acme.atlassian.net:bad"):
        with pytest.raises(ValueError):
            keygen._normalize_site_host(bad)
    pem_path = tmp_path / "k.pem"
    assert keygen.init_keys(pem_path)
    assert stat.S_IMODE(pem_path.stat().st_mode) == 0o600

    # run_audit verifies cloud_id binding and deduplicates worklogs
    uid = "11111111-2222-3333-4444-555555555555"
    with respx.mock(base_url="https://aud4.atlassian.net") as mock:
        mock.get("/_edge/tenant_info").mock(return_value=httpx.Response(200, json={"cloudId": "99999999-2222-3333-4444-555555555555"}))
        with JiraClient("https://aud4.atlassian.net", "a@b.com", "tok", cloud_id=uid) as client:
            with pytest.raises(JiraApiError, match="does not match"):
                run_audit(client, projects=["ENG"])

    with respx.mock(base_url="https://wl4.atlassian.net") as mock:
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.get("/rest/api/3/users/search").mock(return_value=httpx.Response(200, json=[]))
        mock.post("/rest/api/3/search/jql").mock(
            return_value=httpx.Response(
                200,
                json={
                    "issues": [
                        {
                            "id": 0,
                            "key": "ENG-0",
                            "changelog": {"total": 0, "histories": []},
                            "fields": {
                                "worklog": {
                                    "total": 2,
                                    "worklogs": [{"id": "1"}, {"id": "01"}],
                                }
                            },
                        }
                    ],
                    "isLast": True,
                },
            )
        )
        with JiraClient("https://wl4.atlassian.net", "a@b.com", "tok") as client:
            rep = run_audit(client, projects=["ENG"], days=30)
            assert rep.worklogs_30d == 1

    # pipeline batch_size <= 0 rejected
    from jirapipe.license import LicenseEntitlements

    with respx.mock(base_url="https://bs.atlassian.net"):
        with JiraClient("https://bs.atlassian.net", "a@b.com", "tok") as client:
            with pytest.raises(ValueError, match="batch_size"):
                run_sync(
                    client,
                    ParquetDestination(tmp_path / "pqbs"),
                    LicenseEntitlements("free", "Free", 10, True, True, True, True),
                    batch_size=0,
                )


def test_destinations_and_sql_pass4_fixes(tmp_path: Path):
    # High #1: Parquet UTC alias merge with datetime values (Etc/UTC, Z, +00:00)
    dt = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    for tz_alias in ("Etc/UTC", "Z", "+00:00"):
        ex_schema = pa.schema([("id", pa.string()), ("ts", pa.timestamp("us", tz=tz_alias))])
        tbl = rows_to_aligned_arrow_table([{"id": "1", "ts": dt}], existing_schema=ex_schema)
        assert pa.types.is_timestamp(tbl.schema.field("ts").type)
        ex_tbl = pa.table({"id": pa.array(["0"]), "ts": pa.array([dt], type=pa.timestamp("us", tz=tz_alias))})
        merged = merge_arrow_tables(ex_tbl, [{"id": "1", "ts": dt}], "id")
        assert merged is not None and merged.num_rows == 2

    # High #2 & Medium #9: PK 0 preserved in Parquet; empty-PK does not rewrite partition
    pq_dir = tmp_path / "pq0"
    dest = ParquetDestination(pq_dir, partition_issues_by_project=True, deferred_compaction=True)
    c1 = dest.write_batch(SyncBatch(issues=[{"issue_id": 0, "project_key": "ENG"}]))
    assert c1["issues"] == 1
    dest.finalize()
    assert "0" in dest.get_existing_issue_ids()
    part_file = pq_dir / "issues" / "project=ENG" / "part-00000.parquet"
    assert pq.read_table(part_file).num_rows == 1
    mtime_before = part_file.stat().st_mtime_ns
    c_empty = dest.write_batch(SyncBatch(issues=[{"issue_id": None, "project_key": "ENG"}]))
    assert c_empty["issues"] == 0
    dest.finalize()
    assert part_file.stat().st_mtime_ns == mtime_before

    # Medium #8: Decimal NaN / 1e80 and non-UTF-8 bytes widened losslessly
    tbl_d = rows_to_aligned_arrow_table(
        [{"id": "1", "d": Decimal("NaN")}, {"id": "2", "d": Decimal("1e80")}, {"id": "3", "b": b"\xff\xfe"}, {"id": "4", "b": "txt"}],
        existing_schema=None,
    )
    assert pa.types.is_string(tbl_d.schema.field("d").type)
    assert tbl_d.column("b").to_pylist()[2].startswith("base64:")

    # Medium #11: S3 URI & endpoint validation
    for bad_s3 in (r"s3://bucket/a\..\b", "s3://bucket/a/%2e%2e/b", "s3://bucket/./p", "s3://bucket:1234/p", "s3://bucket/p?a=1"):
        with pytest.raises(ValueError):
            parse_s3_uri(bad_s3)
    for bad_ep in ("https://s3.example.com/p;v=1", "https://:443", "https://s3.example.com:badport", r"https://s3.example.com\evil", "https:example.com"):
        with pytest.raises(ValueError):
            S3ParquetDestination("s3://bucket/prefix", endpoint_url=bad_ep)

    # Medium #5 & #7: Postgres evolve_customfield_columns rolls back on added==[] and serializes JSONB
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "public"
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    pg._conn = conn
    cur.fetchall.return_value = [("customfield_10001", "text")]
    assert pg.evolve_customfield_columns({"customfield_10001": "TEXT"}, commit=True) == []
    conn.rollback.assert_called_once()
    conn.commit.assert_not_called()
    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "cf_j"],
        [{"issue_id": "1", "cf_j": {"a": float("nan")}}],
        col_types={"cf_j": "JSONB"},
    )
    inserted_row = cur.executemany.call_args.args[1][0]
    assert inserted_row[1] == '{"a":null}'

    # High #4 & Medium #6: BigQuery & Snowflake Decimal/float INT64/BIGINT & deferred empty PK filtering
    from google.cloud import bigquery

    bq_row = _serialize_bq_row(
        {"i1": Decimal("1.9"), "i2": Decimal("Infinity"), "i3": Decimal("2.0"), "obj": {"k": 1}},
        [
            bigquery.SchemaField("i1", "INT64"),
            bigquery.SchemaField("i2", "INT64"),
            bigquery.SchemaField("i3", "INT64"),
            bigquery.SchemaField("obj", "STRING"),
        ],
    )
    assert bq_row["i1"] is None and bq_row["i2"] is None and bq_row["i3"] == 2 and bq_row["obj"] == '{"k":1}'

    assert _serialize_sf_val(1.9, "BIGINT") is None
    assert _serialize_sf_val(Decimal("1.9"), "BIGINT") is None
    assert _serialize_sf_val(Decimal("Infinity"), "BIGINT") is None
    assert _serialize_sf_val(float("inf"), "BIGINT") is None
    assert _serialize_sf_val(Decimal("5.0"), "BIGINT") == 5
    assert _serialize_sf_val({"a": 1}, "BOOLEAN") is None

    bq_dest = BigQueryDestination.__new__(BigQueryDestination)
    bq_dest.deferred_merge = True
    bq_dest._pending_rows = {}
    bq_dest._pending_customfield_types = {}
    assert bq_dest.write_batch(SyncBatch(issues=[{"issue_id": ""}, {"issue_id": "1"}]))["issues"] == 1

    sf_dest = SnowflakeDestination.__new__(SnowflakeDestination)
    sf_dest.deferred_merge = True
    sf_dest._pending_rows = {}
    sf_dest._pending_customfield_types = {}
    assert sf_dest.write_batch(SyncBatch(issues=[{"issue_id": None}, {"issue_id": "1"}]))["issues"] == 1

    # SQL Pass-4 checks
    root = Path(__file__).resolve().parent.parent
    sla_sql = (root / "sql" / "jsm_sla_compliance.sql").read_text(encoding="utf-8")
    assert "c.breached IS NOT NULL" in sla_sql and "c.breached = FALSE" in sla_sql
    tis_sql = (root / "sql" / "time_in_status.sql").read_text(encoding="utf-8")
    assert "COALESCE(is_initial_state, FALSE) DESC" in tis_sql and "AS DECIMAL(18, 6)" in tis_sql


def test_cli_redaction_pass4():
    # Escaped JSON with literal backslashes
    for payload in (
        r'{\"password\":\"a\\\\b\",\"user\":\"u\"}',
        r'{\"password\":\"secret\\\\\"}',
    ):
        red = _redact_secrets(payload)
        assert "a\\\\b" not in red and "secret\\\\" not in red

    # URI password containing literal slash
    assert "pa/ss" not in _redact_secrets("postgres://user:pa/ss@db.example.com:5432/mydb")
    # Numeric escaped JSON & scientific notation
    assert "987654" not in _redact_secrets(r'{\"password\": 987654, \"user\":\"alice\"}')
    assert "e45" not in _redact_secrets('{"password": 1.23e45}')
    # YAML block scalar & unquoted spaces
    yaml_red = _redact_secrets("password: |\n  supersecretvalue\nother: ok")
    assert "supersecretvalue" not in yaml_red and "other: ok" in yaml_red
    assert "secret phrase" not in _redact_secrets("password: my secret phrase\n")
    # Doubled single quotes
    assert "ret" not in _redact_secrets("{'password': 'a''ret'}")
    # Basic English phrase not over-redacted
    assert _redact_secrets("Basic authentication failed for user") == "Basic authentication failed for user"
    # 4x-encoded DSN
    dsn4 = "postgres://user:p%25252521ss@db/x"
    assert "p!ss" in _extract_dsn_secrets(dsn4)
    assert "p!ss" not in _redact_secrets("leaked p!ss", extra_secrets=[dsn4])
