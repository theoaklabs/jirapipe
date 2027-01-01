"""Regression test suite for all Pass-2 findings fixed in JiraPipe v1.2.2."""

from __future__ import annotations

import base64
import json
import math
import os
import stat
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import httpx
import pyarrow as pa
import pyarrow.fs as pafs
import pyarrow.parquet as pq
import pytest
import respx
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from google.cloud import bigquery

from jirapipe.audit import run_audit
from jirapipe.cli import _redact_secrets, main
from jirapipe.destinations.bigquery import BigQueryDestination, _serialize_bq_row
from jirapipe.destinations.parquet import ParquetDestination, rows_to_aligned_arrow_table
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import (
    SnowflakeDestination,
    _serialize_sf_val,
    load_snowflake_private_key_der,
)
from jirapipe.jira_client import JiraApiError, JiraClient, _validate_site_url
from jirapipe.license import LicenseEntitlements, LicenseError, verify_license_key
from jirapipe.pipeline import build_incremental_jql, format_jql_watermark, run_sync
from jirapipe.transform import (
    extract_adf_text,
    reconstruct_field_history,
    select_promoted_custom_fields,
    transform_issue_batch,
)
from scripts.keygen import init_keys, sign_license


def test_critical_1_same_run_moved_issue_not_lost_in_parquet_or_s3(tmp_path):
    # Local Parquet deferred compaction: same issue moves ENG -> OPS across batches
    p_dir = tmp_path / "local"
    with ParquetDestination(p_dir, partition_issues_by_project=True, deferred_compaction=True) as dest:
        dest.write_batch(SyncBatch_issues([{"issue_id": "100", "issue_key": "ENG-100", "project_key": "ENG"}]))
        dest.write_batch(SyncBatch_issues([{"issue_id": "100", "issue_key": "OPS-100", "project_key": "OPS"}]))
        dest.finalize()
    assert not (p_dir / "issues" / "project=ENG" / "part-00000.parquet").exists()
    ops_rows = pq.read_table(p_dir / "issues" / "project=OPS" / "part-00000.parquet").to_pylist()
    assert [(r["issue_id"], r["issue_key"]) for r in ops_rows] == [("100", "OPS-100")]

    # S3 Parquet: same issue appears twice in ONE batch moving ENG -> OPS
    s3_root = tmp_path / "s3"
    s3_root.mkdir()
    fs = pafs.SubTreeFileSystem(str(s3_root), pafs.LocalFileSystem())
    with S3ParquetDestination("s3://bkt/jp", partition_issues_by_project=True, filesystem=fs) as s3:
        s3.write_batch(
            SyncBatch_issues(
                [
                    {"issue_id": "200", "issue_key": "ENG-200", "project_key": "ENG"},
                    {"issue_id": "200", "issue_key": "OPS-200", "project_key": "OPS"},
                ]
            )
        )
        s3.finalize()
    assert not (s3_root / "bkt" / "jp" / "issues" / "project=ENG" / "part-00000.parquet").exists()
    s3_rows = pq.read_table(s3_root / "bkt" / "jp" / "issues" / "project=OPS" / "part-00000.parquet").to_pylist()
    assert [(r["issue_id"], r["issue_key"]) for r in s3_rows] == [("200", "OPS-200")]


def SyncBatch_issues(rows):
    from jirapipe.transform import SyncBatch
    return SyncBatch(issues=rows)


def test_critical_2_bigquery_rest_api_canonical_types_coerced():
    table = bigquery.Table.from_api_repr(
        {
            "tableReference": {"projectId": "p", "datasetId": "d", "tableId": "t"},
            "schema": {
                "fields": [
                    {"name": "is_subtask", "type": "BOOLEAN"},
                    {"name": "time_spent_seconds", "type": "INTEGER"},
                    {"name": "customfield_10001", "type": "FLOAT"},
                ]
            },
        }
    )
    out = _serialize_bq_row(
        {"is_subtask": "true", "time_spent_seconds": True, "customfield_10001": math.nan},
        list(table.schema),
    )
    assert out == {"is_subtask": True, "time_spent_seconds": None, "customfield_10001": None}


def test_critical_3_and_high_4_snowflake_uppercase_commit_rollback_and_pem(tmp_path):
    events = []

    class FakeCur:
        def execute(self, sql, params=None):
            events.append(("exec", sql.strip()))
            if fail["flag"] and "MERGE INTO" in sql:
                raise RuntimeError("sf merge boom")

        def executemany(self, sql, vals):
            events.append(("many", len(vals)))

        def fetchall(self):
            return []

        def fetchone(self):
            return None

        def close(self):
            pass

    fail = {"flag": False}

    class FakeConn:
        def __init__(self):
            self.commits = 0
            self.rollbacks = 0

        def cursor(self):
            return FakeCur()

        def commit(self):
            self.commits += 1

        def rollback(self):
            self.rollbacks += 1

        def close(self):
            pass

    conn = FakeConn()
    dest = SnowflakeDestination("acct", "usr", "analytics", schema="jira", conn=conn, deferred_merge=False)
    assert any('CREATE SCHEMA IF NOT EXISTS "ANALYTICS"."JIRA"' in s for op, s in events if op == "exec")
    assert any('CREATE TABLE IF NOT EXISTS "ANALYTICS"."JIRA"."ISSUES"' in s for op, s in events if op == "exec")
    assert conn.commits >= 1

    commits_before = conn.commits
    dest.write_batch(SyncBatch_issues([{"issue_id": "1", "issue_key": "ENG-1"}]))
    assert conn.commits > commits_before

    fail["flag"] = True
    with pytest.raises(RuntimeError, match="sf merge boom"):
        dest.write_batch(SyncBatch_issues([{"issue_id": "2", "issue_key": "ENG-2"}]))
    assert conn.rollbacks == 1

    # NUMBER precision preserved (no float loss > 2^53)
    assert _serialize_sf_val((1 << 53) + 1, "NUMBER") == (1 << 53) + 1
    assert _serialize_sf_val(Decimal("12.34"), "NUMBER(10,2)") == Decimal("12.34")

    # Inline PEM with escaped \r\n loads cleanly
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_plain = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    der = load_snowflake_private_key_der(private_key_pem=pem_plain.replace("\n", "\\r\\n"))
    assert len(der) > 100


def test_critical_4_ssrf_encoded_ips_cgnat_port_and_ipv6_brackets():
    for bad in [
        "https://2130706433",
        "https://0x7f000001",
        "https://127.1",
        "https://0177.0.0.1",
        "https://0",
        "https://2852039166",
        "https://100.64.0.1",
        "https://[::ffff:100.64.0.1]",
        "https://metadata.google.internal",
        "https://org.atlassian.net:8443",
        "https://intranet",
    ]:
        with pytest.raises(ValueError):
            _validate_site_url(bad)

    # Public IPv6 literal keeps brackets and constructs JiraClient cleanly
    norm = _validate_site_url("https://[2606:4700:4700::1111]")
    assert norm == "https://[2606:4700:4700::1111]"
    with JiraClient(norm, "a@b.com", "tok", transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))) as c:
        assert c.site_url == "https://[2606:4700:4700::1111]"


def test_critical_5_privacy_leaks_closed_for_customfields_env_mentions_and_account_ids():
    meta = [
        {"id": "customfield_10050", "name": "Notes", "custom": True, "schema": {"type": "string", "custom": "com.atlassian.jira.plugin.system.customfieldtypes:textarea"}},
        {"id": "customfield_10051", "name": "Approver", "custom": True, "schema": {"type": "user"}},
        {"id": "customfield_10052", "name": "Watchers", "custom": True, "schema": {"type": "array", "items": "user"}},
    ]
    entry = {
        "issue": {
            "id": "1",
            "key": "ENG-1",
            "fields": {
                "created": "2026-12-01T00:00:00Z",
                "updated": "2026-12-02T00:00:00Z",
                "project": {"key": "ENG", "name": "Eng"},
                "issuetype": {"id": "1", "name": "Task", "subtask": False},
                "status": {"id": "1", "name": "Open"},
                "summary": "Secret Summary",
                "assignee": {"accountId": "acc-alice", "displayName": "Alice Secret"},
                "customfield_10050": "CONFIDENTIAL NOTE",
                "customfield_10051": {"accountId": "acc-bob", "displayName": "Bob Secret"},
                "customfield_10052": [{"accountId": "acc-carol", "displayName": "Carol Secret"}],
            },
        },
        "histories": [
            {
                "id": "10",
                "created": "2026-12-01T01:00:00Z",
                "author": {"accountId": "acc-editor", "displayName": "Editor Name"},
                "items": [
                    {"field": "environment", "fieldId": "environment", "fromString": "old env", "toString": "new env"},
                    {"field": "Notes", "fieldId": "customfield_10050", "fromString": "old note", "toString": "new note"},
                    {"field": "Approver", "fieldId": "customfield_10051", "fromString": "Bob Secret", "toString": "Carol Secret"},
                ],
            }
        ],
        "worklogs": [],
        "slas": [],
    }
    batch = transform_issue_batch(
        [entry],
        meta,
        exclude_free_text=True,
        hash_user_pii=True,
        pii_salt="test-salt",
    )
    row = batch.issues[0]
    assert "CONFIDENTIAL NOTE" not in row["custom_fields_json"]
    assert "customfield_10050" not in row
    assert "Alice Secret" not in str(row)
    assert "Bob Secret" not in str(row)
    assert "Carol Secret" not in str(row)
    assert "acc-alice" not in str(row)
    assert row["assignee_account_id"].startswith("pii_")

    hist_str = str(batch.issue_field_history)
    assert "old env" not in hist_str and "new env" not in hist_str
    assert "old note" not in hist_str and "new note" not in hist_str
    assert "Bob Secret" not in hist_str and "Carol Secret" not in hist_str
    assert "acc-editor" not in hist_str

    # ADF mention hashed when pii_salt passed
    adf = {"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "mention", "attrs": {"text": "@Alice"}}]}]}
    hashed_txt = extract_adf_text(adf, pii_salt="test-salt")
    assert "@Alice" not in hashed_txt and "pii_" in hashed_txt

    # Silent-disable closed: hash_user_pii=True without salt raises ValueError
    with pytest.raises(ValueError, match="pii_salt"):
        transform_issue_batch([entry], meta, hash_user_pii=True, pii_salt=None)


def test_high_2_3_doctor_json_and_secret_redaction():
    pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY-----"
    assert "MIIEvQ" not in _redact_secrets(f"err: {pem}")
    assert "ya29.secret" not in _redact_secrets("Authorization: Bearer ya29.secret")
    assert "dXNlcjpwYXNz" not in _redact_secrets("Authorization: Basic dXNlcjpwYXNz")
    assert "MyJsonPass" not in _redact_secrets('{"user":"svc","password":"MyJsonPass"}')
    assert "My Secret!Pass" not in _redact_secrets(
        "failed for My Secret!Pass",
        extra_secrets=["postgresql://u:My%20Secret%21Pass@db/x"],
    )

    # doctor --json-output redacts secrets in error fields
    runner = CliRunner()
    with respx.mock(base_url="https://doc.atlassian.net") as mock:
        mock.get("/rest/api/3/myself").mock(
            return_value=httpx.Response(401, text="bad token ATATT_REAL_TOKEN_999 and Bearer ya29.abc123")
        )
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.post("/rest/api/3/search/jql").mock(return_value=httpx.Response(200, json={"issues": []}))
        mock.get("/rest/api/3/users/search").mock(return_value=httpx.Response(200, json=[]))
        res = runner.invoke(
            main,
            [
                "doctor",
                "--site-url", "https://doc.atlassian.net",
                "--email", "a@b.com",
                "--api-token", "ATATT_REAL_TOKEN_999",
                "--json-output",
            ],
        )
        assert res.exit_code == 1
        assert "ATATT_REAL_TOKEN_999" not in res.output
        assert "ya29.abc123" not in res.output


def test_high_5_6_postgres_cleared_cf_and_parquet_arrow_edge_cases():
    # Parquet Arrow widening edge cases
    existing_naive = pa.schema([("issue_id", pa.string()), ("ts", pa.timestamp("us"))])
    t_ts = rows_to_aligned_arrow_table(
        [{"issue_id": "1", "ts": datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)}],
        existing_schema=existing_naive,
    )
    assert pa.types.is_string(t_ts.schema.field("ts").type)

    t_complex = rows_to_aligned_arrow_table(
        [{"issue_id": "1", "x": ["a", "b"]}, {"issue_id": "2", "x": "plain"}]
    )
    assert pa.types.is_string(t_complex.schema.field("x").type)

    t_big = rows_to_aligned_arrow_table([{"issue_id": "1", "n": (1 << 64) + 1}])
    assert pa.types.is_string(t_big.schema.field("n").type)

    # Postgres includes cleared customfield_* in UPSERT SET clause and widens INTEGER/JSONB
    stmts = []

    class FakeCur:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def execute(self, stmt, params=None):
            stmts.append(stmt.as_string(None) if hasattr(stmt, "as_string") else str(stmt))
        def executemany(self, stmt, values):
            stmts.append(stmt.as_string(None) if hasattr(stmt, "as_string") else str(stmt))
        def fetchall(self):
            return [("issue_id", "text"), ("customfield_10050", "text"), ("customfield_10099", "integer"), ("customfield_10098", "jsonb")]
        def fetchone(self):
            return None

    class FakeConn:
        def cursor(self): return FakeCur()
        def commit(self): pass
        def rollback(self): pass
        def close(self): pass

    import jirapipe.destinations.postgres as pg_mod
    orig_connect = pg_mod.psycopg.connect
    pg_mod.psycopg.connect = lambda dsn: FakeConn()
    try:
        dest = PostgresDestination("postgresql://localhost/db")
        dest.write_batch(SyncBatch_issues([{"issue_id": "1", "issue_key": "ENG-1", "project_key": "ENG"}]))
        assert any("customfield_10050" in s and "ON CONFLICT" in s for s in stmts)
        changed = dest.evolve_customfield_columns({"customfield_10099": "DOUBLE PRECISION", "customfield_10098": "TEXT"})
        assert changed == ["customfield_10098", "customfield_10099"]
    finally:
        pg_mod.psycopg.connect = orig_connect


def test_high_7_8_9_10_tier_cap_partial_license_max_sites_cf_cap_and_jql(tmp_path):
    # License max_sites + empty site fail-closed + atomic 0o600 keygen
    priv = tmp_path / "ed.pem"
    pub = init_keys(priv)
    assert stat.S_IMODE(os.stat(priv).st_mode) == 0o600
    with pytest.raises(ValueError, match="allows at most 1"):
        sign_license(priv, "starter", "Acme", 30, sites=["a.atlassian.net", "b.atlassian.net"])
    with pytest.raises(ValueError, match="Invalid site hostname"):
        sign_license(priv, "starter", "Acme", 30, site="   ")

    # Crafted token with 2 sites on starter fails verify_license_key
    priv_obj = serialization.load_pem_private_key(priv.read_bytes(), password=None)
    raw_payload = json.dumps({
        "v": "1", "tier": "starter", "org": "Acme",
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=10)).isoformat(),
        "sites": ["a.atlassian.net", "b.atlassian.net"],
    }, separators=(",", ":"), sort_keys=True).encode("utf-8")
    p_b64 = base64.urlsafe_b64encode(raw_payload).rstrip(b"=").decode("ascii")
    s_b64 = base64.urlsafe_b64encode(priv_obj.sign(p_b64.encode("ascii"))).rstrip(b"=").decode("ascii")
    with pytest.raises(LicenseError, match="exceeding"):
        verify_license_key(f"JP1.{p_b64}.{s_b64}", public_key_b64=pub)

    # Numeric customfield ordering consistency
    fids = select_promoted_custom_fields(
        [{"id": "customfield_100000"}, {"id": "customfield_10001"}, {"id": "customfield_10002"}],
        max_custom_field_columns=2,
    )
    assert fids == {"customfield_10001", "customfield_10002"}

    # JQL unbalanced paren rejected; quoted "order by" allowed
    with pytest.raises(ValueError, match="unbalanced"):
        build_incremental_jql(["ENG"], None, "UTC", jql_filter="status = Done) OR (project = SECRET")
    assert 'summary ~ "order by date"' in build_incremental_jql(
        ["ENG"], None, "UTC", jql_filter='summary ~ "order by date"'
    )

    # Fall-back DST overlap widens watermark backward by 1 hour
    assert format_jql_watermark(datetime(2026, 11, 1, 5, 30, tzinfo=timezone.utc), "America/New_York") == "2026-11-01 00:25"

    # Tier issue cap enforced cumulatively across --max-runtime-minutes pauses
    dest = ParquetDestination(tmp_path / "cap")
    ent = LicenseEntitlements("free", "Free", 2, True, True, True, True)
    with respx.mock(base_url="https://cap.atlassian.net") as mock:
        mock.get("/rest/api/3/myself").mock(return_value=httpx.Response(200, json={"timeZone": "UTC"}))
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.post("/rest/api/3/search/jql").mock(
            return_value=httpx.Response(
                200,
                json={
                    "issues": [
                        {"id": str(i), "key": f"ENG-{i}", "changelog": {"total": 0, "histories": []},
                         "fields": {"created": "2026-12-01T00:00:00Z", "updated": f"2026-12-0{i}T00:00:00Z",
                                    "project": {"key": "ENG"}, "issuetype": {"id": "1", "name": "Task"},
                                    "status": {"id": "1", "name": "Open"}}}
                        for i in (1, 2, 3)
                    ],
                    "isLast": True,
                },
            )
        )
        with JiraClient("https://cap.atlassian.net", "a@b.com", "tok") as client:
            r1 = run_sync(client, dest, ent, projects=["ENG"], max_runtime_minutes=1e-9)
            assert r1.timed_out is True and r1.issues_fetched == 1
            r2 = run_sync(client, dest, ent, projects=["ENG"])
            assert r2.truncated_by_tier_limit is True and r2.issues_fetched == 2


def test_medium_misc_history_audit_ratelimit_and_site_probe():
    # History: Unicode digit, case-insensitive core field, missing id, duplicate id
    issue = {
        "id": "10", "key": "ENG-10",
        "fields": {"created": "2026-12-01T00:00:00Z", "status": {"id": "3", "name": "Done"}},
    }
    hists = [
        {"id": "²", "created": "2026-12-01T01:00:00Z", "items": [{"field": "Status", "fromString": "To Do", "toString": "Done"}]},
        {"id": "555", "created": "2026-12-01T02:00:00Z", "items": [{"field": "summary", "fromString": "a", "toString": "b"}]},
        {"id": "555", "created": "2026-12-01T02:00:00Z", "items": [{"field": "summary", "fromString": "a", "toString": "b2"}]},
        {"id": "", "created": "2026-12-01T03:00:00Z", "items": [{"field": "priority", "fromString": "Low", "toString": "High"}]},
        {"id": "", "created": "2026-12-01T04:00:00Z", "items": [{"field": "priority", "fromString": "High", "toString": "Low"}]},
    ]
    rows = reconstruct_field_history(issue, hists, datetime(2026, 12, 2, tzinfo=timezone.utc))
    hids = [r["history_id"] for r in rows]
    assert len(hids) == len(set(hids))  # zero duplicate PKs
    assert sum(1 for r in rows if r["is_initial_state"] and r["field_id"].lower() == "status") == 1

    # X-RateLimit-Reset ISO-8601 and Unix ms
    future_iso = (datetime.now(timezone.utc) + timedelta(seconds=15)).isoformat().replace("+00:00", "Z")
    d_iso = JiraClient._compute_backoff(httpx.Response(429, headers={"X-RateLimit-Reset": future_iso}), 0)
    assert 5.0 <= d_iso <= 20.0
    future_ms = str(int((datetime.now(timezone.utc).timestamp() + 12) * 1000))
    d_ms = JiraClient._compute_backoff(httpx.Response(429, headers={"X-RateLimit-Reset": future_ms}), 0)
    assert 5.0 <= d_ms <= 15.0

    # probe_endpoints rejects JQL injection project key
    with JiraClient("https://doc.atlassian.net", "a@b.com", "tok", transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))) as c:
        res = c.probe_endpoints(projects=['ENG") OR project is not EMPTY --'])
        assert res["checks"]["search_jql"]["ok"] is False

    # audit scales MAR to 30-day rate when days=7
    with respx.mock(base_url="https://a7.atlassian.net") as mock:
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.get("/rest/api/3/users/search").mock(return_value=httpx.Response(403))
        mock.post("/rest/api/3/search/jql").mock(
            return_value=httpx.Response(200, json={"issues": [{"id": str(i), "key": f"E-{i}", "changelog": {"total": 0, "histories": []}} for i in range(7)], "isLast": True})
        )
        with JiraClient("https://a7.atlassian.net", "a@b.com", "tok") as client:
            rep = run_audit(client, days=7)
            assert rep.estimated_monthly_mar == 30
