"""Regression tests for Pass-3 audit fixes in JiraPipe v1.2.3."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
import stat
from unittest.mock import MagicMock, patch

from click.testing import CliRunner
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx
import pyarrow as pa
import pyarrow.parquet as pq
import pytest
import respx

from jirapipe.audit import run_audit
from jirapipe.cli import _extract_dsn_secrets, _redact_secrets, main as cli_main
from jirapipe.destinations.bigquery import _serialize_bq_row
from jirapipe.destinations.parquet import ParquetDestination, rows_to_aligned_arrow_table
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_val
from jirapipe.jira_client import (
    JiraApiError,
    JiraClient,
    _enforce_same_host,
    _validate_api_path,
    _validate_site_url,
)
from jirapipe.license import LicenseEntitlements, LicenseError, _extract_host, verify_license_key
from jirapipe.pipeline import build_incremental_jql, format_jql_watermark, run_sync
from jirapipe.transform import (
    SyncBatch,
    extract_adf_text,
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


def test_ssrf_idna_ipv6_port_zero_path_and_cloud_id():
    for bad_url in (
        "https://127.0\u30020\u30021",
        "https://metadata.google\u3002internal",
        "https://[64:ff9b::127.0.0.1]",
        "https://[::7f00:1]",
        "https://[::ffff:0:127.0.0.1]",
        "https://224.0.0.1",
    ):
        with pytest.raises(ValueError):
            _validate_site_url(bad_url)

    with pytest.raises(JiraApiError):
        _enforce_same_host("https://acme.atlassian.net:0/rest/api/3/myself", "acme.atlassian.net", 443)

    for bad_path in (
        "/rest/api/3/%2e%2e/secret",
        "/rest/api/3/issues\r\nX-Injected: 1",
        "/rest/api/3/issues\x00",
    ):
        with pytest.raises(JiraApiError):
            _validate_api_path(bad_path)

    with pytest.raises(ValueError):
        JiraClient("https://acme.atlassian.net", "a@b.com", "tok", cloud_id="   ")

    uid = "11111111-2222-3333-4444-555555555555"
    with respx.mock(base_url="https://acme.atlassian.net") as mock:
        route = mock.get("/_edge/tenant_info").mock(
            return_value=httpx.Response(200, json={"cloudId": uid.upper()})
        )
        with JiraClient("https://acme.atlassian.net", "a@b.com", "tok", cloud_id=uid) as client:
            client.verify_cloud_id_binding()
            client.verify_cloud_id_binding()
            assert route.call_count == 1


def test_license_and_keygen_strict_host_and_atomic_init_keys(tmp_path: Path):
    keygen = _import_keygen()

    for bad in ("http://acme.atlassian.net", "https://acme.atlassian.net/jira", "ftp://acme.atlassian.net"):
        assert _extract_host(bad) == ""
        with pytest.raises(ValueError):
            keygen._normalize_site_host(bad)

    priv_obj = Ed25519PrivateKey.generate()
    pub = base64.urlsafe_b64encode(priv_obj.public_key().public_bytes_raw()).rstrip(b"=").decode("ascii")
    payload = {"tier": "team", "org": "Acme", "exp": 4102444800, "sites": ["acme.atlassian.net"]}
    p_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode("ascii")
    s_b64 = base64.urlsafe_b64encode(priv_obj.sign(p_b64.encode("ascii"))).rstrip(b"=").decode("ascii")
    key = f"JP1.{p_b64}.{s_b64}"

    with pytest.raises(LicenseError):
        verify_license_key(key, site_url="   ", public_key_b64=pub)

    key_file = tmp_path / "private.pem"
    key_file.write_text("old-content", encoding="utf-8")
    os.chmod(key_file, 0o644)
    pub_out = keygen.init_keys(key_file, force=True)
    assert pub_out
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600


def test_pagination_string_is_last_users_cap_and_missing_total():
    with respx.mock(base_url="https://pag.atlassian.net") as mock:
        calls = {"search": 0, "users": 0, "cl": 0, "wl": 0}

        def search_handler(request: httpx.Request) -> httpx.Response:
            calls["search"] += 1
            if calls["search"] == 1:
                return httpx.Response(
                    200,
                    json={
                        "issues": [{"id": "1", "key": "ENG-1", "fields": {}}],
                        "isLast": "false",
                        "nextPageToken": "tok2",
                    },
                )
            return httpx.Response(
                200,
                json={
                    "issues": [{"id": "2", "key": "ENG-2", "fields": {}}],
                    "isLast": "true",
                },
            )

        def users_handler(request: httpx.Request) -> httpx.Response:
            calls["users"] += 1
            start_at = int(request.url.params.get("startAt", "0"))
            if start_at == 0:
                return httpx.Response(
                    200,
                    json=[{"accountId": f"u{i}", "accountType": "atlassian", "active": True} for i in range(50)],
                )
            if start_at == 50:
                return httpx.Response(
                    200,
                    json=[{"accountId": "u50", "accountType": "atlassian", "active": True}],
                )
            return httpx.Response(200, json=[])

        def cl_handler(request: httpx.Request) -> httpx.Response:
            calls["cl"] += 1
            start_at = int(request.url.params.get("startAt", "0"))
            if start_at == 0:
                return httpx.Response(
                    200,
                    json={"values": [{"id": "1"}], "maxResults": 1, "isLast": "false"},
                )
            return httpx.Response(
                200,
                json={"values": [{"id": "2"}], "maxResults": 1, "isLast": "true"},
            )

        def wl_handler(request: httpx.Request) -> httpx.Response:
            calls["wl"] += 1
            start_at = int(request.url.params.get("startAt", "0"))
            if start_at == 0:
                return httpx.Response(
                    200,
                    json={"worklogs": [{"id": "10"}], "maxResults": 1},
                )
            return httpx.Response(200, json={"worklogs": [], "maxResults": 1})

        mock.post("/rest/api/3/search/jql").mock(side_effect=search_handler)
        mock.get("/rest/api/3/users/search").mock(side_effect=users_handler)
        mock.get("/rest/api/3/issue/ENG-1/changelog").mock(side_effect=cl_handler)
        mock.get("/rest/api/3/issue/ENG-1/worklog").mock(side_effect=wl_handler)

        with JiraClient("https://pag.atlassian.net", "a@b.com", "tok") as client:
            issues = list(client.iter_issues_jql("project = ENG"))
            assert [i["key"] for i in issues] == ["ENG-1", "ENG-2"]
            assert client.get_active_user_count_estimate() == 51
            assert [h["id"] for h in client.get_full_changelog("ENG-1", inline_changelog={"histories": [], "total": 2})] == ["1", "2"]
            assert [w["id"] for w in client.get_full_worklogs("ENG-1", inline_worklog={"worklogs": [], "total": 1})] == ["10"]


def test_transform_pii_redaction_history_dedup_and_sla_fallbacks():
    salt = "unit-test-salt"
    norm_user = normalize_customfield_value(
        {"key": "alice_key", "value": "Alice Example", "displayName": "Alice Example"},
        pii_salt=salt,
        is_user_field=True,
    )
    assert "alice_key" not in str(norm_user)
    assert "Alice Example" not in str(norm_user)

    norm_nested = normalize_customfield_value(
        {"nested": {"approver": {"emailAddress": "bob@acme.com", "displayName": "Bob"}}},
        pii_salt=salt,
        is_user_field=False,
    )
    assert "bob@acme.com" not in str(norm_nested)
    assert "Bob" not in str(norm_nested)

    assert extract_adf_text({"type": "doc", "content": "hello"}) is None

    issue = {
        "id": "100",
        "key": "ENG-100",
        "fields": {
            "created": "2026-12-01T00:00:00Z",
            "status": {"id": "3", "name": "Done"},
            "issuetype": {"id": "1", "name": "Task"},
        },
    }
    huge_id = "9" * 5000
    hists = [
        {"id": 0, "created": "2026-12-01T00:30:00Z", "items": [{"field": "Status", "fromString": "Open", "toString": "In Progress"}]},
        {"id": "1", "created": "2026-12-01T01:00:00Z", "items": [{"field": "status", "fromString": "In Progress", "toString": "Done"}]},
        {"id": "01", "created": "2026-12-01T01:00:00Z", "items": [{"field": "status", "fromString": "In Progress", "toString": "Done"}]},
        {"id": "anon_000001", "created": "2026-12-01T01:30:00Z", "items": [{"field": "Issue Type", "fromString": "Story", "toString": "Task"}]},
        {"id": "", "created": "2026-12-01T02:00:00Z", "items": [{"field": "issuetype", "fromString": "Task", "toString": "Bug"}]},
        {"id": huge_id, "created": "2026-12-01T03:00:00Z", "items": [{"field": "Secret Text", "fromString": "top secret", "toString": "newer secret"}]},
    ]
    rows = reconstruct_field_history(
        issue,
        hists,
        synced_at=datetime(2026, 12, 1, 4, 0, tzinfo=timezone.utc),
        exclude_free_text=True,
        free_text_fields={"secret text"},
        pii_salt=salt,
    )
    status_initial = [r for r in rows if r["is_initial_state"] and r["field_id"].lower() == "status"]
    type_initial = [r for r in rows if r["is_initial_state"] and r["field_id"].replace(" ", "").lower() == "issuetype"]
    assert len(status_initial) == 1
    assert len(type_initial) == 1
    assert any(r["history_id"].endswith(":000000000000:0000") for r in rows)
    assert any(":anon_000001:" in r["history_id"] for r in rows)
    assert any(":__anon_000001:" in r["history_id"] for r in rows)
    assert len([r for r in rows if r["field_id"].lower() == "status" and not r["is_initial_state"]]) == 2
    secret_rows = [r for r in rows if r["field_id"] == "Secret Text"]
    assert secret_rows and secret_rows[0]["from_string"] is None and secret_rows[0]["to_string"] is None

    batch = transform_issue_batch(
        [
            {
                "issue": {
                    "id": "200",
                    "key": "SUP-1",
                    "fields": {
                        "created": "2026-12-01T00:00:00Z",
                        "updated": "2026-12-01T01:00:00Z",
                        "project": {"key": "SUP"},
                        "status": {"id": "1", "name": "Open"},
                        "issuetype": {"id": "1", "name": "Incident"},
                        "customfield_10001": "should be redacted",
                    },
                },
                "histories": [],
                "worklogs": [],
                "slas": [
                    {"completedCycles": [{"startTime": {"iso8601": "2026-12-01T00:00:00Z"}, "stopTime": {"iso8601": "2026-12-01T00:10:00Z"}, "breached": False}]},
                    {"completedCycles": [{"startTime": {"iso8601": "2026-12-01T00:00:00Z"}, "stopTime": {"iso8601": "2026-12-01T00:20:00Z"}, "breached": True}]},
                ],
            }
        ],
        fields_meta=[{"id": "customfield_10001", "name": "Internal Notes", "custom": True, "schema": {"custom": "com.atlassian.jira.plugin.system.customfieldtypes:readonlyfield"}}],
        allowed_custom_fields={"customfield_10001"},
        exclude_free_text=True,
    )
    assert batch.issues[0].get("customfield_10001") is None
    sla_keys = {r["sla_cycle_id"] for r in batch.jsm_sla_cycles}
    assert len(sla_keys) == 2


def test_pipeline_jql_cross_scope_cap_datetime_min_and_audit(tmp_path: Path):
    with pytest.raises(ValueError, match="unterminated string literal"):
        build_incremental_jql(["ENG"], None, "UTC", jql_filter='summary ~ "x"" ) OR (project = SECRET')

    assert format_jql_watermark(datetime(1, 1, 1, 0, 0, tzinfo=timezone.utc), "UTC") == "0001-01-01 00:00"

    dest = ParquetDestination(tmp_path / "cross")
    ent = LicenseEntitlements("free", "Free", 1, True, True, True, True)
    with respx.mock(base_url="https://cross.atlassian.net") as mock:
        mock.get("/rest/api/3/myself").mock(return_value=httpx.Response(200, json={"timeZone": "UTC"}))
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))

        def search_fn(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode())
            if '"ENG"' in body["jql"]:
                issues = [
                    {"id": "1", "key": "ENG-1", "changelog": {"total": 0, "histories": []},
                     "fields": {"created": "2026-12-01T00:00:00Z", "updated": "2026-12-01T01:00:00Z",
                                "project": {"key": "ENG"}, "issuetype": {"id": "1", "name": "Task"},
                                "status": {"id": "1", "name": "Open"}}}
                ]
            else:
                issues = [
                    {"id": "2", "key": "OPS-1", "changelog": {"total": 0, "histories": []},
                     "fields": {"created": "2026-12-01T00:00:00Z", "updated": "2026-12-01T02:00:00Z",
                                "project": {"key": "OPS"}, "issuetype": {"id": "1", "name": "Task"},
                                "status": {"id": "1", "name": "Open"}}}
                ]
            return httpx.Response(200, json={"issues": issues, "isLast": True})

        mock.post("/rest/api/3/search/jql").mock(side_effect=search_fn)
        with JiraClient("https://cross.atlassian.net", "a@b.com", "tok") as client:
            r1 = run_sync(client, dest, ent, projects=["ENG"])
            assert r1.issues_fetched == 1 and r1.truncated_by_tier_limit is False
            r2 = run_sync(client, dest, ent, projects=["OPS"])
            assert r2.truncated_by_tier_limit is True and r2.issues_fetched == 0

    with respx.mock(base_url="https://aud.atlassian.net") as mock:
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.get("/rest/api/3/users/search").mock(return_value=httpx.Response(200, json=[]))
        raw_audit = (
            b'{"issues":[{"id":"1","key":"ENG-1","fields":{"updated":"2026-12-01T00:00:00Z",'
            b'"comment":{"total":0,"comments":[]},"worklog":{"total":Infinity,"worklogs":[]}},'
            b'"changelog":{"total":2,"histories":[{"id":"1","items":[{"field":"status"}]},'
            b'{"id":"01","items":[{"field":"status"}]}]}}],"isLast":true}'
        )
        mock.post("/rest/api/3/search/jql").mock(
            return_value=httpx.Response(
                200,
                content=raw_audit,
                headers={"Content-Type": "application/json"},
            )
        )
        with JiraClient("https://aud.atlassian.net", "a@b.com", "tok") as client:
            rep = run_audit(client, projects=["ENG"], days=30)
            assert rep.changelog_field_items_30d == 1


def test_destinations_and_sql_parity(tmp_path: Path):
    # Parquet type alignment & UTC alias
    tbl = rows_to_aligned_arrow_table(
        [{"id": "1", "n": 2**54 + 1}, {"id": "2", "n": 1.5}],
        existing_schema=None,
    )
    assert pa.types.is_string(tbl.schema.field("n").type)

    tbl_dec = rows_to_aligned_arrow_table(
        [{"id": "1", "d": Decimal("12.34")}, {"id": "2", "d": "text"}],
        existing_schema=None,
    )
    assert pa.types.is_string(tbl_dec.schema.field("d").type)

    tbl_dec_exact = rows_to_aligned_arrow_table(
        [{"id": "1", "d": Decimal("12.34")}],
        existing_schema=pa.schema([("id", pa.string()), ("d", pa.decimal128(10, 2))]),
    )
    assert pa.types.is_decimal128(tbl_dec_exact.schema.field("d").type)

    tbl_bin = rows_to_aligned_arrow_table([{"id": "1", "b": b"abc"}], existing_schema=None)
    assert pa.types.is_binary(tbl_bin.schema.field("b").type)

    tbl_ts = rows_to_aligned_arrow_table(
        [{"id": "1", "ts": "2026-12-01T00:00:00Z"}],
        existing_schema=pa.schema([("id", pa.string()), ("ts", pa.timestamp("us", tz="Etc/UTC"))]),
    )
    assert tbl_ts.num_rows == 1

    # Parquet accurate counts & no empty partition rewrite
    dest = ParquetDestination(tmp_path / "pq", partition_issues_by_project=True, deferred_compaction=True)
    batch_counts = dest.write_batch(SyncBatch(issues=[{"issue_id": "1", "project_key": "ENG"}, {"issue_id": "", "project_key": "ENG"}]))
    assert batch_counts["issues"] == 1
    dest.finalize()
    assert dest.get_existing_issue_ids() == {"1"}
    pq_file = next((tmp_path / "pq" / "issues").rglob("*.parquet"))
    assert pq.read_table(pq_file).num_rows == 1

    # S3 endpoint URL rejects newline/query/fragment
    for bad_ep in ("https://r2.example.com\nX:1", "https://r2.example.com?a=1", "https://r2.example.com#frag"):
        with pytest.raises(ValueError):
            S3ParquetDestination("s3://bucket/prefix", endpoint_url=bad_ep)

    # Postgres: SMALLINT -> DOUBLE PRECISION, atomic commit=False, read rollback
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "public"
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    pg._conn = conn
    cur.fetchall.return_value = [("issue_id", "character varying"), ("customfield_100", "smallint")]
    assert pg.get_existing_columns("issues") == {
        "issue_id": "CHARACTER VARYING",
        "customfield_100": "SMALLINT",
    }
    conn.rollback.assert_called_once()
    conn.commit.reset_mock()
    pg.evolve_customfield_columns(
        {"customfield_100": "DOUBLE PRECISION", "customfield_200": "TEXT"},
        commit=False,
    )
    sqls = [str(c.args[0]) for c in cur.execute.call_args_list]
    assert any("DOUBLE PRECISION" in s for s in sqls)
    conn.commit.assert_not_called()

    # BigQuery serialization: case-insensitive lookup, NUMERIC Decimal, UTC DATE, non-integral float -> None
    from google.cloud import bigquery

    schema = [
        bigquery.SchemaField("CUSTOMFIELD_100", "NUMERIC"),
        bigquery.SchemaField("due_date", "DATE"),
        bigquery.SchemaField("count_i", "INT64"),
    ]
    tz_plus2 = datetime(2026, 12, 1, 0, 30, tzinfo=timezone(timedelta(hours=2)))
    bq_row = _serialize_bq_row(
        {
            "customfield_100": Decimal("19.95"),
            "due_date": tz_plus2,
            "count_i": 1.5,
        },
        schema,
    )
    assert bq_row["CUSTOMFIELD_100"] == "19.95"
    assert bq_row["due_date"] == "2026-11-30"
    assert bq_row["count_i"] is None

    # Snowflake serialization: UTC DATE, bare NUMBER defaults to scale 0, NUMBER(10,2) keeps Decimal, PK 0 preserved
    assert _serialize_sf_val(tz_plus2, "DATE") == "2026-11-30"
    assert _serialize_sf_val(1.25, "NUMBER") is None
    assert _serialize_sf_val(1.25, "NUMBER(10,2)") == Decimal("1.25")
    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "PUBLIC"
    sf._issue_columns = {}
    sf_cur = MagicMock()
    sf_cur.fetchall.return_value = [("customfield_100", "NUMBER", None, None)]
    sf.conn = MagicMock()
    sf.conn.cursor.return_value = sf_cur
    sf.ensure_schema()
    assert sf._issue_columns["customfield_100"] == "DOUBLE"
    assert sf._merge_table("issues", "issue_id", [("issue_id", "VARCHAR")], [{"issue_id": 0}]) == 1

    # SQL parity
    root = Path(__file__).resolve().parent.parent
    tis = (root / "sql" / "time_in_status.sql").read_text(encoding="utf-8")
    sla = (root / "sql" / "jsm_sla_compliance.sql").read_text(encoding="utf-8")
    assert "WHEN e.entered_at IS NULL THEN NULL" in tis
    assert "c.breached IS NOT NULL" in sla and "c.breached = FALSE" in sla


def test_cli_redaction_and_snowflake_prevalidation():
    trunc_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef123456\nno end here"
    red_pem = _redact_secrets(trunc_pem)
    assert "abcdef123456" not in red_pem
    assert "[REDACTED PRIVATE KEY]" in red_pem

    nested = r'{"inner": "{\"password\": \"s3cr3tVal\"}"}'
    assert "s3cr3tVal" not in _redact_secrets(nested)

    assert "YWJj" not in _redact_secrets("Authorization: Basic YWJj%3D")
    assert "tok12345" not in _redact_secrets("Bearer:tok12345")
    assert "987654" not in _redact_secrets('{"password": 987654}')
    assert "yamls3cr3t" not in _redact_secrets("password: yamls3cr3t\nother: ok")
    assert "sqsecret" not in _redact_secrets("{'password': 'sqsecret'}")

    dsn = "postgres://user:my%253Ds3cr3t@[broken/host"
    extracted = _extract_dsn_secrets(dsn)
    assert "my=s3cr3t" in extracted
    assert "my%3ds3cr3t" not in _redact_secrets("failed with my%3ds3cr3t", extra_secrets=[dsn]).lower()

    runner = CliRunner()
    with patch("jirapipe.cli.JiraClient") as mock_client:
        res = runner.invoke(
            cli_main,
            [
                "sync",
                "--site-url", "https://acme.atlassian.net",
                "--email", "a@b.com",
                "--api-token", "tok",
                "--dest", "snowflake",
                "--sf-account", "acct",
                "--sf-user", "usr",
                "--sf-database", "db",
            ],
        )
        assert res.exit_code != 0
        assert "Snowflake authentication requires" in res.output
        mock_client.assert_not_called()
