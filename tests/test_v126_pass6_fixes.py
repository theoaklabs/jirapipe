"""Regression tests for Pass-6 audit fixes in JiraPipe v1.2.6."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import time
from unittest.mock import MagicMock, patch

import httpx
import pytest
import respx

from jirapipe.audit import run_audit
from jirapipe.cli import _extract_dsn_secrets, _redact_secrets
from jirapipe.destinations.bigquery import BigQueryDestination, _serialize_bq_row
from jirapipe.destinations.parquet import ParquetDestination, _encode_bytes_for_text
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination, parse_s3_uri
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_val
from jirapipe.jira_client import JiraClient, _build_client_transport_kwargs, _validate_site_url
from jirapipe.license import LicenseEntitlements
from jirapipe.pipeline import run_sync
from jirapipe.transform import (
    SyncBatch,
    _contains_adf_doc,
    _redact_nested_pii,
    _sanitize_json_value,
    extract_adf_text,
    normalize_customfield_value,
    transform_issue_batch,
)


def test_transform_pii_depth_and_sla_pass6():
    salt = "pass6-salt"

    # M1: cascading-select user object, expanded user keys, inlineCard & string accountId=
    casc = normalize_customfield_value(
        {"value": "Alice Smith", "child": {"value": "alice@corp.com"}, "accountId": "712020:abc"},
        pii_salt=salt,
        is_user_field=True,
    )
    assert "Alice Smith" not in str(casc) and "alice@corp.com" not in str(casc)

    owner_obj = normalize_customfield_value(
        {"name": "Alice Smith", "owner": "alice@corp.com"},
        pii_salt=salt,
        is_user_field=False,
    )
    assert "Alice Smith" not in str(owner_obj)

    adf_txt = extract_adf_text(
        {
            "type": "doc",
            "content": [
                {
                    "type": "paragraph",
                    "content": [
                        {"type": "inlineCard", "attrs": {"url": "https://foo.atlassian.net/people?accountId=712020:xyz"}}
                    ],
                }
            ],
        },
        pii_salt=salt,
    )
    assert "712020:xyz" not in str(adf_txt)

    str_acc = normalize_customfield_value(
        "https://foo.atlassian.net/user?accountId=712020:str",
        pii_salt=salt,
        is_user_field=False,
    )
    assert "712020:str" not in str(str_acc)

    # L11: bounded recursion in _contains_adf_doc, _redact_nested_pii, _sanitize_json_value
    deep: dict = {"leaf": "ok"}
    for _ in range(120):
        deep = {"n": deep}
    assert _contains_adf_doc(deep) is True
    assert "redacted-depth-limit" in json.dumps(_redact_nested_pii(deep, salt))
    assert _sanitize_json_value(deep) is not None

    # L12: mention literal pii_ prefix is still hashed; non-user name/key preserved
    red_m = _redact_nested_pii(
        {"type": "mention", "attrs": {"text": "pii_alice", "id": "pii_712020", "localId": "pii_loc"}},
        salt,
    )
    assert red_m["attrs"]["text"] != "pii_alice"
    assert red_m["attrs"]["id"] != "pii_712020"
    assert red_m["attrs"]["localId"] != "pii_loc"

    non_user = _redact_nested_pii({"key": "PROJ-1", "name": "Priority High", "id": "10"}, salt)
    assert non_user == {"key": "PROJ-1", "name": "Priority High", "id": "10"}

    # L13: unnamed SLA dedup collision avoided
    batch = transform_issue_batch(
        [
            {
                "issue": {
                    "id": "1",
                    "key": "ENG-1",
                    "fields": {
                        "created": "2026-12-01T00:00:00Z",
                        "updated": "2026-12-01T01:00:00Z",
                        "project": {"key": "ENG"},
                        "status": {"id": "1", "name": "Open"},
                        "issuetype": {"id": "1", "name": "Task"},
                    },
                },
                "histories": [],
                "worklogs": [],
                "slas": [
                    {"name": "TTFR", "ongoingCycle": {"breached": False}},
                    {"name": "TTFR#2", "ongoingCycle": {"breached": True}},
                    {"name": "TTFR", "ongoingCycle": {"breached": False}},
                ],
            }
        ],
        [],
        include_jsm_slas=True,
    )
    assert len(batch.jsm_sla_cycles) == 3


def test_jira_client_pipeline_audit_and_keygen_pass6(tmp_path: Path, monkeypatch):
    # L17: reject URL path in _validate_site_url
    with pytest.raises(ValueError):
        _validate_site_url("https://acme.atlassian.net/jira")

    # M4: proxy-only DNS skipped & proxy host recorded
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.local:8080")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    with patch("jirapipe.jira_client.socket.getaddrinfo", side_effect=OSError("no dns")):
        with JiraClient("https://corp-vpc.atlassian.net", "a@b.com", "tok") as client:
            assert client.site_url == "https://corp-vpc.atlassian.net"
            client._record_proxy_host("https://corp-vpc.atlassian.net/rest/api/3/myself")
            assert "proxy.corp.local" in client.contacted_hosts

    # M4: NO_PROXY still bypasses proxy
    monkeypatch.setenv("NO_PROXY", "direct.atlassian.net")
    kw = _build_client_transport_kwargs(None)
    with httpx.Client(**kw) as c:
        assert c._transport_for_url(httpx.URL("https://direct.atlassian.net")) is kw["transport"]
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)

    # M5: JSM page 2+ 403/404 returns None (not partial set)
    with respx.mock(base_url="https://jsm6.atlassian.net") as mock:
        mock.get("/rest/servicedeskapi/servicedesk").mock(
            side_effect=[
                httpx.Response(200, json={"isLastPage": False, "values": [{"id": "1", "projectKey": "SD1"}]}),
                httpx.Response(403, json={"error": "denied"}),
            ]
        )
        with JiraClient("https://jsm6.atlassian.net", "a@b.com", "tok") as client:
            assert client.get_jsm_project_keys() is None

    # M6: empty-string id in changelog does not terminate early; sig: ID does not collide
    with respx.mock(base_url="https://cl6.atlassian.net") as mock:
        mock.get("/rest/api/3/issue/ENG-1/changelog").mock(
            side_effect=[
                httpx.Response(200, json={"total": 3, "isLast": False, "values": [{"id": "", "items": [{"field": "a"}]}]}),
                httpx.Response(200, json={"total": 3, "isLast": False, "values": [{"id": "", "items": [{"field": "b"}]}]}),
                httpx.Response(200, json={"total": 3, "isLast": True, "values": [{"id": "9", "items": [{"field": "c"}]}]}),
            ]
        )
        with JiraClient("https://cl6.atlassian.net", "a@b.com", "tok") as client:
            hist = client.get_full_changelog("ENG-1", inline_changelog={"histories": [], "total": 3})
            assert len(hist) == 3

    # L14: repeated id-less /users/search stops immediately
    with respx.mock(base_url="https://usr6.atlassian.net") as mock:
        route = mock.get("/rest/api/3/users/search").mock(
            return_value=httpx.Response(
                200,
                json=[{"accountType": "atlassian", "active": True, "displayName": f"U{i}"} for i in range(50)],
            )
        )
        with JiraClient("https://usr6.atlassian.net", "a@b.com", "tok") as client:
            assert client.get_active_user_count_estimate(max_users=2000) == 50
            assert route.call_count == 2

    # M7: whitespace id AND key respect max_issues
    dest = ParquetDestination(tmp_path / "p6pipe")
    ent = LicenseEntitlements("free", "Free", 2, True, True, True, True)
    issues_blank = [
        {
            "id": "  ",
            "key": "   ",
            "changelog": {"total": 0, "histories": []},
            "fields": {
                "created": "2026-12-01T00:00:00Z",
                "updated": "2026-12-01T01:00:00Z",
                "project": {"key": "PROJ"},
                "status": {"id": "1", "name": "Open"},
                "issuetype": {"id": "1", "name": "Task"},
            },
        }
        for _ in range(5)
    ]
    with respx.mock(base_url="https://pipe6.atlassian.net") as mock:
        mock.get("/rest/api/3/myself").mock(return_value=httpx.Response(200, json={"timeZone": "UTC"}))
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.post("/rest/api/3/search/jql").mock(return_value=httpx.Response(200, json={"issues": issues_blank, "isLast": True}))
        with JiraClient("https://pipe6.atlassian.net", "a@b.com", "tok") as client:
            res = run_sync(client, dest, ent, projects=["PROJ"])
            assert res.issues_fetched == 2
            assert res.truncated_by_tier_limit is True

    # L15: run_audit strips whitespace id and falls back to key
    with respx.mock(base_url="https://aud6.atlassian.net") as mock:
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.get("/rest/api/3/users/search").mock(return_value=httpx.Response(200, json=[]))
        mock.post("/rest/api/3/search/jql").mock(
            return_value=httpx.Response(
                200,
                json={
                    "issues": [
                        {
                            "id": "   ",
                            "key": "PROJ-1",
                            "changelog": {"total": 1, "histories": []},
                            "fields": {},
                        }
                    ],
                    "isLast": True,
                },
            )
        )
        mock.get("/rest/api/3/issue/PROJ-1/changelog").mock(
            return_value=httpx.Response(200, json={"total": 0, "isLast": True, "values": []})
        )
        with JiraClient("https://aud6.atlassian.net", "a@b.com", "tok") as client:
            report = run_audit(client, projects=["PROJ"])
            assert report.active_issues_30d == 1


def test_destinations_and_sql_pass6(capsys):
    # M8: bare host:port S3 endpoints accepted again; L11 bad buckets/trailing colon/%2f blocked
    d1 = S3ParquetDestination("s3://my-bucket/pref", endpoint_url="localhost:9000", filesystem=None)
    assert d1.bucket == "my-bucket"
    d2 = S3ParquetDestination("s3://my-bucket/pref", endpoint_url="minio:9000", filesystem=None)
    assert d2.bucket == "my-bucket"

    for bad_s3 in ("s3://my-.bucket/p", "s3://my.-bucket/p", "s3://MY-BUCKET/p", "s3://192.168.1.1/p"):
        with pytest.raises(ValueError):
            parse_s3_uri(bad_s3)
    for bad_ep in ("https:example.com", "https://s3.example.com:", "https://s3.example.com/a%2fb"):
        with pytest.raises(ValueError):
            S3ParquetDestination("s3://my-bucket/pref", endpoint_url=bad_ep)

    # M11: _encode_bytes_for_text encodes NUL bytes as base64
    enc_nul = _encode_bytes_for_text(b"a\x00b")
    assert "\x00" not in enc_nul and enc_nul.startswith("base64:")

    # M9, M10, L10: Postgres JSONB NaN/\u0000/bytes, non-issues col_types, DATE UTC
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "public"
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    pg._conn = conn
    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "j_nan", "j_nul", "j_bytes", "j_dec", "d_col"],
        [
            {
                "issue_id": "1",
                "j_nan": '{"a": NaN}',
                "j_nul": '{"a": "\\u0000"}',
                "j_bytes": b'{"a":1}',
                "j_dec": Decimal("12.34"),
                "d_col": datetime(2026, 12, 31, 23, 59, tzinfo=timezone.utc),
            }
        ],
        col_types={"j_nan": "JSONB", "j_nul": "JSONB", "j_bytes": "JSONB", "j_dec": "JSONB", "d_col": "DATE"},
    )
    vals = cur.executemany.call_args.args[1][0]
    assert vals[1] == '"{\\"a\\": NaN}"'
    assert "\\u0000" not in vals[2] and "\x00" not in vals[2]
    assert vals[3] == '{"a":1}'
    assert vals[4] == "12.34"
    assert vals[5].isoformat() == "2026-12-31"

    cur.reset_mock()
    pg.evolve_customfield_columns = MagicMock(return_value=[])
    pg.get_existing_columns = MagicMock(return_value={})
    pg.write_batch(
        SyncBatch(
            worklogs=[{"worklog_id": "w1", "issue_id": "1", "time_spent_seconds": True, "comment_text": b"hi\x00"}]
        )
    )
    wl_vals = cur.executemany.call_args.args[1][0]
    assert None in wl_vals
    assert any(isinstance(v, str) and v.startswith("base64:") for v in wl_vals)

    # M12, M14, L8, L13: BigQuery NUMERIC/BIGNUMERIC/DECIMAL/BIGDECIMAL, fallback bytes, CI deferred PK, strict int str
    from google.cloud import bigquery

    bq_row = _serialize_bq_row(
        {
            "n_scale": Decimal("1.1234567891"),
            "n_sci": Decimal("1e-5"),
            "n_long": "9" * 101,
            "dec_bool": True,
            "dec_nan": Decimal("NaN"),
            "i_under": "1_000",
            "i_zero": "0" * 50 + "1",
            "fb_bytes": b"base64:AA==",
        },
        [
            bigquery.SchemaField("n_scale", "NUMERIC"),
            bigquery.SchemaField("n_sci", "NUMERIC"),
            bigquery.SchemaField("n_long", "NUMERIC"),
            bigquery.SchemaField("dec_bool", "DECIMAL"),
            bigquery.SchemaField("dec_nan", "BIGDECIMAL"),
            bigquery.SchemaField("i_under", "INT64"),
            bigquery.SchemaField("i_zero", "INT64"),
            bigquery.SchemaField("fb_bytes", "JSON"),
        ],
    )
    assert bq_row["n_scale"] is None
    assert bq_row["n_sci"] == "0.00001"
    assert bq_row["n_long"] is None
    assert bq_row["dec_bool"] is None
    assert bq_row["dec_nan"] is None
    assert bq_row["i_under"] is None
    assert bq_row["i_zero"] == 1
    assert bq_row["fb_bytes"] != "base64:AA==" and bq_row["fb_bytes"].startswith("base64:")

    bq_dest = BigQueryDestination.__new__(BigQueryDestination)
    bq_dest.deferred_merge = True
    bq_dest._pending_rows = {}
    bq_dest._pending_customfield_types = {}
    assert bq_dest.write_batch(SyncBatch(issues=[{"ISSUE_ID": "123"}]))["issues"] == 1

    # M13, L12, L13: Snowflake NUMBER(p,s) bounds & no unsupported ALTER to DOUBLE
    assert _serialize_sf_val(1.9, "NUMBER") is None
    assert _serialize_sf_val(10**50, "NUMBER") is None
    assert _serialize_sf_val(10**20, "NUMBER(10,0)") is None
    assert _serialize_sf_val(Decimal("1E+1000000"), "NUMBER(10,2)") is None
    assert _serialize_sf_val(Decimal("12.34"), "NUMBER(10,2)") == Decimal("12.34")
    assert _serialize_sf_val("1_000", "BIGINT") is None
    assert _serialize_sf_val("0" * 50 + "1", "BIGINT") == 1

    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "PUBLIC"
    sf._issue_columns = {"customfield_100": "NUMBER(10,2)"}
    sf_cur = MagicMock()
    sf.conn = MagicMock()
    sf.conn.cursor.return_value = sf_cur
    capsys.readouterr()
    sf.evolve_customfield_columns({"customfield_100": "DOUBLE PRECISION"})
    assert not any("SET DATA TYPE DOUBLE" in str(c) for c in sf_cur.execute.call_args_list)
    assert sf._issue_columns["customfield_100"] == "NUMBER(10,2)"
    assert "WARNING" in capsys.readouterr().err

    # L14: sql/time_in_status.sql includes NULLS LAST
    root = Path(__file__).resolve().parent.parent
    tis_sql = (root / "sql" / "time_in_status.sql").read_text(encoding="utf-8")
    assert "NULLS LAST" in tis_sql


def test_cli_redaction_pass6():
    # M15: linear-time Basic check & no whitespace spanning
    t0 = time.monotonic()
    _redact_secrets("Basic " + "a" * 8000)
    assert time.monotonic() - t0 < 0.2
    assert _redact_secrets("Basic hello Error occurred") == "Basic hello Error occurred"

    # M16: multi-depth escaped JSON & escaped kv
    nested2 = json.dumps(json.dumps({"password": 'sec"RET', "bearer": 'tok"END'}))
    red2 = _redact_secrets(nested2)
    assert "RET" not in red2 and "END" not in red2
    nested3 = json.dumps(json.dumps(json.dumps({"password": 'sec"RET3', "bearer": 987654})))
    red3 = _redact_secrets(nested3)
    assert "RET3" not in red3 and "987654" not in red3
    assert "RET" not in _redact_secrets(r'password=\\\"sec\\\\\\\"RET\\\"')

    # M17: unencoded ?, #, quotes in URI password & path /@org preserved
    assert "p?ss" not in _redact_secrets("postgres://user:p?ss@db.host/app")
    assert "p#ss" not in _redact_secrets("postgres://user:p#ss@db.host/app")
    assert "p'ss" not in _redact_secrets("postgres://user:p'ss@db.host/app")
    assert 'p"ss' not in _redact_secrets('postgres://user:p"ss@db.host/app')
    assert "s?x" not in _redact_secrets("postgres://user:p@s?x@db.host/app")
    assert _redact_secrets("https://user:pass@host.com/@org/repo") == "https://user:***@host.com/@org/repo"
    assert "p?ss" in _extract_dsn_secrets("postgres://user:p?ss@db.host/app")

    # L4: YAML bearer, sequence, comment, tags/anchors, next-line multiline quoted, log prefix
    assert "supersecret123" not in _redact_secrets("bearer: |\n  supersecret123\n")
    assert "secret 123" not in _redact_secrets('bearer: "super secret 123"')
    assert "secret1" not in _redact_secrets("password:\n- secret1\n- secret2\n")
    assert "supersecret123" not in _redact_secrets("password: # comment\n  supersecret123\n")
    assert "supersecret123" not in _redact_secrets("password: !!str |\n  supersecret123\n")
    assert "supersecret123" not in _redact_secrets("password: &pw |\n  supersecret123\n")
    assert "line2" not in _redact_secrets('password:\n  "line1\nline2"\n')
    assert "supersecret123" not in _redact_secrets("ERROR: password: supersecret123")

    # L5: escaped quotes on Authorization/Bearer & Token/ApiKey schemes
    assert "supersecret123" not in _redact_secrets(r'{\"Authorization\": \"Bearer \\\"supersecret123\\\"\"}')
    assert "supersecret123" not in _redact_secrets("Authorization: Token supersecret123")
