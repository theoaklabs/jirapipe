"""Regression tests for Pass-5 audit fixes in JiraPipe v1.2.5."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import time
from unittest.mock import MagicMock, patch

import httpcore
import httpx
import pyarrow as pa
import pytest
import respx

from jirapipe.cli import _redact_secrets
from jirapipe.destinations.bigquery import BigQueryDestination, _serialize_bq_row
from jirapipe.destinations.parquet import (
    ParquetDestination,
    _encode_bytes_for_text,
    _pk_str,
    rows_to_aligned_arrow_table,
)
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination, parse_s3_uri
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_val
from jirapipe.jira_client import (
    JiraApiError,
    JiraClient,
    _PublicIPSyncBackend,
    _build_client_transport_kwargs,
    _validate_api_path,
)
from jirapipe.license import LicenseEntitlements, _extract_host
from jirapipe.pipeline import run_sync
from jirapipe.transform import (
    SyncBatch,
    _contains_adf_doc,
    _redact_nested_pii,
    normalize_customfield_value,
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


def test_jira_client_proxy_mounts_path_depth_users_dedup_and_connect_error(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.local:8080")
    monkeypatch.setenv("NO_PROXY", "direct.atlassian.net")
    kw = _build_client_transport_kwargs(None)
    assert "mounts" in kw and kw["mounts"]
    with httpx.Client(**kw) as c:
        assert c._transport_for_url(httpx.URL("https://acme.atlassian.net")) is not kw["transport"]
        assert c._transport_for_url(httpx.URL("https://direct.atlassian.net")) is kw["transport"]

    # 7-layer percent-encoding fails closed
    with pytest.raises(JiraApiError):
        _validate_api_path("/rest/api/3/" + "%25" * 12 + "2f")

    # DNS rebinding in _PublicIPSyncBackend raises httpcore.ConnectError
    backend = _PublicIPSyncBackend()
    with patch(
        "jirapipe.jira_client.socket.getaddrinfo",
        return_value=[(2, 1, 6, "", ("127.0.0.1", 443))],
    ):
        with pytest.raises(httpcore.ConnectError):
            backend.connect_tcp("evil.example", 443)

    # accountId dedup in /users/search
    with respx.mock(base_url="https://usr5.atlassian.net") as mock:
        mock.get("/rest/api/3/users/search").mock(
            side_effect=[
                httpx.Response(200, json=[{"accountId": f"u{i}", "accountType": "atlassian", "active": True} for i in range(50)]),
                httpx.Response(200, json=[{"accountId": "u0", "accountType": "atlassian", "active": True}]),
            ]
        )
        with JiraClient("https://usr5.atlassian.net", "a@b.com", "tok") as client:
            assert client.get_active_user_count_estimate() == 50

    # id-less changelog repeat stops immediately
    with respx.mock(base_url="https://cl5.atlassian.net") as mock:
        route = mock.get("/rest/api/3/issue/ENG-1/changelog").mock(
            return_value=httpx.Response(
                200,
                json={"values": [{"created": "2026-12-01T00:00:00Z", "items": []}], "total": 500, "isLast": False},
            )
        )
        with JiraClient("https://cl5.atlassian.net", "a@b.com", "tok") as client:
            assert len(client.get_full_changelog("ENG-1", inline_changelog={"histories": [], "total": 500})) == 1
            assert route.call_count == 2


def test_transform_pipeline_license_and_keygen_pass5(tmp_path: Path):
    salt = "pass5-salt"
    # ADF mention recurses through displayName, accountId, localId
    red_m = _redact_nested_pii(
        {
            "type": "mention",
            "attrs": {
                "text": "@Alice",
                "id": "id1",
                "localId": "loc1",
                "displayName": "Alice Smith",
                "accountId": "557058:abc",
            },
        },
        salt,
    )
    sm = json.dumps(red_m)
    for leak in ("@Alice", "Alice Smith", "557058:abc", "loc1"):
        assert leak not in sm

    # Plural string lists hashed
    red_list = _redact_nested_pii({"approvers": ["Alice Smith", "alice@corp.com"], "emails": ["bob@corp.com"]}, salt)
    sl = json.dumps(red_list)
    for leak in ("Alice Smith", "alice@corp.com", "bob@corp.com"):
        assert leak not in sl

    # Case-insensitive is_user_like
    assert "Alice Smith" not in str(
        normalize_customfield_value({"accountid": "557058:abc", "name": "Alice Smith", "email": "alice@corp.com"}, pii_salt=salt)
    )

    # Nested ADF doc detection under exclude_free_text
    assert _contains_adf_doc([{"type": "doc", "content": []}]) is True
    assert _contains_adf_doc({"body": {"type": "doc", "content": []}}) is True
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
                        "customfield_10001": [{"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "SECRET NOTE"}]}]}],
                    },
                },
                "histories": [],
                "worklogs": [{"id": "10", "timeSpentSeconds": 60}, {"id": "10", "timeSpentSeconds": 120}],
                "slas": [
                    {"name": "SLA", "completedCycles": [{"breached": False}]},
                    {"name": "SLA", "completedCycles": [{"breached": True}]},
                ],
            }
        ],
        [],
        exclude_free_text=True,
    )
    assert "SECRET NOTE" not in str(batch.issues[0])
    assert len(batch.worklogs) == 1 and batch.worklogs[0]["time_spent_seconds"] == 120
    assert len(batch.jsm_sla_cycles) == 2

    # pipeline empty string id falls back to key
    dest = ParquetDestination(tmp_path / "p5pipe")
    ent = LicenseEntitlements("free", "Free", 5, True, True, True, True)
    with respx.mock(base_url="https://pipe5.atlassian.net") as mock:
        mock.get("/rest/api/3/myself").mock(return_value=httpx.Response(200, json={"timeZone": "UTC"}))
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.post("/rest/api/3/search/jql").mock(
            return_value=httpx.Response(
                200,
                json={
                    "issues": [
                        {
                            "id": "",
                            "key": "PROJ-1",
                            "changelog": {"total": 0, "histories": []},
                            "fields": {
                                "created": "2026-12-01T00:00:00Z",
                                "updated": "2026-12-01T01:00:00Z",
                                "project": {"key": "PROJ"},
                                "status": {"id": "1", "name": "Open"},
                                "issuetype": {"id": "1", "name": "Task"},
                            },
                        }
                    ],
                    "isLast": True,
                },
            )
        )
        with JiraClient("https://pipe5.atlassian.net", "a@b.com", "tok") as client:
            res = run_sync(client, dest, ent, projects=["PROJ"])
            assert res.issues_fetched == 1

    # IPv6 canonicalization in license.py
    assert _extract_host("https://[2001:0db8::1]") == "2001:db8::1"

    # keygen blocks IPv6/numeric/dotless and refuses overwrite without force
    keygen = _import_keygen()
    for bad in (
        "https://[::ffff:0:127.0.0.1]",
        "https://[2001:20::1]",
        "https://[64:ff9b::169.254.169.254]",
        "https://0177.0.0.1",
        "https://0x7f.1",
        "https://0",
        "https://intranet",
    ):
        with pytest.raises(ValueError):
            keygen._normalize_site_host(bad)
    pem = tmp_path / "sign.pem"
    keygen.init_keys(pem)
    with pytest.raises(FileExistsError):
        keygen.init_keys(pem)


def test_destinations_and_sql_pass5(tmp_path: Path, capsys):
    # High #1: Parquet all-None incoming with UTC alias schema
    ex_schema = pa.schema([("id", pa.string()), ("ts", pa.timestamp("us", tz="Etc/UTC"))])
    tbl_null = rows_to_aligned_arrow_table([{"id": "1", "ts": None}], existing_schema=ex_schema)
    assert tbl_null.num_rows == 1

    # High #2: Combined Decimal precision > 76 widens to string
    tbl_dec = rows_to_aligned_arrow_table(
        [{"id": "1", "d": Decimal("1e38")}, {"id": "2", "d": Decimal("1e-38")}],
        existing_schema=None,
    )
    assert pa.types.is_string(tbl_dec.schema.field("d").type)

    # M10: unambiguous bytes encoding for literal base64: prefix
    assert _encode_bytes_for_text(b"base64:AA==") != "base64:AA=="
    assert _encode_bytes_for_text(b"hello") == "hello"

    # M13: bool and whitespace PK rejected
    assert _pk_str(False) == ""
    assert _pk_str("   ") == ""
    assert _pk_str(0) == "0"

    # S3 6x-encoded traversal, encoded slash/control, bad bucket, :0 port, %40 host
    for bad_s3 in (
        "s3://bucket/%25252525252e%25252525252e/p",
        "s3://bucket/a%2f..%2fb",
        "s3://bucket/foo%00bar",
        "s3://./p",
        "s3://bucket%40evil/p",
    ):
        with pytest.raises(ValueError):
            parse_s3_uri(bad_s3)
    for bad_ep in (
        "https://s3.example.com:0",
        "https://s3.example.com%40evil.com",
        "https://s3.example.com/%2e%2e",
        "https://s3.example.com/a/..",
    ):
        with pytest.raises(ValueError):
            S3ParquetDestination("s3://bucket/prefix", endpoint_url=bad_ep)

    # Postgres JSONB scalar & non-finite Decimal & bool-on-numeric
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "public"
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    pg._conn = conn
    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "cf_j", "cf_n", "cf_b"],
        [{"issue_id": "1", "cf_j": "hello", "cf_n": Decimal("NaN"), "cf_b": True}],
        col_types={"cf_j": "JSONB", "cf_n": "NUMERIC", "cf_b": "INTEGER"},
    )
    row_vals = cur.executemany.call_args.args[1][0]
    assert row_vals[1] == '"hello"'
    assert row_vals[2] is None
    assert row_vals[3] is None

    # High #3: BQ & SF INT64/BIGINT range & Decimal("1e1000000") instant None
    from google.cloud import bigquery

    t0 = time.monotonic()
    bq_row = _serialize_bq_row(
        {
            "i_huge": Decimal("1e1000000"),
            "i_over": 10**20,
            "i_str": str(2**63),
            "num_over": Decimal("1e50"),
            "bin": b"hi",
        },
        [
            bigquery.SchemaField("i_huge", "INT64"),
            bigquery.SchemaField("i_over", "INT64"),
            bigquery.SchemaField("i_str", "INT64"),
            bigquery.SchemaField("num_over", "NUMERIC"),
            bigquery.SchemaField("bin", "BYTES"),
        ],
    )
    assert time.monotonic() - t0 < 0.2
    assert bq_row["i_huge"] is None and bq_row["i_over"] is None and bq_row["i_str"] is None
    assert bq_row["num_over"] is None and bq_row["bin"] == "aGk="

    t1 = time.monotonic()
    assert _serialize_sf_val(Decimal("1e1000000"), "BIGINT") is None
    assert _serialize_sf_val(10**38, "BIGINT") is None
    assert _serialize_sf_val(Decimal("1.9"), "NUMBER(10,0)") is None
    assert time.monotonic() - t1 < 0.2

    # SF canonicalizes TEXT->VARCHAR and FLOAT->DOUBLE (zero false-positive drift warning)
    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "PUBLIC"
    sf._issue_columns = {}
    sf_cur = MagicMock()
    sf_cur.fetchall.return_value = [("customfield_100", "TEXT", None, None), ("customfield_101", "FLOAT", None, None)]
    sf.conn = MagicMock()
    sf.conn.cursor.return_value = sf_cur
    sf.ensure_schema()
    capsys.readouterr()
    sf.evolve_customfield_columns({"customfield_100": "TEXT", "customfield_101": "DOUBLE PRECISION"})
    assert "WARNING" not in capsys.readouterr().err

    # BQ canonicalizes FLOAT->FLOAT64
    bq = BigQueryDestination.__new__(BigQueryDestination)
    bq.project_id = "p"
    bq.dataset_id = "d"
    bq.client = MagicMock()
    mock_tbl = MagicMock()
    mock_tbl.schema = [bigquery.SchemaField("customfield_100", "FLOAT")]
    bq.client.get_table.return_value = mock_tbl
    capsys.readouterr()
    bq.evolve_customfield_columns({"customfield_100": "DOUBLE PRECISION"})
    assert "WARNING" not in capsys.readouterr().err

    # SQL checks
    root = Path(__file__).resolve().parent.parent
    assert "DECIMAL(18, 6)" in (root / "sql" / "time_in_status.sql").read_text(encoding="utf-8")
    assert "DECIMAL(18, 6)" in (root / "sql" / "cycle_and_lead_time.sql").read_text(encoding="utf-8")
    assert "NULLS LAST" in (root / "sql" / "jsm_sla_compliance.sql").read_text(encoding="utf-8")


def test_cli_redaction_pass5():
    # High #1: Linear-time URI redactor (no O(n^2) ReDoS)
    evil = "http://u:" * 5000 + " @"
    t0 = time.monotonic()
    _redact_secrets(evil)
    assert time.monotonic() - t0 < 0.25

    # Raw @ in unconfigured URI password
    assert "ssword" not in _redact_secrets("postgres://user:p@ssword@db.example.com:5432/db")

    # Quoted & escaped bearer=
    assert "supersecret" not in _redact_secrets('bearer="supersecret"')
    assert "supersecret" not in _redact_secrets("bearer='supersecret'")
    assert "supersecret" not in _redact_secrets(r'bearer=\"supersecret\"')

    # Quoted Authorization & alpha-only Base64 Basic vs English prose
    assert "dXNlcjpwYXNz" not in _redact_secrets("Basic dXNlcjpwYXNz")
    assert "dXNlcjpwYXNz" not in _redact_secrets('"Authorization": "Basic dXNlcjpwYXNz"')
    assert "tok12345" not in _redact_secrets('Authorization: Bearer "tok12345"')
    assert _redact_secrets("Basic authentication failed for user") == "Basic authentication failed for user"

    # YAML |2-, multiline quoted, next-line, list, flow
    assert "secretline" not in _redact_secrets("password: |2-\n  secretline\nnext: ok")
    assert "line2secret" not in _redact_secrets('password: "line1secret\n  line2secret"')
    assert "mysecret" not in _redact_secrets("password:\n  mysecret\nnext: ok")
    assert "mysecretpassword" not in _redact_secrets("- password: mysecretpassword")
    assert "mysecretpassword" not in _redact_secrets("{password: mysecretpassword, host: db}")

    # 3x escaped JSON, escaped/single-quoted bearer, single-quoted numeric
    assert "supersecret" not in _redact_secrets(r'{\\\"password\\\":\\\"supersecret\\\"}')
    assert "secret_token" not in _redact_secrets(r'{\"bearer\": \"secret_token\"}')
    assert "tok123456" not in _redact_secrets("{'bearer': 'tok123456'}")
    assert "123456" not in _redact_secrets("{'password': 123456}")

    # Bare quote does not terminate escaped-quote kv early
    assert "SECRET_LEAK" not in _redact_secrets(r'password=\\\"a"SECRET_LEAK\\\" next=ok')
