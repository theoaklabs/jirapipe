"""Regression tests for Pass-13 audit findings shipped in JiraPipe v1.2.13."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from google.cloud import bigquery

from jirapipe import __version__
from jirapipe.audit import run_audit
from jirapipe.cli import _redact_secrets
from jirapipe.destinations.bigquery import BigQueryDestination, _serialize_bq_row
from jirapipe.destinations.parquet import ParquetDestination, _pk_str, _safe_partition_key
from jirapipe.destinations.postgres import PostgresDestination, _pg_json_dumps
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_val
from jirapipe.jira_client import JiraApiError, _parse_env_proxies, _validate_api_path
from jirapipe.pipeline import _extract_site_host
from jirapipe.transform import (
    _normalize_customfield_raw,
    _redact_nested_pii,
    _require_pii_salt,
    _safe_json_dumps,
    transform_issue_batch,
)


def test_version_is_1_2_13() -> None:
    assert tuple(int(p) for p in __version__.split(".")) >= (1, 2, 13)
    repo_root = Path(__file__).resolve().parent.parent
    pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in pyproject


def test_cli_13_h1_yaml_block_scalar_linear_scaling() -> None:
    for k in (20, 40, 80, 160):
        payload = "password: " + ("!!a " * k) + "x"
        t0 = time.perf_counter()
        out = _redact_secrets(payload)
        dt = time.perf_counter() - t0
        assert "!!a" not in out
        assert dt < 0.1, f"Slow YAML block scalar at k={k}: {dt:.4f}s"

    times: list[float] = []
    for n in (5000, 10000, 20000, 40000):
        reps = n // 4
        payload = "password: " + ("!!a " * reps) + "x"
        t0 = time.perf_counter()
        _redact_secrets(payload)
        times.append(time.perf_counter() - t0)
    assert times[-1] < 0.25, f"Large !!a probe too slow: {times}"
    if times[-1] > 0.005:
        assert (times[-1] / max(times[-2], 1e-6)) < 3.5, f"Superlinear !!a scaling: {times}"


def test_cli_13_m1_quoted_folded_auth_and_l1_l2_boundaries() -> None:
    q_digest = '"Authorization: Digest username=\\"alice\\",\r\n  response=\\"SECRET_VAL\\""'
    r_digest = _redact_secrets(q_digest)
    assert "SECRET_VAL" not in r_digest
    assert "alice" not in r_digest

    q_aws = '"Authorization: AWS4-HMAC-SHA256 Credential=AKIA123,\n  Signature=SECRET_SIG"\nX-After: ok'
    r_aws = _redact_secrets(q_aws)
    assert "SECRET_SIG" not in r_aws
    assert "AKIA123" not in r_aws
    assert "X-After: ok" in r_aws

    # CLI-13-L1: bare/blank newline after empty Digest does not eat next header
    assert _redact_secrets("Authorization: Digest\nX-Next: safe") == "Authorization: Digest\nX-Next: safe"
    assert _redact_secrets("Authorization: Digest\r\n\r\nX-Next: safe") == "Authorization: Digest\r\n\r\nX-Next: safe"

    # CLI-13-L2: Digest\\" edge case
    assert "SECRET" not in _redact_secrets('Authorization: Digest\\\\"response=SECRET\\\\"')


def test_cli_13_m2_yaml_flow_single_quote_cases() -> None:
    # Genuine JS/Python-escaped quotes inside unquoted-key flow values
    for raw, leaked in [
        ("{password: 'it\\' is_secret', user: alice}", "is_secret"),
        ("{password: 'a\\',b_secret', user: alice}", "b_secret"),
        ("{password: 'a\\'}b_secret', user: alice}", "b_secret"),
        ("{password: 'it\\'\tis_secret', user: alice}", "is_secret"),
        ("{password: ['it\\' is_secret'], user: alice}", "is_secret"),
        ("{password: {a: 'it\\' is_secret'}, user: alice}", "is_secret"),
    ]:
        red = _redact_secrets(raw)
        assert leaked not in red, f"Leaked {leaked!r} from {raw!r}: {red!r}"
        assert "user: alice}" in red, f"Lost trailing key for {raw!r}: {red!r}"

    # YAML 1.2 trailing backslash before closing quote
    assert "user: alice}" in _redact_secrets("{password: 'sec\\', user: alice}")
    assert "sec" not in _redact_secrets("{password: 'sec\\', user: alice}")
    assert "'user': 'alice'}" in _redact_secrets("{password: 'sec\\', 'user': 'alice'}")
    assert "sec" not in _redact_secrets("{password: 'sec\\'}")


def test_p13_m1_m3_l1_l2_l3_l5_transform_and_pii() -> None:
    # P13-M3: NUL-only salt rejected
    with pytest.raises(ValueError):
        _require_pii_salt(True, "\x00")
    assert _require_pii_salt(True, "a\x00b") == "ab"

    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    fields_meta = [
        {"id": "customfield_10010", "schema": {"type": "string", "custom": "com.atlassian.jira.plugin.system.customfieldtypes:url"}},
        {"id": "customfield_10011", "schema": {"type": "string"}},
    ]
    batch = transform_issue_batch(
        [
            {
                "issue": {
                    "id": "1",
                    "key": "ENG-1",
                    "fields": {
                        "summary": "https://demo.atlassian.net/u?accountId%3Dencoded-secret-444",
                        "labels": ["https://demo.atlassian.net/u?accountId=label-secret-333"],
                        "customfield_10010": "https://demo.atlassian.net/u?accountId=hist-from-secret",
                        "project": {"key": "ENG", "name": "Eng"},
                        "issuetype": {"name": "Task"},
                        "status": {"name": "Open"},
                        "created": "2027-01-01T00:00:00.000+0000",
                        "updated": "2027-01-01T00:00:00.000+0000",
                    },
                },
                "histories": [
                    {
                        "id": "1",
                        "created": "2027-01-01T00:00:00.000+0000",
                        "items": [
                            {
                                "fieldId": "customfield_10010",
                                "field": "URL",
                                "from": "https://demo.atlassian.net/u?accountId=hist-from-secret",
                                "fromString": "https://demo.atlassian.net/u?accountId=hist-from-secret",
                                "to": "https://demo.atlassian.net/u?accountId=hist-to-secret",
                                "toString": "https://demo.atlassian.net/u?accountId=hist-to-secret",
                            }
                        ],
                    }
                ],
                "worklogs": [],
                "slas": [],
            }
        ],
        fields_meta=fields_meta,
        exclude_free_text=True,
        hash_user_pii=True,
        pii_salt="my-salt",
        synced_at=now,
    )
    hist_json = json.dumps(batch.issue_field_history, default=str)
    assert "hist-from-secret" not in hist_json
    assert "hist-to-secret" not in hist_json
    assert "label-secret-333" not in batch.issues[0]["labels_json"]

    # P13-L2: accountId%3D in summary when free text is included
    batch_ft = transform_issue_batch(
        [
            {
                "issue": {
                    "id": "2",
                    "key": "ENG-2",
                    "fields": {
                        "summary": "https://demo.atlassian.net/u?accountId%3Dencoded-secret-444",
                        "project": {"key": "ENG", "name": "Eng"},
                        "issuetype": {"name": "Task"},
                        "status": {"name": "Open"},
                        "created": "2027-01-01T00:00:00.000+0000",
                        "updated": "2027-01-01T00:00:00.000+0000",
                    },
                },
                "histories": [],
                "worklogs": [],
                "slas": [],
            }
        ],
        fields_meta=fields_meta,
        hash_user_pii=True,
        pii_salt="my-salt",
        synced_at=now,
    )
    assert "encoded-secret-444" not in (batch_ft.issues[0]["summary"] or "")
    assert "pii_" in (batch_ft.issues[0]["summary"] or "")

    # P13-L3: huge int keys in _redact_nested_pii, _normalize_customfield_raw, and dynamic_cols
    huge = 10**5000
    assert _redact_nested_pii({huge: "v"}, "salt") is not None
    assert _normalize_customfield_raw({huge: "v"}, pii_salt="salt") is not None
    batch_huge = transform_issue_batch(
        [
            {
                "issue": {
                    "id": "3",
                    "key": "ENG-3",
                    "fields": {
                        "customfield_10011": huge,
                        "project": {"key": "ENG", "name": "Eng"},
                        "issuetype": {"name": "Task"},
                        "status": {"name": "Open"},
                        "created": "2027-01-01T00:00:00.000+0000",
                        "updated": "2027-01-01T00:00:00.000+0000",
                    },
                },
                "histories": [],
                "worklogs": [],
                "slas": [],
            }
        ],
        fields_meta=fields_meta,
        synced_at=now,
    )
    assert batch_huge.issues[0]["customfield_10011"].startswith("<int:")

    # P13-L5: mention.attrs cleaned key & bytes inside PII list hashed
    red_mention = _redact_nested_pii(
        {"type": "mention", "attrs": {"te\x00xt": "Alice Secret", "emails": [b"alice@corp.com"]}},
        "salt",
    )
    assert "text" in red_mention["attrs"]
    assert "te\x00xt" not in red_mention["attrs"]
    assert "Alice Secret" not in json.dumps(red_mention)
    assert "alice@corp.com" not in json.dumps(red_mention)


def test_p13_l4_l5_pipeline_proxy_api_path_and_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _extract_site_host("https://[bad::key") == ""

    monkeypatch.setenv("HTTPS_PROXY", "http://[invalid-ipv6")
    with pytest.raises(ValueError, match="Invalid proxy URL configured in HTTPS_PROXY"):
        _parse_env_proxies()
    monkeypatch.delenv("HTTPS_PROXY", raising=False)

    with pytest.raises(JiraApiError):
        _validate_api_path("/rest/api/3/issue/foo?a=\x85b")

    client = MagicMock()
    client.cloud_id = None
    client.site_url = "https://demo.atlassian.net"
    client.get_fields.return_value = [{"id": "customfield_\x0010010"}]
    client.get_active_user_count_estimate.return_value = 5
    client.iter_issues_jql.return_value = iter([])
    report = run_audit(client, projects=["ENG"])
    assert report.custom_fields_count == 1


def test_p13_dest_m1_m2_l1_l2_l3_l4_l5(tmp_path: Path) -> None:
    huge = 10**5000

    # P13-DEST-M1 & L5: Parquet/S3 metadata reserved-key protection + int validation
    pq_dest = ParquetDestination(str(tmp_path / "pq"))
    with pytest.raises(ValueError, match="synced_issues"):
        pq_dest.save_watermark("src", datetime(2027, 1, 1, tzinfo=timezone.utc), True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="since_days"):
        pq_dest.save_watermark("src", datetime(2027, 1, 1, tzinfo=timezone.utc), 1, metadata={"since_days": True})
    pq_dest.save_watermark(
        "src",
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        5,
        metadata={"watermark\x00_utc": "1999-01-01T00:00:00+00:00", "last_run\x00_issues": -999, "updated\x00_at": "evil"},
    )
    saved = json.loads(pq_dest.state_path.read_text(encoding="utf-8"))["src"]
    assert saved["last_run_issues"] == 5
    assert saved["watermark_utc"].startswith("2027-01-01")
    assert saved["updated_at"] != "evil"

    s3_dest = S3ParquetDestination("s3://my-bucket/pfx", endpoint_url="https://example.com")
    s3_dest.fs = MagicMock()
    written: list[bytes] = []

    class _Buf:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def write(self, data: bytes):
            written.append(data)

    s3_dest.fs.open_output_stream.return_value = _Buf()
    s3_dest._load_state = lambda: {}
    with pytest.raises(ValueError, match="synced_issues"):
        s3_dest.save_watermark("src", datetime(2027, 1, 1, tzinfo=timezone.utc), "5")  # type: ignore[arg-type]
    s3_dest.save_watermark(
        "src",
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        5,
        metadata={"watermark\x00_utc": "1999-01-01T00:00:00+00:00", "last_run\x00_issues": -1},
    )
    s3_saved = json.loads(b"".join(written).decode("utf-8"))["src"]
    assert s3_saved["last_run_issues"] == 5
    assert s3_saved["watermark_utc"].startswith("2027-01-01")

    # P13-DEST-M2: huge ints & tuple keys never throw ValueError
    assert _pk_str(huge).startswith("<int:")
    assert _safe_partition_key(huge)
    assert json.loads(_safe_json_dumps({"c": {(huge,): 1}}))
    assert json.loads(_pg_json_dumps({(huge,): "v"}))
    assert _serialize_sf_val(huge, "DATE") is None
    assert _serialize_sf_val(huge, "TIMESTAMP_TZ") is None

    bq_row = _serialize_bq_row(
        {"ts": huge, "dt": huge, "b": {"k": huge}, "j1": huge, "j2": b"\xff", "j3": "hello", "j4": Decimal("1.5"), "j5": {"a": 1}},
        [
            bigquery.SchemaField("ts", "TIMESTAMP"),
            bigquery.SchemaField("dt", "DATE"),
            bigquery.SchemaField("b", "BYTES"),
            bigquery.SchemaField("j1", "JSON"),
            bigquery.SchemaField("j2", "JSON"),
            bigquery.SchemaField("j3", "JSON"),
            bigquery.SchemaField("j4", "JSON"),
            bigquery.SchemaField("j5", "JSON"),
        ],
    )
    assert bq_row["ts"] is None
    assert bq_row["dt"] is None
    assert isinstance(bq_row["b"], str)
    # BigQuery load_table_from_json runs json.dumps for NDJSON; verify valid NDJSON serialization
    ndjson = json.dumps(bq_row, allow_nan=False)
    decoded_bq = json.loads(ndjson)
    for col in ("j1", "j2", "j3", "j4", "j5"):
        assert col in decoded_bq

    # P13-DEST-L1: BigQuery backslash-before-backtick escaping
    bq = BigQueryDestination.__new__(BigQueryDestination)
    bq.project_id = "proj"
    bq.dataset_id = "ds"
    bq.load_chunk_size = 100
    bq.client = MagicMock()
    bq_sql: list[str] = []
    bq._query = lambda q: (bq_sql.append(q), MagicMock())[1]
    bq._load_json = lambda *a, **k: MagicMock()
    bad_col = "a\\`b"
    bq._merge_rows(
        "issues",
        "issue_id",
        [bigquery.SchemaField("issue_id", "STRING"), bigquery.SchemaField(bad_col, "STRING")],
        [{"issue_id": "1", bad_col: "v"}],
    )
    assert any("`a\\\\\\`b`" in q for q in bq_sql)

    # P13-DEST-L3: Postgres _upsert_rows validates strings & out-of-range NUMERIC/temporal/bool
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "jirapipe"
    captured: list[tuple] = []
    cur = MagicMock()
    cur.executemany = lambda stmt, vals: captured.extend(vals)
    pg._conn = MagicMock()
    pg._conn.cursor.return_value.__enter__.return_value = cur
    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "c_int", "c_big", "c_num", "c_bool", "c_date", "c_ts"],
        [
            {
                "issue_id": "1",
                "c_int": "123abc",
                "c_big": "100.5",
                "c_num": Decimal("1e131072"),
                "c_bool": "notabool",
                "c_date": "notadate",
                "c_ts": "notats",
            },
            {
                "issue_id": "2",
                "c_int": "42",
                "c_big": "99",
                "c_num": "12.50",
                "c_bool": "true",
                "c_date": "2027-01-01",
                "c_ts": "2027-01-01T00:00:00Z",
            },
        ],
        col_types={
            "issue_id": "TEXT",
            "c_int": "INTEGER",
            "c_big": "BIGINT",
            "c_num": "NUMERIC",
            "c_bool": "BOOLEAN",
            "c_date": "DATE",
            "c_ts": "TIMESTAMPTZ",
        },
    )
    assert captured[0] == ("1", None, None, None, None, None, None)
    assert captured[1][0:6] == ("2", 42, 99, Decimal("12.50"), True, "2027-01-01")
    assert captured[1][6] is not None

    # P13-DEST-L4: Snowflake ensure_schema preserves FIXED(10, 2) as NUMBER(10,2)
    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf._issue_columns = {}
    sf.conn = MagicMock()
    sf_cur = MagicMock()
    sf_cur.fetchall.return_value = [("CUSTOMFIELD_1", "FIXED", 10, 2)]
    sf.conn.cursor.return_value = sf_cur
    sf.ensure_schema()
    assert sf._issue_columns["customfield_1"] == "NUMBER(10,2)"
