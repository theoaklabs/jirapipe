"""Regression tests for Pass-12 audit findings shipped in JiraPipe v1.2.12."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from jirapipe import __version__
from jirapipe.audit import run_audit
from jirapipe.cli import _redact_secrets
from jirapipe.destinations.bigquery import (
    BigQueryDestination,
    _serialize_bq_numeric,
    _serialize_bq_row,
)
from jirapipe.destinations.parquet import ParquetDestination, _stringify_value
from jirapipe.destinations.postgres import (
    PostgresDestination,
    _is_valid_pg_json_decimal,
    _prepare_pg_json_value,
)
from jirapipe.destinations.s3_parquet import S3ParquetDestination, parse_s3_uri
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_val
from jirapipe.jira_client import (
    _parse_no_proxy_rules,
    _url_matches_no_proxy_rules,
    _validate_site_url,
)
from jirapipe.license import _extract_host
from jirapipe.pipeline import run_sync
from jirapipe.transform import (
    _is_adf_doc_dict,
    _normalize_customfield_raw,
    _redact_nested_pii,
    _safe_json_dumps,
    _safe_str,
    extract_adf_text,
    find_sprint_field_id,
    reconstruct_field_history,
    select_promoted_custom_fields,
    transform_issue_batch,
)


def test_version_is_1_2_12() -> None:
    assert tuple(int(p) for p in __version__.split(".")) >= (1, 2, 12)
    repo_root = Path(__file__).resolve().parent.parent
    pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in pyproject


def test_cli_h1_digest_linear_scaling() -> None:
    sizes = (5000, 10000, 20000, 40000)
    for filler in (" ", "\\"):
        times: list[float] = []
        for n in sizes:
            payload = f"Authorization: Digest a{filler * n}x"
            t0 = time.perf_counter()
            out = _redact_secrets(payload)
            dt = time.perf_counter() - t0
            assert out == "Authorization: Digest ***"
            times.append(dt)
        # Ensure largest payload finishes quickly and scales linearly (no quadratic blowup).
        assert times[-1] < 0.25, f"Digest scaling too slow for filler={filler!r}: {times}"
        ratio = times[-1] / max(times[-2], 1e-6)
        if times[-1] > 0.005:
            assert ratio < 3.5, f"Superlinear Digest scaling for filler={filler!r}: {times}"


def test_cli_m1_m2_digest_aws4_multiline_and_json() -> None:
    folded_digest = (
        'Authorization: Digest username="Mufasa",\r\n'
        '  realm="test@host.com",\r\n'
        '  response="secret_digest_val"\r\n'
        "Host: example.com"
    )
    redacted_digest = _redact_secrets(folded_digest)
    assert "secret_digest_val" not in redacted_digest
    assert "Mufasa" not in redacted_digest
    assert "Host: example.com" in redacted_digest

    folded_aws = (
        "Authorization: AWS4-HMAC-SHA256 Credential=AKIA1234/20270101/us-east-1/s3/aws4_request,\n"
        "\tSignedHeaders=host;x-amz-date,\n"
        "\tSignature=deadbeefsecret999\n"
        "X-Amz-Date: 20270101T000000Z"
    )
    redacted_aws = _redact_secrets(folded_aws)
    assert "deadbeefsecret999" not in redacted_aws
    assert "AKIA1234" not in redacted_aws
    assert "X-Amz-Date: 20270101T000000Z" in redacted_aws

    json_payload = '{"Authorization": "Digest username=\\"alice\\", response=\\"SEC\\"", "other": 1}'
    redacted_json = _redact_secrets(json_payload)
    parsed = json.loads(redacted_json)
    assert parsed == {"Authorization": "Digest ***", "other": 1}

    escaped_json = '{\\"Authorization\\": \\"Digest username=\\\\\\"alice\\\\\\"\\", \\"other\\": 1}'
    redacted_esc = _redact_secrets(escaped_json)
    assert "alice" not in redacted_esc
    assert '\\"other\\": 1' in redacted_esc

    unquoted_brace = "{Authorization: Digest username=alice, response=SEC}"
    redacted_brace = _redact_secrets(unquoted_brace)
    assert "SEC" not in redacted_brace
    assert redacted_brace.endswith("}")


def test_cli_m3_yaml_single_quote_backslash_handling() -> None:
    trailing_bs = "{password: 'sec\\', user: alice}"
    red_trailing = _redact_secrets(trailing_bs)
    assert "sec" not in red_trailing
    assert "user: alice}" in red_trailing

    escaped_apos = "{password: 'it\\'s_sec', user: bob}"
    red_apos = _redact_secrets(escaped_apos)
    assert "s_sec" not in red_apos
    assert "user: bob}" in red_apos


def test_cli_l1_l2_l3_yaml_flow_and_auth_tokens() -> None:
    # CLI-L1: standalone tag/anchor with no value preserves following keys
    red_tag = _redact_secrets("{password: !!str, user: alice}")
    assert "user: alice}" in red_tag
    assert "!!str" not in red_tag

    # CLI-L2: YAML flow comment before value
    red_cm = _redact_secrets("{password: # comment\n secretval, user: alice}")
    assert "secretval" not in red_cm
    assert "# comment" in red_cm
    assert "user: alice}" in red_cm

    # CLI-L3: apikey=, standalone Bearer/Token lowercase + newlines, 30-token log prefix
    assert "abc1234567" not in _redact_secrets("ApiKey=abc1234567")
    assert "mylowercaseonlytoken" not in _redact_secrets("Bearer\nmylowercaseonlytoken")
    assert _redact_secrets("Invalid Bearer\nHeader missing") == "Invalid Bearer\nHeader missing"
    assert "mysecretapitoken" not in _redact_secrets("Token: mysecretapitoken")
    assert _redact_secrets("Token expired successfully") == "Token expired successfully"
    assert _redact_secrets("Basic Authentication required") == "Basic Authentication required"

    long_prefix = " ".join(f"k{i}" for i in range(30))
    red_pref = _redact_secrets(f"{long_prefix} password: supersecretvalue")
    assert "supersecretvalue" not in red_pref


def test_core_h1_nul_dirty_duplicate_keys() -> None:
    adf = {
        "type": "other",
        "ty\x00pe": "doc",
        "content": [{"type": "paragraph", "content": [{"type": "text", "text": "hello"}]}],
    }
    assert _is_adf_doc_dict(adf) is True
    assert extract_adf_text(adf) == "hello"

    pii_dict = {"email": "safe@example.com", "em\x00ail": "leak@example.com"}
    red = _redact_nested_pii(pii_dict, "salt123")
    assert "email" in red
    assert red["email"].startswith("pii_")
    assert "leak@example.com" not in json.dumps(red)
    assert "safe@example.com" not in json.dumps(red)


def test_core_m1_m2_post_idna_nfkc_and_urlparse_guards() -> None:
    # NFKC fullwidth delimiters that normalize to /, :, @, \ under IDNA
    for bad in ("example\uff0fevil.com", "example\uff1a443", "user\uff20example.com", "example\uff3cevil.com"):
        assert _parse_no_proxy_rules([bad]) == []
        with pytest.raises(ValueError):
            _validate_site_url(f"https://{bad}")
        assert _extract_host(f"https://{bad}") == ""

    # Malformed IPv6 bracket triggers ValueError in urlparse
    bad_url = "https://[invalid-ipv6"
    rules = _parse_no_proxy_rules(["example.com"])
    assert _url_matches_no_proxy_rules(bad_url, rules) is False
    with pytest.raises(ValueError):
        _validate_site_url(bad_url)
    assert _extract_host(bad_url) == ""


def test_core_m3_normalize_customfield_strips_user_like_keys() -> None:
    for key in ("watcher", "watchers", "approvers", "emails", "authors", "owners", "users"):
        raw = {key: "alice@example.com", "label": "ok"}
        norm = _normalize_customfield_raw(raw, pii_salt="salt123")
        assert "alice@example.com" not in json.dumps(norm)


def test_core_l3_validate_inputs_before_verify_cloud_id_binding() -> None:
    client = MagicMock()
    client.cloud_id = "cloud-123"
    client.site_url = "https://demo.atlassian.net"
    dest = MagicMock()

    ent = MagicMock()
    with pytest.raises(ValueError):
        run_sync(client, dest, ent, projects=["bad key!"])
    client.verify_cloud_id_binding.assert_not_called()

    with pytest.raises(ValueError):
        run_sync(client, dest, ent, projects=["ENG"], jql_filter="status = Open ORDER BY created DESC")
    client.verify_cloud_id_binding.assert_not_called()

    with pytest.raises(ValueError):
        run_audit(client, projects=["bad key!"])
    client.verify_cloud_id_binding.assert_not_called()


def test_core_l4_clean_json_str_meta_and_account_id_scrubbing() -> None:
    fields_meta = [
        {"id": "customfield_100\x0099", "schema": {"custom": "com.pyxis.greenhopper.jira:gh-\x00sprint"}},
        {"id": "customfield_10010", "schema": {"type": "string"}},
    ]
    assert find_sprint_field_id(fields_meta) == "customfield_10099"
    promoted = select_promoted_custom_fields(fields_meta, 5)
    assert "customfield_10099" in promoted

    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    hist = reconstruct_field_history(
        issue={"id": "1", "key": "ENG-1", "fields": {"summary": "s", "created": "2027-01-01T00:00:00.000+0000"}},
        histories=[
            {
                "id": "10",
                "created": "2027-01-01T00:00:00.000+0000",
                "items": [
                    {
                        "fieldId": "customfield_10010",
                        "field": "Link",
                        "from": "https://demo.atlassian.net/u?accountId=alice123",
                        "fromString": "https://demo.atlassian.net/u?accountId=alice123",
                        "to": "https://demo.atlassian.net/u?accountId=bob456",
                        "toString": "https://demo.atlassian.net/u?accountId=bob456",
                    }
                ],
            }
        ],
        synced_at=now,
        hash_user_pii=True,
        pii_salt="salt123",
    )
    serialized_hist = json.dumps(hist, default=str)
    assert "alice123" not in serialized_hist
    assert "bob456" not in serialized_hist

    batch = transform_issue_batch(
        [
            {
                "issue": {
                    "id": "1",
                    "key": "ENG-1",
                    "fields": {
                        "summary": "See https://demo.atlassian.net/jira/people?accountId=secretuser99",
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
        pii_salt="salt123",
        synced_at=now,
    )
    assert "secretuser99" not in (batch.issues[0]["summary"] or "")
    assert "pii_" in (batch.issues[0]["summary"] or "")


def test_dest_m1_pg_json_decimal_limits() -> None:
    assert _is_valid_pg_json_decimal(Decimal("1e131071")) is True
    assert _is_valid_pg_json_decimal(Decimal("1e131072")) is False
    assert _is_valid_pg_json_decimal(Decimal("1e-16383")) is True
    assert _is_valid_pg_json_decimal(Decimal("1e-16384")) is False

    # Top-level Decimal out of PG numeric range must be JSON-quoted string
    assert _prepare_pg_json_value(Decimal("1e131073")) == '"1E+131073"'
    assert _prepare_pg_json_value(Decimal("1e-16384")) == '"1E-16384"'
    assert _prepare_pg_json_value(Decimal("1e131071")) == "1E+131071"
    # Nested raw JSON number out of PG numeric range must be JSON-quoted string
    assert _prepare_pg_json_value('{"a": 1e131073, "b": 1e-16384}') == '{"a":"1E+131073","b":"1E-16384"}'


def test_dest_m2_postgres_save_watermark_rejects_empty_source_key() -> None:
    pg = PostgresDestination.__new__(PostgresDestination)
    pg._conn = MagicMock()
    pg.schema = "jirapipe"
    with pytest.raises(ValueError, match="source_key"):
        pg.save_watermark("\x00   ", datetime(2027, 1, 1, tzinfo=timezone.utc), 1)


def test_dest_m3_and_l3_huge_int_and_nested_bytes(tmp_path: Path) -> None:
    huge = 10**5000
    assert _safe_str(huge).startswith("<int:")
    assert _safe_json_dumps({"huge": huge}) == '{"huge": null}'
    assert _stringify_value(huge).startswith("<int:")

    # Nested huge int & bytes in Parquet watermark metadata
    pq_dest = ParquetDestination(str(tmp_path / "pq"))
    pq_dest.save_watermark(
        "ok",
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        1,
        metadata={"nested": {"bin": b"\xff", "huge": huge}},
    )
    meta = json.loads(pq_dest.state_path.read_text(encoding="utf-8"))["ok"]["nested"]
    assert meta["bin"].startswith("base64:")
    assert meta["huge"] is None

    # Nested huge int & bytes in S3 watermark metadata (via local filesystem fake)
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
    s3_dest.save_watermark(
        "ok",
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        1,
        metadata={"nested": {"bin": b"\xfe", "huge": huge}},
    )
    s3_meta = json.loads(b"".join(written).decode("utf-8"))["ok"]["nested"]
    assert s3_meta["bin"].startswith("base64:")
    assert s3_meta["huge"] is None

    # BigQuery & Snowflake handle >4300-digit ints without ValueError
    from google.cloud import bigquery

    bq_row = _serialize_bq_row(
        {"s": huge, "b": huge, "u": huge},
        [
            bigquery.SchemaField("s", "STRING"),
            bigquery.SchemaField("b", "BYTES"),
            bigquery.SchemaField("u", "OTHER"),
        ],
    )
    assert bq_row["s"].startswith("<int:")
    assert isinstance(bq_row["b"], str)
    assert bq_row["u"].startswith("<int:")
    assert _serialize_sf_val(huge, "VARCHAR").startswith("<int:")

    # Postgres dict key and TEXT coercion handle >4300-digit ints
    assert _prepare_pg_json_value({huge: "v"}).startswith('{"<int:')


def test_dest_l1_l2_l4_l5_sql_and_type_guards() -> None:
    # DEST-L1: Snowflake aliases and FIXED
    assert _serialize_sf_val("42", "TINYINT") == 42
    assert _serialize_sf_val("7", "BYTEINT") == 7
    assert _serialize_sf_val("true", "BOOL") is True
    assert _serialize_sf_val("2027-01-01T12:00:00Z", "DATETIME").startswith("2027-01-01T12:00:00")
    assert _serialize_sf_val("12.34", "FIXED(10,2)") == Decimal("12.34")
    # DEST-L5: Snowflake rejects underscore numeric strings in DOUBLE/FLOAT
    assert _serialize_sf_val("1_000.5", "DOUBLE") is None

    # DEST-L2: Postgres float/Decimal checks on SMALLINT/INTEGER/BIGINT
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
        ["issue_id", "c_small", "c_int", "c_big"],
        [
            {
                "issue_id": "1",
                "c_small": 32768.0,
                "c_int": 1.5,
                "c_big": Decimal("100.5"),
            },
            {
                "issue_id": "2",
                "c_small": 12.0,
                "c_int": Decimal("42.00"),
                "c_big": Decimal("99999999999999999999"),
            },
        ],
        col_types={"issue_id": "TEXT", "c_small": "SMALLINT", "c_int": "INTEGER", "c_big": "BIGINT"},
    )
    assert captured[0] == ("1", None, None, None)
    assert captured[1] == ("2", 12, 42, None)

    # DEST-L4: BigQuery BIGNUMERIC(77, 38) accepted
    assert _serialize_bq_numeric("1.5", "BIGNUMERIC", precision=77, scale=38) == "1.5"
    assert _serialize_bq_numeric(
        "578960446186580977117854925043439539266.34992332820282019728792003956564819967",
        "BIGNUMERIC",
        precision=77,
        scale=38,
    ) is not None
    assert _serialize_bq_numeric(
        "578960446186580977117854925043439539266.34992332820282019728792003956564819968",
        "BIGNUMERIC",
        precision=77,
        scale=38,
    ) is None

    # DEST-L5: S3 rejects '//' in path
    with pytest.raises(ValueError, match="//"):
        parse_s3_uri("s3://my-bucket//prefix")

    # DEST-L5: BigQuery backtick escaping & Snowflake double-quote escaping in MERGE SQL
    from google.cloud import bigquery

    bq = BigQueryDestination.__new__(BigQueryDestination)
    bq.project_id = "proj"
    bq.dataset_id = "ds"
    bq.load_chunk_size = 100
    bq.client = MagicMock()
    bq_sql: list[str] = []
    bq._query = lambda q: (bq_sql.append(q), MagicMock())[1]
    bq._load_json = lambda *a, **k: MagicMock()
    bq._merge_rows(
        "issues",
        "issue_id",
        [bigquery.SchemaField("issue_id", "STRING"), bigquery.SchemaField("weird`col", "STRING")],
        [{"issue_id": "1", "weird`col": "v"}],
    )
    assert any("`weird\\`col`" in q for q in bq_sql)

    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf.conn = MagicMock()
    sf_cur = MagicMock()
    sf_sql: list[str] = []
    sf_cur.execute = lambda q, *a: sf_sql.append(q)
    sf.conn.cursor.return_value = sf_cur
    sf._merge_table(
        "issues",
        "issue_id",
        [("issue_id", "VARCHAR"), ('weird"col', "VARCHAR")],
        [{"issue_id": "1", 'weird"col': "v"}],
    )
    assert any('"WEIRD""COL"' in q for q in sf_sql)
