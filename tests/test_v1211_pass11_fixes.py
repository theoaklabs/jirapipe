"""Regression tests for JiraPipe v1.2.11 (all 27 Pass-11 findings)."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock

import pyarrow as pa
import pytest

from jirapipe.cli import _redact_secrets, _redact_uri_passwords, _redact_yaml_passwords
from jirapipe.destinations.bigquery import BigQueryDestination, _serialize_bq_row
from jirapipe.destinations.parquet import (
    ParquetDestination,
    merge_arrow_tables,
    rows_to_aligned_arrow_table,
)
from jirapipe.destinations.postgres import _prepare_pg_json_value
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_val
from jirapipe.jira_client import (
    JiraApiError,
    JiraClient,
    _parse_no_proxy_rules,
    _url_matches_no_proxy_rules,
    _validate_issue_ref,
    _validate_projects_local,
)
from jirapipe.license import LicenseEntitlements
from jirapipe.pipeline import run_sync
from jirapipe.transform import (
    _classify_custom_fields,
    _contains_adf_doc,
    _normalize_customfield_raw,
    _redact_nested_pii,
    extract_adf_text,
    reconstruct_field_history,
    transform_issue_batch,
)


def test_h1_yaml_inline_comment_strictly_linear() -> None:
    for payload, label in (
        ("password: x" + " " * 32000, "spaces_32k"),
        ("password: x" + "\t" * 16000, "tabs_16k"),
        ('password: "x"' + " " * 16000, "quoted_spaces_16k"),
    ):
        t0 = time.monotonic()
        _redact_yaml_passwords(payload)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.2, f"{label} took {elapsed:.3f}s (expected < 0.2s)"


def test_cli_m1_m2_m3_l1_l2_l3_pass11() -> None:
    # M1: quoted URI comma-space with inner space and escaped outer quotes
    s1 = '{"dsn":"postgres://u:a\\\\", b c@host.example.com/db"}'
    r1 = _redact_secrets(s1)
    assert "b c@" not in r1 and "host.example.com" in r1
    s2 = r'{\"dsn\":\"postgres://u:a\\\\\", b@host.example.com/db\"}'
    r2 = _redact_secrets(s2)
    assert "b@" not in r2 and "host.example.com" in r2

    # M2: YAML flow tags/anchors and multiline flow values
    for sample, leak in (
        ("{password: !!map {a: secret1, b: secret2}, ok: 1}", "secret2"),
        ('{password: !!str "a, secret2", ok: 1}', "secret2"),
        ("{password: &p [secret1, secret2], ok: 1}", "secret2"),
        ("{bearer: !!str {a: s1, b: s2}, ok: 1}", "s2"),
        ("{\n  password: {\n    a: secret1,\n    b: secret2\n  }\n}", "secret2"),
        ("password: {\n  a: secret1,\n  b: secret2\n}", "secret2"),
        ("{password:\n  secret123,\nok: 1}", "secret123"),
        ("{password: [\n  secret1,\n  secret2\n], ok: 1}", "secret2"),
    ):
        assert leak not in _redact_secrets(sample), sample

    # M3: Authorization Digest, NTLM, AWS4, double newline after scheme
    digest = (
        'Authorization: Digest username="Mufasa", realm="test@h.com", '
        'nonce="dcd98b7102dd2f0e", uri="/dir", response="6629fae49393a05397450978507c4ef1"'
    )
    red_dig = _redact_secrets(digest)
    assert "Mufasa" not in red_dig and "dcd98b7102dd2f0e" not in red_dig and "6629fae4" not in red_dig
    assert "TlRMTVNTUAAB" not in _redact_secrets("Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==")
    assert "AKIAIOSFODNN7EXAMPLE" not in _redact_secrets(
        "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20270101/us-east-1/s3/aws4_request, Signature=abcdef1234567890"
    )
    assert "tok_secret123" not in _redact_secrets("Authorization: Bearer\n\n  tok_secret123")

    # L1: standalone Bearer/Basic newline, escaped space, special chars, Token/ApiKey
    assert "tok_secret123" not in _redact_secrets("Bearer\n  tok_secret123")
    assert "dXNlcjpwYXNz" not in _redact_secrets("Basic\n  dXNlcjpwYXNz")
    assert "secret123" not in _redact_secrets("Bearer ab\\ secret123")
    assert _redact_secrets("Bearer a\\") == "Bearer ***"
    assert "def123" not in _redact_secrets("Bearer abc*def123")
    assert "def@123" not in _redact_secrets("Bearer abc$def@123")
    assert "tok_secret12345" not in _redact_secrets("Token tok_secret12345")
    assert "key_secret12345" not in _redact_secrets("ApiKey key_secret12345")
    assert _redact_secrets("Token expired successfully") == "Token expired successfully"

    # L2: raw literal newline inside quoted URI password
    assert "ret@" not in _redact_uri_passwords('{"dsn":"postgres://u:sec\nret@host.example.com/db"}')

    # L3: log prefixes with pipe and 13+ tokens
    assert "secret123" not in _redact_secrets("INFO | worker | password: secret123")
    assert "secret123" not in _redact_secrets(
        "t1 t2 t3 t4 t5 t6 t7 t8 t9 t10 t11 t12 t13 password: secret123"
    )


def test_core_m1_m2_m3_l3_l6_transform_pass11() -> None:
    salt = "salt-p11"
    # M1: NUL in ADF type key/value
    doc_val = {"type": "d\x00oc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "TOP SECRET"}]}]}
    doc_key = {"ty\x00pe": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "TOP SECRET"}]}]}
    assert _contains_adf_doc(doc_val)
    assert _contains_adf_doc(doc_key)
    assert _normalize_customfield_raw(doc_val) == "TOP SECRET"
    assert _normalize_customfield_raw(doc_key) == "TOP SECRET"

    # M2: NUL in mention type or attrs key
    m1 = {"ty\x00pe": "mention", "attrs": {"id": "5b10ac8d82e05b22cc7d4ef5", "text": "@Alice Smith"}}
    m2 = {"type": "mention", "at\x00trs": {"id": "5b10ac8d82e05b22cc7d4ef5", "text": "@Alice Smith"}}
    assert "Alice Smith" not in json.dumps(_redact_nested_pii(m1, salt))
    assert "5b10ac8d82e05b22cc7d4ef5" not in json.dumps(_redact_nested_pii(m2, salt))

    # M3: _classify_custom_fields strips NUL from name
    ft_fids, u_fids, ft_names, u_names = _classify_custom_fields(
        [
            {"id": "customfield_10001", "name": "Secret\x00Note", "schema": {"type": "string"}},
            {"id": "customfield_10002", "name": "Approver\x00User", "schema": {"type": "user"}},
        ]
    )
    assert "secretnote" in ft_names
    assert "approveruser" in u_names

    # L3: extract_adf_text redacts accountId= across adjacent text nodes
    split_adf = {
        "type": "doc",
        "content": [
            {
                "type": "paragraph",
                "content": [
                    {"type": "text", "text": "https://x.atlassian.net/u?account"},
                    {"type": "text", "text": "Id=5b10ac8d82e05b22cc7d4ef5"},
                ],
            }
        ],
    }
    assert "5b10ac8d82e05b22cc7d4ef5" not in (extract_adf_text(split_adf, pii_salt=salt) or "")

    # L6: reconstruct_field_history non-list, non-str field key, scalar watcher
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    reconstruct_field_history({"id": "1"}, 123, now)  # type: ignore[arg-type]
    batch = transform_issue_batch(
        [{"issue": {"id": "1", "key": "P-1", "fields": {123: "skip"}}}],  # type: ignore[dict-item]
        [],
    )
    assert len(batch.issues) == 1
    w_red = _redact_nested_pii({"watcher": "alice@example.com", "watchers": ["alice@example.com"]}, salt)
    assert "alice@example.com" not in json.dumps(w_red)


def test_core_m4_l1_l2_l4_l5_proxy_pipeline_client_pass11() -> None:
    # M4: fullwidth dots/digits bypass rejected after IDNA normalization
    assert _parse_no_proxy_rules(
        [
            ".127\u30020\u30020\u30021",
            "*.127\u30020\u30020\u30021",
            ".\uff11\uff12\uff17.\uff10.\uff10.\uff11",
        ]
    ) == []
    ip_rules = _parse_no_proxy_rules(["127\u30020\u30020\u30021:443"])
    assert len(ip_rules) == 1 and ip_rules[0].is_ip is True

    # L1: _url_matches_no_proxy_rules IDNA-normalizes target host
    idn_rules = _parse_no_proxy_rules(["b\u00fccher.example"])
    assert _url_matches_no_proxy_rules("https://b\u00fccher.example/", idn_rules)

    # L2: _validate_projects_local rejects non-strings
    with pytest.raises(ValueError):
        _validate_projects_local([None])  # type: ignore[list-item]

    # L4: run_sync validates jql_filter BEFORE querying destination state
    mock_client = MagicMock(spec=JiraClient)
    mock_client.site_url = "https://acme.atlassian.net"
    mock_client.cloud_id = None
    mock_dest = MagicMock()
    ent = LicenseEntitlements(
        tier="scale",
        org="Test",
        max_issues=None,
        audit=True,
        changelog_history=False,
        customfield_ddl=False,
        jsm_slas=False,
        expires_at=None,
    )
    with pytest.raises(ValueError):
        run_sync(mock_client, mock_dest, ent, jql_filter="summary ~ 'bad\x00filter'")
    mock_dest.get_state_metadata.assert_not_called()
    mock_dest.get_watermark.assert_not_called()

    # L5: _validate_issue_ref rejects surrogates with JiraApiError
    with pytest.raises(JiraApiError):
        _validate_issue_ref("PROJ-\ud800")


def test_destinations_pass11_all_findings(tmp_path: Path) -> None:
    # Dest M1 & L6: Postgres extreme exponents, >4300-digit int, nested bytes
    assert _prepare_pg_json_value('{"a": 1e' + "9" * 25 + "}")
    assert _prepare_pg_json_value(b'{"a": 1e' + b"9" * 25 + b"}")
    assert _prepare_pg_json_value('{"a": 1e-' + "9" * 25 + "}")
    assert _prepare_pg_json_value('{"a": 1e131073}') == '{"a":"1E+131073"}'
    assert _prepare_pg_json_value({"a": 10**5000}) == '{"a":null}'
    assert "b'" not in _prepare_pg_json_value({"b": b"\xff\x00"})

    # Dest M2, L3, L4, L5: Parquet ns timestamp merge, uint64 + neg int widen, corrupt state entry, empty source_key
    ns_tbl = pa.table(
        {
            "issue_id": ["1"],
            "ts": pa.array([1700000000123456789], type=pa.timestamp("ns", tz="UTC")),
        }
    )
    merged = merge_arrow_tables(ns_tbl, [{"issue_id": "2", "ts": datetime(2027, 1, 1, tzinfo=timezone.utc)}], "issue_id")
    assert merged is not None and merged.num_rows == 2

    u64_tbl = rows_to_aligned_arrow_table(
        [{"a": -1}],
        existing_schema=pa.schema([("a", pa.uint64())]),
    )
    assert pa.types.is_string(u64_tbl.schema.field("a").type)

    pq_dest = ParquetDestination(tmp_path)
    (tmp_path / "_jirapipe_state.json").write_text('{"src": "not_a_dict"}', encoding="utf-8")
    assert pq_dest.get_watermark("src") is None
    with pytest.raises(ValueError):
        pq_dest.save_watermark("\x00   ", datetime(2027, 1, 1, tzinfo=timezone.utc), 1)
    pq_dest.save_watermark("ok", datetime(2027, 1, 1, tzinfo=timezone.utc), 1, metadata={"raw": b"\xff"})

    # Dest L7: S3 rejects duplicate slash in path
    with pytest.raises(ValueError):
        S3ParquetDestination("s3://my-bucket/ok", endpoint_url="https://example.com//double")

    # Dest L1 & L4: BigQuery fallback bounded Decimal + stringify object() + empty source_key + bytes metadata
    class _SF:
        def __init__(self, name: str, field_type: str):
            self.name = name
            self.field_type = field_type
            self.precision = None
            self.scale = None

    bq_row = _serialize_bq_row(
        {"big": Decimal("1E+10000000"), "obj": object()},
        [_SF("big", "JSON"), _SF("obj", "JSON")],
    )
    assert bq_row["big"] == "1E+10000000"
    assert isinstance(bq_row["obj"], str)

    bq = object.__new__(BigQueryDestination)
    bq._merge_rows = MagicMock()  # type: ignore[method-assign]
    with pytest.raises(ValueError):
        bq.save_watermark("\x00 ", datetime(2027, 1, 1, tzinfo=timezone.utc), 1)
    bq.save_watermark("ok", datetime(2027, 1, 1, tzinfo=timezone.utc), 1, metadata={"tier": b"\xff"})
    assert "b'" not in bq._merge_rows.call_args.args[3][0]["tier"]

    # Dest L2 & L4: Snowflake aliases in _serialize_sf_val + empty source_key + bytes metadata
    assert _serialize_sf_val(b"1.5", "FLOAT4") is None
    assert _serialize_sf_val(b"1.5", "FLOAT8") is None
    assert _serialize_sf_val(b"1.5", "DOUBLE PRECISION") is None
    assert _serialize_sf_val(b"1.5", "REAL") is None
    assert _serialize_sf_val("1.5", "FLOAT4") == 1.5
    assert _serialize_sf_val("42", "SMALLINT") == 42

    sf = object.__new__(SnowflakeDestination)
    sf._merge_table = MagicMock()  # type: ignore[method-assign]
    with pytest.raises(ValueError):
        sf.save_watermark("   ", datetime(2027, 1, 1, tzinfo=timezone.utc), 1)
    sf.save_watermark("ok", datetime(2027, 1, 1, tzinfo=timezone.utc), 1, metadata={"tier": b"\xff"})
    assert "b'" not in sf._merge_table.call_args.args[3][0]["tier"]
