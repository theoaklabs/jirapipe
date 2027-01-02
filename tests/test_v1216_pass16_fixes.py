"""Regression tests for JiraPipe v1.2.16 (Pass-16 audit fixes)."""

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
from jirapipe.cli import _is_yaml_sq_bs_close, _redact_secrets, _redact_uri_passwords
from jirapipe.destinations.bigquery import BigQueryDestination, _serialize_bq_row
from jirapipe.destinations.parquet import ParquetDestination
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import SnowflakeDestination
from jirapipe.jira_client import JiraApiError, _parse_no_proxy_rules, _validate_api_path, _validate_site_url
from jirapipe.license import _extract_host
from jirapipe.transform import (
    _bounded_unquote,
    _hash_pii,
    _normalize_customfield_raw,
    _redact_nested_pii,
    _redact_url_account_id,
    extract_adf_text,
    transform_issue_batch,
)


def test_version_at_least_1216() -> None:
    parts = tuple(int(p) for p in __version__.split("."))
    assert parts >= (1, 2, 16)


def test_cli16_h1_uri_redaction_linear_scaling_and_positive_cases() -> None:
    # 4-size O(n) scaling check for repeated quoted URIs before trailing '@'
    timings_q: list[float] = []
    for k in (500, 1000, 2000, 4000):
        payload = ('"http://u:p";' * k) + '"a@h.com"'
        t0 = time.perf_counter()
        out = _redact_uri_passwords(payload)
        dt = time.perf_counter() - t0
        timings_q.append(dt)
        assert out == payload
    assert timings_q[-1] < 0.5, f"quoted URI scaling too slow: {timings_q}"

    # 4-size O(n) scaling check for repeated unquoted URIs before invalid '@badhost'
    timings_u: list[float] = []
    for k in (500, 1000, 2000, 4000):
        payload = ("http://u:p;" * k) + "a@badhost"
        t0 = time.perf_counter()
        out = _redact_uri_passwords(payload)
        dt = time.perf_counter() - t0
        timings_u.append(dt)
        assert "http://u:p;http://u:p;" in out
    assert timings_u[-1] < 0.5, f"unquoted URI scaling too slow: {timings_u}"

    # Repeated '@' spam remains strictly linear
    t0 = time.perf_counter()
    _redact_uri_passwords("http://u:p;" + ("@" * 20000))
    assert (time.perf_counter() - t0) < 0.5

    # Positive redaction cases: literal '://' and quote inside quoted userinfo password
    out_lit = _redact_uri_passwords('"http://u:p://w@host.com"')
    assert "p://w" not in out_lit
    assert "u:***@" in out_lit

    out_q_in_pw = _redact_uri_passwords('"http://u:p"w://x@host.com"')
    assert 'p"w://x' not in out_q_in_pw
    assert "u:***@" in out_q_in_pw


def test_cli16_m1_m2_yaml_tags_and_anchors() -> None:
    samples = [
        'password: !tag"sec,ret"',
        "password: &anc'sec,ret'",
        'password: !tag"sec}ret"',
        "password: &anc{a: 1, b: secret}",
        "password: !tag{a: secret}",
        "{password: !tag\"sec,ret\", next: 'keep'}",
        "{password: &anc'sec,ret', next: 'keep'}",
        "{password: &anc{a: 1, b: secret}, next: 'keep'}",
    ]
    for s in samples:
        red = _redact_secrets(s)
        assert "sec,ret" not in red, s
        assert "sec}ret" not in red, s
        assert "secret" not in red, s

    # Multiline flow mapping prefixed by named '&anc' or '!tag'
    multi = "password: &anc{\n  a: secret1,\n  b: secret2\n}\nother: keep\n"
    red_multi = _redact_secrets(multi)
    assert "secret1" not in red_multi
    assert "secret2" not in red_multi
    assert "other: keep" in red_multi


def test_cli16_l1_quoted_digest_aws4_and_guards() -> None:
    # Unchanged JSON properties without auth params
    for keep in (
        '{"Authorization": "Digest", "other": 1}',
        '{"Authorization": "Digest"}',
        '{"Authorization": "AWS4-HMAC-SHA256"}',
    ):
        assert _redact_secrets(keep) == keep

    # Quoted Digest followed by newline + indented params
    nl_case = 'Authorization: "Digest"\n  username=a, response=supersecret\nother: keep'
    red_nl = _redact_secrets(nl_case)
    assert "supersecret" not in red_nl
    assert "other: keep" in red_nl

    # Quoted Digest followed by space + quoted params inside JSON object
    json_case = '{"Authorization": "Digest" "username=a, response=supersecret"}'
    red_json = _redact_secrets(json_case)
    assert "supersecret" not in red_json
    assert red_json.endswith("}")


def test_cli16_l2_yaml_sq_close_and_bracket_stack() -> None:
    s1 = "['a\\', {'k': 'v'}]"
    assert _is_yaml_sq_bs_close(s1, s1.index("\\"), len(s1), in_seq=True) is True

    s2 = "['a\\', unquoted_secret]"
    assert _is_yaml_sq_bs_close(s2, s2.index("\\"), len(s2), in_seq=True) is True

    s3 = "{'k': 'a\\', 'b''c': 'd'}"
    assert _is_yaml_sq_bs_close(s3, s3.index("\\"), len(s3), in_seq=False) is True

    # Mismatched closing bracket must not pop/desync outer flow collection
    mismatched = "{password: [}], next: 'keep'}"
    red = _redact_secrets(mismatched)
    assert "next: 'keep'" in red or "keep" in red

    multi_mismatch = "password: [\n  }, secret_val\n]\nother: keep\n"
    red_multi = _redact_secrets(multi_mismatch)
    assert "secret_val" not in red_multi
    assert "other: keep" in red_multi


def test_p16_m1_user_context_propagation() -> None:
    # _normalize_customfield_raw passes is_user_like
    cf_val = {
        "self": "https://demo.atlassian.net/rest/api/3/user?accountId=abc123",
        "meta": {"name": "Alice Secret", "key": "alice_key"},
    }
    norm = _normalize_customfield_raw(cf_val, pii_salt="salt", is_user_field=False)
    dumped = json.dumps(norm)
    assert "Alice Secret" not in dumped
    assert "alice_key" not in dumped
    assert "abc123" not in dumped

    # Mention attrs propagate _in_user_context=True
    mention = {
        "type": "mention",
        "attrs": {
            "id": "m_id",
            "text": "@Alice",
            "extra": {"name": "Hidden Name", "key": "hidden_key"},
            "avatarUrls": {"48x48": {"name": "Avatar Owner"}},
        },
    }
    red_mention = _redact_nested_pii(mention, "salt")
    md = json.dumps(red_mention)
    assert "Hidden Name" not in md
    assert "hidden_key" not in md
    assert "Avatar Owner" not in md

    # Non-mention avatarUrls dict also propagates _in_user_context=True
    red_av = _redact_nested_pii({"avatarUrls": {"nested": {"name": "Bob Owner"}}}, "salt")
    assert "Bob Owner" not in json.dumps(red_av)


def test_p16_m2_wiki_whitespace_and_deep_unquote() -> None:
    red = _redact_nested_pii("Ping [~accountid:secret name] and [~accountid:557058:abc\tdef]", "salt")
    assert "secret name" not in red
    assert "557058:abc" not in red
    assert "pii_" in red

    red_nbsp = _redact_nested_pii("Hi [~accountid:secret\u00a0tail]", "salt")
    assert "secret\u00a0tail" not in red_nbsp

    # 6 layers of percent-encoding for '='
    enc6 = "accountId%25252525253Ddeep_secret"
    assert _bounded_unquote(enc6) == "accountId=deep_secret"
    red_enc6 = _redact_url_account_id(f"https://a.net/u?{enc6}", "salt")
    assert "deep_secret" not in red_enc6
    assert "pii_" in red_enc6


def test_p16_m3_safe_str_on_huge_ints() -> None:
    huge = 10**5000
    assert "bits>" in (extract_adf_text(huge) or "")

    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    batch = transform_issue_batch(
        issues_with_details=[
            {
                "issue": {
                    "id": "1001",
                    "key": "ENG-1",
                    "fields": {
                        "summary": "Huge user fields",
                        "assignee": {"accountId": huge, "displayName": huge},
                        "reporter": {"accountId": huge, "displayName": huge},
                    },
                },
                "changelogs": [],
                "comments": [],
                "worklogs": [],
            }
        ],
        fields_meta=[],
        hash_user_pii=True,
        pii_salt="salt",
        synced_at=now,
    )
    assert batch.issues[0]["assignee_account_id"].startswith("pii_")
    assert batch.issues[0]["reporter_display_name"].startswith("pii_")


def test_p16_l1_no_double_hashing_pseudonym_consistency() -> None:
    salt = "salt123"
    expected_sec1 = _hash_pii("sec1", salt)
    expected_sec2 = _hash_pii("sec2", salt)
    url = "https://a.net/u?accountId=sec1&next=https%3A%2F%2Fb.net%2Fu%3FaccountId%3Dsec2"
    red = _redact_url_account_id(url, salt)
    assert f"accountId={expected_sec1}" in red
    assert f"accountId={expected_sec2}" in red
    assert "sec1" not in red
    assert "sec2" not in red

    raw_self = b"https://demo.atlassian.net/rest/api/3/user?accountId=byte_sec"
    expected_byte = _hash_pii("byte_sec", salt)
    out = _redact_nested_pii({"self": raw_self}, salt)
    assert f"accountId={expected_byte}" in out["self"]


def test_p16_l2_l3_l4_l5_unicode_invisibles() -> None:
    invisibles = ("\u034f", "\u3164", "\ufe00", "\ufe0f", "\u180e", "\u200b", "\u00ad")
    for ch in invisibles:
        host_url = f"https://acme.atlassian.net{ch}"
        assert _extract_host(host_url) == "", repr(ch)
        with pytest.raises(ValueError):
            _validate_site_url(host_url)
        assert _parse_no_proxy_rules([f"acme.atlassian.net{ch}"]) == []
        with pytest.raises(JiraApiError):
            _validate_api_path(f"/rest/api/3/issue/ENG-1{ch}")


def test_dest16_m1_postgres_huge_numeric_uses_decimal() -> None:
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "jirapipe"
    pg._table_columns = MagicMock(return_value={"id": "TEXT", "amount": "NUMERIC"})
    pg._conn = MagicMock()
    cur = MagicMock()
    pg._conn.cursor.return_value.__enter__.return_value = cur

    huge = 10**5000
    pg._upsert_rows(
        "test_tbl",
        "id",
        ["id", "amount"],
        [{"id": "1", "amount": huge}],
        col_types={"id": "TEXT", "amount": "NUMERIC"},
    )
    args = cur.executemany.call_args[0][1]
    assert isinstance(args[0][1], Decimal)
    assert args[0][1] == Decimal(huge)


def test_dest16_m2_bq_sf_pk_ci_fallback_matches_extract_pk_ci() -> None:
    fields = [bigquery.SchemaField("issue_id", "STRING"), bigquery.SchemaField("flag", "BOOL")]
    # Skip bool / NUL / whitespace for PK, keep first non-empty match, preserve bool for non-PK column
    row_bq = {
        "issue_id": True,
        "ISSUE_ID": " \x00 ",
        "Issue_Id": "FIRST-1",
        "issue_ID": "SECOND-2",
        "flag": True,
    }
    ser = _serialize_bq_row(row_bq, fields, pk="issue_id")
    assert ser == {"issue_id": "FIRST-1", "flag": True}

    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf.conn = MagicMock()
    cur = MagicMock()
    sf.conn.cursor.return_value = cur
    sf._merge_table(
        "ISSUES",
        "issue_id",
        [("issue_id", "VARCHAR"), ("flag", "BOOLEAN")],
        [row_bq],
    )
    inserted = cur.executemany.call_args[0][1]
    assert inserted[0] == ("FIRST-1", True)


def test_dest16_l1_save_watermark_safe_str_errors() -> None:
    huge = 10**5000
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)

    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "jirapipe"
    pg.schema = "jirapipe"
    pg._conn = MagicMock()
    with pytest.raises(ValueError, match="bits>"):
        pg.save_watermark("src", now, huge)
    with pytest.raises(ValueError, match="bits>"):
        pg.save_watermark("src", now, 1, metadata={"since_days": huge})

    bq = BigQueryDestination.__new__(BigQueryDestination)
    bq.project = "p"
    bq.dataset = "d"
    bq.client = MagicMock()
    with pytest.raises(ValueError, match="bits>"):
        bq.save_watermark("src", now, huge)
    with pytest.raises(ValueError, match="bits>"):
        bq.save_watermark("src", now, 1, metadata={"since_days": huge})

    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf.conn = MagicMock()
    with pytest.raises(ValueError, match="bits>"):
        sf.save_watermark("src", now, huge)
    with pytest.raises(ValueError, match="bits>"):
        sf.save_watermark("src", now, 1, metadata={"since_days": huge})


def test_dest16_l2_parquet_s3_clean_key_precedence(tmp_path: Path) -> None:
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    pq = ParquetDestination(str(tmp_path / "pq"))
    pq.save_watermark("src", now, 1, metadata={"since_days": 14, "since\x00_days": "ignored"})
    assert pq.get_state_metadata("src")["since_days"] == 14
    with pytest.raises(ValueError, match="since_days"):
        pq.save_watermark("src", now, 1, metadata={"since\x00_days": "bad"})

    s3 = S3ParquetDestination("s3://my-bucket/pfx", endpoint_url="https://example.com")
    s3.fs = MagicMock()
    s3._load_state = lambda: {}
    captured: list[bytes] = []

    class _FakeStream:
        def __enter__(self) -> "_FakeStream":
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def write(self, data: bytes) -> int:
            captured.append(data)
            return len(data)

    s3.fs.open_output_stream.return_value = _FakeStream()
    s3.save_watermark("src", now, 1, metadata={"since_days": 14, "since\x00_days": "ignored"})
    assert json.loads(captured[0].decode("utf-8"))["src"]["since_days"] == 14
    with pytest.raises(ValueError, match="since_days"):
        s3.save_watermark("src", now, 1, metadata={"since\x00_days": "bad"})
