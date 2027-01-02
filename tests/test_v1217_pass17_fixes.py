"""Regression tests for JiraPipe v1.2.17 (Pass-17 audit fixes)."""

from __future__ import annotations

import ipaddress
import time
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner
from google.cloud import bigquery

from jirapipe import __version__
from jirapipe.cli import _redact_secrets, _redact_uri_passwords, main
from jirapipe.destinations.bigquery import _serialize_bq_row
from jirapipe.destinations.parquet import _extract_pk_ci, _pk_str, merge_arrow_tables
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.snowflake import SnowflakeDestination
from jirapipe.jira_client import (
    JiraApiError,
    _check_global_ip,
    _parse_int,
    _parse_no_proxy_rules,
    _validate_api_path,
    _validate_issue_ref,
    _validate_site_url,
)
from jirapipe.license import _extract_host
from jirapipe.transform import (
    _ACCOUNT_ID_QS_RE,
    _WIKI_ACCOUNT_ID_RE,
    _hash_pii,
    _normalize_customfield_raw,
    _redact_nested_pii,
    _redact_url_account_id,
    _safe_int,
    extract_adf_text,
    transform_issue_batch,
)


def test_version_at_least_1217() -> None:
    parts = tuple(int(p) for p in __version__.split("."))
    assert parts >= (1, 2, 17)


def test_p17_h1_wiki_and_qs_redos_linear_scaling() -> None:
    timings_wiki: list[float] = []
    for n in (1000, 2500, 5000, 10000):
        s = "[~accountid:" + (" " * n) + "x"
        t0 = time.perf_counter()
        assert _WIKI_ACCOUNT_ID_RE.search(s) is None
        timings_wiki.append(time.perf_counter() - t0)
    assert timings_wiki[-1] < 0.2, f"wiki regex too slow: {timings_wiki}"

    timings_qs: list[float] = []
    for n in (1000, 2500, 5000, 10000):
        s = "https://x/?accountId=" + (" " * n)
        t0 = time.perf_counter()
        assert _ACCOUNT_ID_QS_RE.search(s) is None
        timings_qs.append(time.perf_counter() - t0)
    assert timings_qs[-1] < 0.2, f"qs regex too slow: {timings_qs}"


def test_p17_h2_bytes_summary_and_adf_bytes_parity() -> None:
    salt = "test-salt"
    expected_aid = _hash_pii("712020:secret", salt)
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    batch = transform_issue_batch(
        issues_with_details=[
            {
                "issue": {
                    "id": "1",
                    "key": "P-1",
                    "fields": {
                        "summary": b"https://x/?accountId=712020:secret",
                        "description": b"https://x/?accountId=712020:secret",
                    },
                },
                "changelogs": [],
                "comments": [],
                "worklogs": [],
            }
        ],
        fields_meta=[],
        hash_user_pii=True,
        pii_salt=salt,
        synced_at=now,
    )
    assert isinstance(batch.issues[0]["summary"], str)
    assert "712020:secret" not in batch.issues[0]["summary"]
    assert expected_aid in batch.issues[0]["summary"]

    # ADF bytes matches str hash (no trailing repr quote hashed)
    assert extract_adf_text(b"https://x/?accountId=712020:secret", pii_salt=salt) == extract_adf_text(
        "https://x/?accountId=712020:secret", pii_salt=salt
    )
    assert extract_adf_text(
        {"type": "doc", "content": [{"type": "text", "text": b"https://x/?accountId=712020:secret"}]},
        pii_salt=salt,
    ) == f"https://x/?accountId={expected_aid}"
    assert extract_adf_text(
        {"type": "doc", "content": [{"type": "inlineCard", "attrs": {"url": b"https://x/?accountId=712020:secret"}}]},
        pii_salt=salt,
    ) == f"https://x/?accountId={expected_aid}"


def test_p17_m3_whitespace_and_newline_account_id() -> None:
    salt = "test-salt"
    for sample in (
        "https://x/?accountId=\xa0712020:secret",
        "https://x/?accountId=\t712020:secret",
        "https://x/?accountId= 712020:secret",
        "[~accountid:alice\nsecret]",
        "[~accountid:alice\rsecret]",
    ):
        red = _redact_url_account_id(sample, salt)
        assert "712020:secret" not in red, sample
        assert "alice" not in red, sample
        assert "pii_" in red, sample

    # Whitespace-only wiki body stays unchanged
    assert _redact_url_account_id("[~accountid:   ]", salt) == "[~accountid:   ]"
    # Preserve leading/trailing horizontal whitespace around hashed wiki accountId
    out_ws = _redact_url_account_id("[~accountid:  712020:abc  ]", salt)
    assert out_ws == f"[~accountid:  {_hash_pii('712020:abc', salt)}  ]"


def test_p17_m4_bytes_dict_keys_pii_redaction() -> None:
    salt = "test-salt"
    red = _redact_nested_pii({b"accountId": "712020:secret", "name": "Alice Real"}, salt)
    assert "712020:secret" not in repr(red)
    assert "Alice Real" not in repr(red)

    cf = _normalize_customfield_raw(
        {b"self": "https://x/?accountId=712020:secret", "name": "Alice Real"},
        pii_salt=salt,
    )
    assert cf != "Alice Real"
    assert isinstance(cf, str) and cf.startswith("pii_")


def test_p17_m5_blocked_ipv6_site_local_and_amt() -> None:
    for ip_str in ("fec0::1", "2001:3::1"):
        with pytest.raises(ValueError):
            _check_global_ip(ipaddress.ip_address(ip_str), ip_str)
        with pytest.raises(ValueError):
            _validate_site_url(f"https://[{ip_str}]")


def test_p17_m7_unicode_fillers_and_vs_supplement() -> None:
    fillers = ("\u115f", "\u1160", "\u2800", "\uffa0", "\U000e0100", "\U000e01ef")
    for ch in fillers:
        with pytest.raises(ValueError):
            _validate_site_url(f"https://a{ch}b.com")
        assert _extract_host(f"https://a{ch}b.com") == ""
        assert _parse_no_proxy_rules([f"evil{ch}.com"]) == []
        with pytest.raises(JiraApiError):
            _validate_api_path(f"/rest/api/3/issue/a{ch}b/x")
        with pytest.raises(JiraApiError):
            _validate_issue_ref(f"a{ch}b")
    # Percent-encoded VS17 rejected after decoding
    with pytest.raises(JiraApiError):
        _validate_api_path("/rest/api/3/issue/a%F3%A0%84%80b/x")


def test_p17_l10_huge_int_bounds() -> None:
    huge = 10**5000
    assert _safe_int(huge, default=-1) == -1
    assert _parse_int(huge, default=-1) == -1
    assert _safe_int(42, default=-1) == 42
    assert _parse_int(42, default=-1) == 42


def test_dest17_m1_unified_pk_str_dedupe() -> None:
    pairs = [
        (b"123", "123"),
        (b"\x00\x01", "base64:AAE="),
        (datetime(2027, 1, 1, tzinfo=timezone.utc), "2027-01-01T00:00:00+00:00"),
        (datetime(2027, 1, 1, 0, 0), datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc)),
        ({"a": 1}, '{"a":1}'),
        ([1, 2], "[1,2]"),
    ]
    for a, b in pairs:
        assert _pk_str(a) == _pk_str(b), (a, b)

    # Parquet merge deduplicates bytes vs str PK
    tbl = merge_arrow_tables(
        None,
        [{"issue_id": b"123", "v": "first"}, {"issue_id": "123", "v": "second"}],
        "issue_id",
    )
    assert tbl.num_rows == 1
    assert tbl.to_pylist()[0]["v"] == "second"

    # Postgres upsert deduplicates bytes vs str PK (returns 1, not 2)
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "jirapipe"
    pg._conn = MagicMock()
    cur = MagicMock()
    pg._conn.cursor.return_value.__enter__.return_value = cur
    cnt = pg._upsert_rows(
        "test_tbl",
        "id",
        ["id", "v"],
        [{"id": b"123", "v": "bytes_row"}, {"id": "123", "v": "str_row"}],
        col_types={"id": "TEXT", "v": "TEXT"},
    )
    assert cnt == 1


def test_dest17_m2_and_l3_bq_sf_pk_and_nul_fallback() -> None:
    # BigQuery exact pk precedence when sf.name is uppercase
    r1 = {"ISSUE_ID": "abc", "issue_id": "def", "summary": "\x00", "SUMMARY": "real_summary"}
    fields = [bigquery.SchemaField("ISSUE_ID", "STRING"), bigquery.SchemaField("summary", "STRING")]
    assert _extract_pk_ci(r1, "issue_id") == "def"
    ser = _serialize_bq_row(r1, fields, pk="issue_id")
    assert ser == {"ISSUE_ID": "def", "summary": "real_summary"}

    # Snowflake non-PK NUL-only string does not shadow alternate-case value
    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf.conn = MagicMock()
    cur = MagicMock()
    sf.conn.cursor.return_value = cur
    sf._merge_table(
        "ISSUES",
        "issue_id",
        [("issue_id", "VARCHAR"), ("summary", "VARCHAR")],
        [{"issue_id": "1", "summary": "\x00", "SUMMARY": "real_summary"}],
    )
    inserted = cur.executemany.call_args[0][1]
    assert inserted[0] == ("1", "real_summary")


def test_cli17_m1_seg_next_q_backslash_and_scaling() -> None:
    for sample in (
        '"https://user:p\\",http://x@db.example.com/app"',
        "'https://user:p\\',http://x@db.example.com/app'",
        '{"dsn": "postgres://u:p\\",http://x@db.example.com/db"}',
        '"https://user:p\\",https://x:y@db.example.com/app"',
        "https://user:x!p1://p2@badhost",
    ):
        red = _redact_secrets(sample)
        assert "user:p" not in red and "u:p" not in red, (sample, red)
        assert ":***" in red, (sample, red)

    # 4-size O(n) check with alternating quote escape depths
    timings: list[float] = []
    for k in (200, 400, 800, 1600):
        payload = (
            "".join((("\\" * (i % 6)) + '"http://u:p";') for i in range(k))
            + '"a@h.com"'
        )
        t0 = time.perf_counter()
        _redact_uri_passwords(payload)
        timings.append(time.perf_counter() - t0)
    assert timings[-1] < 0.5, f"escape-depth URI scaling too slow: {timings}"


def test_cli17_m2_param_auth_header_edges() -> None:
    # No over-redaction after closed Digest / AWS4-HMAC-SHA256
    for keep in (
        '{"Authorization": "Digest"\n  "note": "keepthis"}',
        'Authorization: "AWS4-HMAC-SHA256"\n  X-Foo: pub',
        'Authorization: "Digest"   ',
        "Authorization: Digest\nX-Foo: pub",
    ):
        assert _redact_secrets(keep) == keep, keep

    # Unindented multiline and JSON-escaped newline inside quoted Digest/AWS4 ARE redacted
    for secret_sample in (
        'Authorization: "Digest\r\nusername=bob, response=deadbeef"',
        '{"Authorization": "Digest\\n  username=bob, response=deadbeef"}',
        '{"Authorization": "AWS4-HMAC-SHA256\\n  Credential=abc, Signature=deadbeef"}',
    ):
        red = _redact_secrets(secret_sample)
        assert "deadbeef" not in red, (secret_sample, red)


def test_cli17_l4_l5_bare_amp_and_generic_keys() -> None:
    # Bare '&' must not over-redact following indented line
    bare_amp = "password: &\n  other_key: keep_this_public"
    red_amp = _redact_secrets(bare_amp)
    assert "keep_this_public" in red_amp

    # Generic JSON/YAML/KV secret keys are redacted
    for sample in (
        '{"apikey": "s3cr3t"}',
        '{"api_key": "s3cr3t"}',
        '{"token": "s3cr3t"}',
        '{"secret": "s3cr3t"}',
        "apikey=s3cr3t",
        "token=s3cr3t",
        "secret=s3cr3t",
        "token: s3cr3t",
        "secret: s3cr3t",
    ):
        red = _redact_secrets(sample)
        assert "s3cr3t" not in red, (sample, red)

    # Error prose containing 'token:' must NOT be redacted
    prose = "Invalid API token: check docs"
    assert _redact_secrets(prose) == prose


def test_cli17_l6_audit_verifies_cloud_id_binding() -> None:
    runner = CliRunner()
    fake_client = MagicMock()
    fake_client.__enter__.return_value = fake_client
    fake_client.__exit__.return_value = None
    fake_client.contacted_hosts = set()
    fake_report = MagicMock()
    with (
        patch("jirapipe.cli.JiraClient", return_value=fake_client),
        patch("jirapipe.cli.run_audit", return_value=fake_report),
        patch("jirapipe.cli.format_audit_report", return_value="OK"),
    ):
        res = runner.invoke(
            main,
            [
                "audit",
                "--site-url",
                "https://demo.atlassian.net",
                "--email",
                "bot@example.com",
                "--api-token",
                "tok",
                "--cloud-id",
                "12345678-1234-1234-1234-123456789012",
            ],
        )
    assert res.exit_code == 0, res.output
    fake_client.verify_cloud_id_binding.assert_called_once()
