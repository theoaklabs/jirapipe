"""Regression tests for JiraPipe v1.2.18 (Pass-18 audit fixes)."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from unittest.mock import MagicMock

import pyarrow as pa
import pytest

from jirapipe import __version__
from jirapipe.cli import _redact_secrets, _redact_uri_passwords
from jirapipe.destinations.bigquery import _normalize_utc as _bq_normalize_utc
from jirapipe.destinations.parquet import _extract_pk_ci, _normalize_utc as _pq_normalize_utc, _pk_str, merge_arrow_tables
from jirapipe.destinations.postgres import PostgresDestination, _normalize_utc as _pg_normalize_utc, _pg_json_dumps
from jirapipe.destinations.snowflake import SnowflakeDestination, _normalize_utc as _sf_normalize_utc
from jirapipe.jira_client import _validate_site_url
from jirapipe.license import _extract_host
from jirapipe.pipeline import run_sync
from jirapipe.transform import (
    _WIKI_ACCOUNT_ID_RE,
    _hash_pii,
    _normalize_customfield_raw,
    _redact_nested_pii,
    _redact_url_account_id,
    transform_issue_batch,
)


def test_version_at_least_1218() -> None:
    parts = tuple(int(p) for p in __version__.split("."))
    assert parts >= (1, 2, 18)


def test_cli18_h1_uri_query_fragment_linear_scaling() -> None:
    for sep, tail in (("?", "x@z"), ("#", "x@z"), ("?", "x@h.com"), ("#", "x@h.com")):
        timings: list[float] = []
        for n in (500, 1000, 2000, 4000):
            payload = ("a://u:p@h" + sep) * (n // 10) + tail
            t0 = time.perf_counter()
            _redact_uri_passwords(payload)
            timings.append(time.perf_counter() - t0)
        assert timings[-1] < 0.5, f"URI scaling too slow for {sep}/{tail}: {timings}"

    # Invalid dotless host before '?' stays linear too
    timings_bad: list[float] = []
    for n in (500, 1000, 2000, 4000):
        payload = "a://u:p@h-?" * (n // 10) + "x@h.com"
        t0 = time.perf_counter()
        _redact_uri_passwords(payload)
        timings_bad.append(time.perf_counter() - t0)
    assert timings_bad[-1] < 0.5, f"URI invalid-host scaling too slow: {timings_bad}"


def test_cli18_m2_bare_amp_anchor_same_line_and_newline() -> None:
    # Bare '&' followed by newline preserves following key
    bare_nl = "password: &\n  other_key: keep_this_public"
    assert "keep_this_public" in _redact_secrets(bare_nl)

    # Bare '&' before same-line collections, quotes, and block scalars redacts all secrets
    for sample, leaked in (
        ("{password: & [secret1, secret2], ok: 1}", "secret2"),
        ("{password: & {a: secret1, b: secret2}, ok: 1}", "secret2"),
        ('{password: & "a, secret2", ok: 1}', "secret2"),
        ('password: & "line1\n  secret_line2"', "secret_line2"),
        ("password: & 'line1\n  secret_line2'", "secret_line2"),
        ("password: & {\n  a: secret1\n}", "secret1"),
        ("password: & |\n  secret123", "secret123"),
    ):
        red = _redact_secrets(sample)
        assert leaked not in red, (sample, red)


def test_cli18_m3_param_auth_header_unquoted_and_double_escaped() -> None:
    for sample in (
        'Authorization: Digest\\n  username="alice", response="secret"',
        'Authorization: Digest\\nusername="alice", response="secret"',
        'Authorization: Digest\nusername="alice", response="secret"',
        'Authorization: "Digest"\nusername="alice"',
        '{"Authorization": "Digest\\\\nusername=alice, response=secret"}',
        'Authorization: "Digest"' + (" " * 40) + 'username="alice"',
    ):
        red = _redact_secrets(sample)
        assert "alice" not in red and "secret" not in red, (sample, red)

    # Non-param continuations remain preserved
    for keep in (
        '{"Authorization": "Digest"\n  "note": "keepthis"}',
        "Authorization: Digest\nX-Foo: pub",
    ):
        assert _redact_secrets(keep) == keep, keep

    # 4-size O(n) check for many spaces after quoted Digest
    timings: list[float] = []
    for n in (500, 1000, 2000, 4000):
        s = 'Authorization: "Digest"' + (" " * n)
        t0 = time.perf_counter()
        _redact_secrets(s)
        timings.append(time.perf_counter() - t0)
    assert timings[-1] < 0.5, timings


def test_cli18_l4_l5_l6_emails_compound_keys_and_comma_uri() -> None:
    # Low #4: preserve trailing emails after dotless/real hosts
    assert _redact_secrets("https://u:p1!x://foo@bar.com,email=alice@example.com") == (
        "https://u:***@bar.com,email=alice@example.com"
    )
    assert _redact_secrets("https://u:p@intranet,mailto:a@b.com") == (
        "https://u:***@intranet,mailto:a@b.com"
    )
    assert _redact_secrets("https://u:p@intranet,x@y") == "https://u:***@intranet,x@y"
    assert _redact_secrets("https://user:p@1,2@host.com") == "https://user:***@host.com"

    # Low #5: api_key prose preserved; compound keys redacted
    assert _redact_secrets("missing api_key: check env") == "missing api_key: check env"
    assert _redact_secrets("2027-01-01 INFO api_key: missing") == "2027-01-01 INFO api_key: missing"
    for sample in (
        "api_token=supersecret123",
        "access_token=supersecret123",
        "client_secret=supersecret123",
        '{"api_token": "supersecret123"}',
        '{"client_secret": "supersecret123"}',
        "x-api-key: supersecret123",
        "api_key: supersecret123",
    ):
        red = _redact_secrets(sample)
        assert "supersecret123" not in red, (sample, red)

    # Low #6: quoted URI ending in \\" followed by ,https://... does not merge across URIs
    two = '"https://u:p\\\\",https://u2:p2@db2/app"'
    red_two = _redact_secrets(two)
    assert "u2:***@db2/app" in red_two


def test_core18_m1_wiki_linear_scaling() -> None:
    for prefix in ("[~accountid:", "[~accountid:foo "):
        timings: list[float] = []
        for n in (500, 1000, 2000, 4000):
            s = prefix * n
            t0 = time.perf_counter()
            assert _WIKI_ACCOUNT_ID_RE.search(s) is None
            _redact_url_account_id(s, "salt123")
            timings.append(time.perf_counter() - t0)
        assert timings[-1] < 0.5, (prefix, timings)


def test_core18_m2_qs_vertical_and_unicode_whitespace() -> None:
    for ws in ("\n", "\r", "\x0b", "\x0c", "\u2003"):
        inp = "https://x/?accountid=" + ws + "alice"
        red = _redact_url_account_id(inp, "salt123")
        assert "alice" not in red, repr(inp)
        assert "pii_" in red, repr(inp)


def test_core18_m3_and_l6_bmp_invisibles_and_site_guards() -> None:
    invis = ("\u17b4", "\u17b5", "\u180b", "\u180c", "\u180d", "\u180f")
    for ch in invis:
        assert _extract_host(f"example{ch}.atlassian.net") == ""
        with pytest.raises(ValueError):
            _validate_site_url(f"https://example.atlassian.net{ch}")

    for bad in (
        "https://example.atlassian.net?",
        "https://example.atlassian.net#",
        "https://example.atlassian.net:443?",
        "https://example.atlassian.net:443#",
        "\u00a0https://example.atlassian.net",
        "https://example.atlassian.net\u3000",
    ):
        with pytest.raises(ValueError):
            _validate_site_url(bad)
    assert _extract_host("\u00a0acme.atlassian.net") == ""
    assert _extract_host("acme.atlassian.net\u3000") == ""


def test_core18_l4_bytes_type_dict_summary_and_bytes_cf_value() -> None:
    salt = "salt123"
    cf_m = _normalize_customfield_raw(
        {"type": b"mention", "attrs": {"id": "heidi", "text": "@Heidi"}},
        pii_salt=salt,
    )
    assert "heidi" not in json.dumps(cf_m)
    assert "@Heidi" not in json.dumps(cf_m)

    cf_v = _normalize_customfield_raw({"value": b"https://x/?accountid=victor"}, pii_salt=salt)
    assert not cf_v.startswith("b'")
    assert "victor" not in cf_v
    assert "pii_" in cf_v

    red_doc = _redact_nested_pii(
        {"type": b"doc", "content": [{"type": b"mention", "attrs": {"id": "eve", "text": "@Eve"}}]},
        salt,
    )
    assert "eve" not in json.dumps(red_doc)
    assert "@Eve" not in json.dumps(red_doc)

    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    batch = transform_issue_batch(
        issues_with_details=[
            {
                "issue": {
                    "id": "1",
                    "key": "P-1",
                    "fields": {"summary": {"accountId": "wendy-id", "displayName": "Wendy"}},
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
    assert "wendy-id" not in json.dumps(batch.issues[0]["summary"])
    assert "Wendy" not in json.dumps(batch.issues[0]["summary"])


def test_core18_l5_pipeline_partial_issues_inf() -> None:
    client = MagicMock()
    client.cloud_id = None
    client.site_url = "https://demo.atlassian.net"
    client.get_myself_timezone.return_value = "UTC"
    client.get_fields.return_value = []
    client.iter_issues_jql.return_value = iter([])
    dest = MagicMock()
    dest.list_source_keys.return_value = []
    dest.get_state_metadata.return_value = {"is_partial": True, "partial_issues": float("inf")}
    dest.get_watermark.return_value = None
    dest.get_existing_issue_ids = None
    ent = MagicMock()
    ent.tier = "free"
    ent.max_issues = 1500
    ent.changelog_history = False
    ent.customfield_ddl = False
    ent.jsm_slas = False
    ent.allowed_destinations = ("parquet",)
    # Must not raise OverflowError
    res = run_sync(client, dest, ent, projects=["ENG"])
    assert res.issues_fetched == 0


def test_dest18_m1_m2_m3_l4_l5_l6() -> None:
    # Dest M1: Postgres non-finite float/Decimal in TEXT PK stays string, not NULL
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "jirapipe"
    pg._conn = MagicMock()
    cur = MagicMock()
    pg._conn.cursor.return_value.__enter__.return_value = cur
    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "summary"],
        [
            {"issue_id": float("nan"), "summary": Decimal("NaN")},
            {"issue_id": Decimal("Infinity"), "summary": float("inf")},
        ],
        col_types={"issue_id": "TEXT", "summary": "TEXT"},
    )
    vals = cur.executemany.call_args[0][1]
    assert vals == [("nan", "NaN"), ("Infinity", "inf")]

    # Dest M2: Parquet PK widening prevents duplicate PKs after numeric/decimal promotion
    for rows in (
        [{"issue_id": 1, "x": "a"}, {"issue_id": 1.0, "x": "b"}],
        [{"issue_id": Decimal("1"), "x": "a"}, {"issue_id": Decimal("1.0"), "x": "b"}],
        [{"issue_id": Decimal("0"), "x": "a"}, {"issue_id": Decimal("-0.0"), "x": "b"}],
        [{"issue_id": 0.0, "x": "a"}, {"issue_id": -0.0, "x": "b"}],
    ):
        tbl = merge_arrow_tables(None, rows, "issue_id")
        assert pa.types.is_string(tbl.schema.field("issue_id").type), rows
        assert tbl.num_rows == 2

    # Dest M3: Distinct huge-int PKs do not collide
    assert _pk_str(1 << 15000) != _pk_str((1 << 15000) + 1)
    tbl_h = merge_arrow_tables(
        None,
        [{"issue_id": 10**5000, "x": "a"}, {"issue_id": 10**5000 + 1, "x": "b"}],
        "issue_id",
    )
    assert tbl_h.num_rows == 2

    # Dest L4: Snowflake _get_ci exact pk precedence with uppercase cols
    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf.conn = MagicMock()
    sf_cur = MagicMock()
    sf.conn.cursor.return_value = sf_cur
    row = {"ISSUE_ID": "WRONG", "issue_id": "EXACT", "summary": "\x00", "SUMMARY": "Real"}
    assert _extract_pk_ci(row, "issue_id") == "EXACT"
    sf._merge_table("issues", "issue_id", [("ISSUE_ID", "VARCHAR"), ("SUMMARY", "VARCHAR")], [row])
    assert sf_cur.executemany.call_args[0][1] == [("EXACT", "Real")]

    # Dest L5: _normalize_utc clamps year 1 / 9999 offset OverflowError
    dt_max = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone(timedelta(hours=-5)))
    dt_min = datetime(1, 1, 1, 0, 0, 0, tzinfo=timezone(timedelta(hours=5)))
    for fn in (_pq_normalize_utc, _pg_normalize_utc, _bq_normalize_utc, _sf_normalize_utc):
        assert fn(dt_max).tzinfo == timezone.utc
        assert fn(dt_min).tzinfo == timezone.utc

    # Dest L6: Postgres JSONB prefers exact clean keys and uses ISO format for datetime
    assert _pg_json_dumps({"a": 1, "a\x00": 2}) == '{"a":1}'
    assert _pg_json_dumps(datetime(2025, 1, 1, 12, 0, tzinfo=timezone.utc)) == '"2025-01-01T12:00:00+00:00"'
