"""Regression tests for all 24 Pass-21 findings shipped in JiraPipe v1.2.21."""

from __future__ import annotations

import time
from decimal import Decimal
from unittest.mock import MagicMock

import httpx
import pyarrow as pa
import pyarrow.fs as pafs
import pytest

from jirapipe.cli import _redact_secrets
from jirapipe.destinations.parquet import _pk_str, rows_to_aligned_arrow_table
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination, parse_s3_uri
from jirapipe.jira_client import JiraClient, _has_disallowed_unicode_ctrl, _parse_env_proxies
from jirapipe.license import _extract_host
from jirapipe.transform import (
    _has_account_id_param,
    _hash_pii,
    _normalize_customfield_raw,
    _redact_nested_pii,
    _redact_url_account_id,
    _sanitize_json_value,
    extract_adf_text,
    reconstruct_field_history,
)


# ---------------------------------------------------------------------------
# CLI-21-H1: O(n^2) list-slice copy regression in YAML block bare-'&' lookahead
# ---------------------------------------------------------------------------
def test_cli21_h1_yaml_bare_amp_linear_scaling() -> None:
    timings: list[float] = []
    for n in (2000, 4000, 8000, 16000):
        payload = "password: &\n" * n
        t0 = time.perf_counter()
        out = _redact_secrets(payload)
        elapsed = time.perf_counter() - t0
        timings.append(elapsed)
        assert "password: ***" in out
    assert timings[-1] < 1.5, timings
    # Roughly linear growth rather than quadratic (~64x for 8x input)
    assert timings[-1] < max(0.2, timings[0] * 25.0), timings


# ---------------------------------------------------------------------------
# CLI-21-H2 + CLI-21-L8: Numeric-password DSN redaction and non-credential URIs
# ---------------------------------------------------------------------------
def test_cli21_h2_and_l8_uri_password_and_non_credential_paths() -> None:
    # Dotless user:digits/secret@host MUST be redacted
    for secret_uri, leak in (
        ("postgres://admin:1234/ab?cd@db.internal/mydb", "1234/ab?cd"),
        ("postgres://user:1234/mysecret@dbhost", "1234/mysecret"),
        ("https://user.name:1234/pw@db.example.com/app", "1234/pw"),
    ):
        red = _redact_secrets(secret_uri)
        assert leak not in red, (secret_uri, red)
        assert "***@" in red, (secret_uri, red)

    # Real explicit hosts with ?/# or /users/alice@corp.com MUST be preserved
    for safe_uri in (
        "https://docs.example.com:8443/path?x=1@y",
        "https://example.com:8443?x=1@corp.com",
        "https://example.com:8443#user@corp.com",
        "https://localhost:8443?e@f.com",
        "https://example.com:8443/users/alice@corp.com",
    ):
        red = _redact_secrets(safe_uri)
        assert red == safe_uri, (safe_uri, red)


# ---------------------------------------------------------------------------
# CLI-21-M3, CLI-21-M4, CLI-21-L10 (\\t): Digest / AWS4 headers
# ---------------------------------------------------------------------------
def test_cli21_m3_m4_l10_param_auth_headers() -> None:
    # M3: unquoted Digest touching quoted param key
    m3 = 'Authorization: Digest"username"="alice", response="secret123"'
    red_m3 = _redact_secrets(m3)
    assert "secret123" not in red_m3, red_m3
    assert "***" in red_m3, red_m3

    # M4: backslash(es) + real newline continuation
    for bs in ("\\", "\\\\"):
        m4 = "Authorization: Digest" + bs + "\nusername=alice, response=secret123"
        red_m4 = _redact_secrets(m4)
        assert "secret123" not in red_m4, (bs, red_m4)
        assert "***" in red_m4, (bs, red_m4)

    # L10: escaped \\t separator must not inject extra space before ***
    m_tab = 'Authorization: Digest\\n\\tusername="alice", response="secret123"'
    red_tab = _redact_secrets(m_tab)
    assert "secret123" not in red_tab, red_tab
    assert "\\t***" in red_tab, red_tab
    assert "\\t ***" not in red_tab, red_tab


# ---------------------------------------------------------------------------
# CLI-21-M5: YAML flow bare-'&' + newline followed by another '&'
# ---------------------------------------------------------------------------
def test_cli21_m5_yaml_flow_nested_amp_and_scaling() -> None:
    s1 = "{password: &\n  &supersecret123, other: ok}"
    r1 = _redact_secrets(s1)
    assert "supersecret123" not in r1, r1
    assert r1 == "{password: ***, other: ok}", r1

    s2 = "{password: &\n  &\n  secret, other: ok}"
    r2 = _redact_secrets(s2)
    assert "secret" not in r2, r2
    assert r2 == "{password: ***, other: ok}", r2

    timings: list[float] = []
    for n in (500, 1000, 2000, 4000):
        payload = "{password: " + "& " * n + "x}"
        t0 = time.perf_counter()
        out = _redact_secrets(payload)
        timings.append(time.perf_counter() - t0)
        assert "password: ***" in out
    assert timings[-1] < 1.0, timings
    assert timings[-1] < max(0.2, timings[0] * 25.0), timings


# ---------------------------------------------------------------------------
# CLI-21-L6: Hyphenated db-password across all secret regexes
# ---------------------------------------------------------------------------
def test_cli21_l6_hyphenated_db_password() -> None:
    samples = (
        ("db-password=supersecret", "supersecret"),
        ('{"db-password": "supersecret"}', "supersecret"),
        ("{'db-password': 'supersecret'}", "supersecret"),
        ('{"db-password": 123456}', "123456"),
        ('{\\"db-password\\": \\"supersecret\\"}', "supersecret"),
        ("db-password: supersecret", "supersecret"),
        ("{db-password: supersecret, ok: 1}", "supersecret"),
    )
    for sample, leak in samples:
        red = _redact_secrets(sample)
        assert leak not in red, (sample, red)


# ---------------------------------------------------------------------------
# CLI-21-L7: ISO log-line prefix with [ERROR] brackets & space timestamps
# ---------------------------------------------------------------------------
def test_cli21_l7_iso_log_line_prefixes() -> None:
    r1 = _redact_secrets("2027-01-01T12:00:00Z [ERROR] api_key: secretvalue")
    assert "secretvalue" not in r1, r1

    r2 = _redact_secrets("2027-01-01 12:00:00 ERROR api_secret: secretvalue")
    assert "secretvalue" not in r2, r2

    # Non-timestamp date + INFO prefix must stay preserved
    preserved = "2027-01-01 INFO api_key: missing"
    assert _redact_secrets(preserved) == preserved


# ---------------------------------------------------------------------------
# CLI-21-L9: Quoted URI comma lookahead bounds and quoted mailto:
# ---------------------------------------------------------------------------
def test_cli21_l9_quoted_uri_comma_lookahead_and_quoted_mailto() -> None:
    long_key = "k" * 80
    s_kv = '"https://u:p", ' + long_key + "         =val"
    red_kv = _redact_secrets(s_kv)
    assert long_key in red_kv, red_kv

    for q in ('"', "'"):
        s_mail = '"https://u:p", ' + q + "mailto:a@b.com" + q
        red_mail = _redact_secrets(s_mail)
        assert "mailto:a@b.com" in red_mail, (q, red_mail)


# ---------------------------------------------------------------------------
# CLI-21-L10: Flow '|' / '>' quote and brace depth
# ---------------------------------------------------------------------------
def test_cli21_l10_flow_block_scalar_quote_and_brace_depth() -> None:
    s1 = "{password: |foo{bar}baz, other: ok}"
    assert _redact_secrets(s1) == "{password: ***, other: ok}"

    s2 = '{password: >"a,b", other: ok}'
    assert _redact_secrets(s2) == "{password: ***, other: ok}"


# ---------------------------------------------------------------------------
# CORE-21-M1: extract_adf_text redacts dict/list/tuple in text/inlineCard/date
# ---------------------------------------------------------------------------
def test_core21_m1_extract_adf_text_structured_values() -> None:
    salt = "salt-m1"
    doc = {
        "type": "doc",
        "content": [
            {"type": "text", "text": {"emailAddress": "alice@example.com"}},
            {"type": "inlineCard", "attrs": {"url": [{"accountId": "712020:abc123"}]}},
            {"type": "date", "attrs": {"timestamp": {"displayName": "Alice Secret"}}},
        ],
    }
    out = extract_adf_text(doc, pii_salt=salt)
    assert "alice@example.com" not in out, out
    assert "712020:abc123" not in out, out
    assert "Alice Secret" not in out, out
    assert "pii_" in out, out


# ---------------------------------------------------------------------------
# CORE-21-M2: reconstruct_field_history step 2 redacts accountId on core field
# ---------------------------------------------------------------------------
def test_core21_m2_reconstruct_field_history_core_field_account_id() -> None:
    salt = "salt-m2"
    issue = {
        "id": "100",
        "key": "PRJ-1",
        "fields": {
            "created": "2027-01-01T00:00:00.000+0000",
            "status": {"name": "Open [~accountid:712020:secret-user]"},
        },
    }
    rows = reconstruct_field_history(
        issue,
        [],
        hash_user_pii=True,
        pii_salt=salt,
        synced_at="2027-01-01T00:00:00Z",
    )
    status_rows = [r for r in rows if r["field_id"] == "status"]
    assert status_rows
    val = status_rows[0]["to_string"] or ""
    assert "712020:secret-user" not in val, val
    assert "pii_" in val, val


# ---------------------------------------------------------------------------
# CORE-21-M3: _redact_nested_pii mention attrs list/tuple and non-bool ints
# ---------------------------------------------------------------------------
def test_core21_m3_mention_attrs_lists_and_numeric_ids() -> None:
    salt = "salt-m3"
    node = {
        "type": "mention",
        "attrs": {
            "id": 987654321,
            "localId": ["loc-secret", 42],
            "text": ("@alice", 77),
        },
    }
    red = _redact_nested_pii(node, salt)
    attrs = red["attrs"]
    assert attrs["id"] == _hash_pii("987654321", salt)
    assert attrs["localId"] == [_hash_pii("loc-secret", salt), _hash_pii("42", salt)]
    assert attrs["text"] == (_hash_pii("@alice", salt), _hash_pii("77", salt))


# ---------------------------------------------------------------------------
# CORE-21-L4: _compute_backoff handles lowercase 'z' and OverflowError
# ---------------------------------------------------------------------------
def test_core21_l4_compute_backoff_lowercase_z_and_overflow() -> None:
    resp_z = httpx.Response(
        429,
        headers={"X-RateLimit-Reset": "2099-01-01T00:00:00z"},
    )
    assert JiraClient._compute_backoff(resp_z, 0) == 300.0

    resp_bad = httpx.Response(
        429,
        headers={"X-RateLimit-Reset": "9999999999-01-01T00:00:00z"},
    )
    val = JiraClient._compute_backoff(resp_bad, 0)
    assert 1.0 <= val <= 1.5


# ---------------------------------------------------------------------------
# CORE-21-L5: U+2024 and U+FFF0..U+FFF8 rejected in jira_client and license
# ---------------------------------------------------------------------------
def test_core21_l5_disallowed_unicode_chars() -> None:
    for ch in ("\u2024", "\ufff0", "\ufff4", "\ufff8"):
        assert _has_disallowed_unicode_ctrl(f"a{ch}b") is True
        assert _extract_host(f"https://example{ch}com") == ""


# ---------------------------------------------------------------------------
# CORE-21-L6: NBSP-only NO_PROXY does not fall back to no_proxy
# ---------------------------------------------------------------------------
def test_core21_l6_nbsp_no_proxy_no_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NO_PROXY", "\u00a0")
    monkeypatch.setenv("no_proxy", "internal.example.com")
    _, no_proxy = _parse_env_proxies()
    assert no_proxy == []

    # ASCII whitespace-only NO_PROXY still falls back to no_proxy
    monkeypatch.setenv("NO_PROXY", "   ")
    monkeypatch.setenv("no_proxy", "internal.example.com")
    _, no_proxy_ascii = _parse_env_proxies()
    assert no_proxy_ascii == ["internal.example.com"]


# ---------------------------------------------------------------------------
# CORE-21-L7: accountid = secret7 and unclosed [~accountid: single-token redaction
# ---------------------------------------------------------------------------
def test_core21_l7_accountid_space_before_eq_and_unclosed_wiki() -> None:
    salt = "salt-l7"
    qs = "https://example.com/?accountid = secret7"
    assert _has_account_id_param(qs) is True
    red_qs = _redact_url_account_id(qs, salt)
    assert "secret7" not in red_qs, red_qs
    assert f"pii_" in red_qs, red_qs

    unclosed = "hello [~accountid:712020:real-secret-id"
    red_unclosed = _redact_url_account_id(unclosed, salt)
    assert "712020:real-secret-id" not in red_unclosed, red_unclosed
    assert red_unclosed == f"hello [~accountid:{_hash_pii('712020:real-secret-id', salt)}"

    # Unclosed wiki spam must remain O(n)
    timings: list[float] = []
    for n in (500, 1000, 2000, 4000):
        s_rep = "[~accountid:" * n
        s_ws = "[~accountid:" + (" " * n) + "x"
        t0 = time.perf_counter()
        _redact_url_account_id(s_rep, salt)
        _redact_url_account_id(s_ws, salt)
        timings.append(time.perf_counter() - t0)
    assert timings[-1] < 0.5, timings


# ---------------------------------------------------------------------------
# CORE-21-L8 + DEST-21-L4: Non-finite Decimal and dirty dict keys
# ---------------------------------------------------------------------------
def test_core21_l8_and_dest21_l4_decimal_and_dirty_dict_keys() -> None:
    assert _normalize_customfield_raw(Decimal("NaN")) is None
    assert _normalize_customfield_raw(Decimal("Infinity")) is None
    assert _normalize_customfield_raw(Decimal("-Infinity")) is None
    assert _normalize_customfield_raw(Decimal("12.5")) == "12.5"

    san = _sanitize_json_value({"a\x00": "dirty", "a": "clean"})
    assert san == {"a": "clean"}, san


# ---------------------------------------------------------------------------
# DEST-21-M1: parse_s3_uri rejects CRLF/control whitespace before strip
# ---------------------------------------------------------------------------
def test_dest21_m1_parse_s3_uri_rejects_control_whitespace() -> None:
    for bad in (
        "s3://my-bucket/prefix\r\n",
        "\ns3://my-bucket/prefix",
        "s3://my-bucket/prefix\t",
        "s3://my-bucket/prefix\u00a0",
    ):
        with pytest.raises(ValueError):
            parse_s3_uri(bad)
    assert parse_s3_uri("  s3://my-bucket/prefix  ") == ("my-bucket", "prefix")


# ---------------------------------------------------------------------------
# DEST-21-M2: postgres col_types=None huge-int PK coerced via _pk_str
# ---------------------------------------------------------------------------
def test_dest21_m2_postgres_huge_int_pk_without_col_types() -> None:
    dest = object.__new__(PostgresDestination)
    dest.schema = "public"
    dest.max_rows = None
    captured: dict[str, object] = {}
    conn = MagicMock()
    cur = MagicMock()

    def fake_executemany(stmt, params):
        captured["params"] = list(params)

    cur.executemany.side_effect = fake_executemany
    conn.cursor.return_value.__enter__.return_value = cur
    dest._conn = conn

    huge = 1 << 14300
    dest._upsert_rows(
        table_name="issues",
        pk="issue_id",
        columns=["issue_id"],
        rows=[{"issue_id": huge}],
        col_types=None,
    )
    assert captured["params"] == [(_pk_str(huge),)]


# ---------------------------------------------------------------------------
# DEST-21-M3: s3_parquet _prune_moved_issues_from_other_partitions suffix match
# ---------------------------------------------------------------------------
def test_dest21_m3_s3_prune_normalizes_project_suffix() -> None:
    dest = object.__new__(S3ParquetDestination)
    dest.bucket = "bkt"
    dest.prefix = "jira"

    win_entry = pafs.FileInfo(
        "alt-mount/jira/issues/project=PRJ/part-00000.parquet",
        pafs.FileType.File,
    )
    dir_info = pafs.FileInfo("bkt/jira/issues", pafs.FileType.Directory)

    fs = MagicMock()
    fs.get_file_info.side_effect = lambda arg: (
        [win_entry] if isinstance(arg, pafs.FileSelector) else dir_info
    )
    dest.fs = fs

    dest._prune_moved_issues_from_other_partitions(
        {"1": "bkt/jira/issues/project=PRJ/part-00000.parquet"}
    )
    fs.delete_file.assert_not_called()
    dest._read_remote_parquet = MagicMock()
    dest._read_remote_parquet.assert_not_called()


# ---------------------------------------------------------------------------
# DEST-21-L5: parquet >28-digit distinct Decimal PKs not falsely collapsed
# ---------------------------------------------------------------------------
def test_dest21_l5_parquet_high_precision_decimal_distinct() -> None:
    d1 = Decimal("1" + "0" * 30 + "1")
    d2 = Decimal("1" + "0" * 30 + "2")
    tbl = rows_to_aligned_arrow_table([{"val": d1}, {"val": d2}])
    assert not pa.types.is_string(tbl.schema.field("val").type)
    assert tbl.column("val").to_pylist() == [d1, d2]


# ---------------------------------------------------------------------------
# DEST-21-L6: postgres REAL rejects subnormal values below float32 min
# ---------------------------------------------------------------------------
def test_dest21_l6_postgres_real_subnormal_coerced_to_none() -> None:
    dest = object.__new__(PostgresDestination)
    dest.schema = "public"
    dest.max_rows = None
    captured: list[tuple] = []
    conn = MagicMock()
    cur = MagicMock()
    cur.executemany.side_effect = lambda stmt, params: captured.extend(params)
    conn.cursor.return_value.__enter__.return_value = cur
    dest._conn = conn

    tiny = 1e-46
    min_sub = float.fromhex("0x1p-149")
    dest._upsert_rows(
        table_name="issues",
        pk="issue_id",
        columns=["issue_id", "r_num", "r_str"],
        rows=[
            {"issue_id": "1", "r_num": tiny, "r_str": "1e-46"},
            {"issue_id": "2", "r_num": min_sub, "r_str": str(min_sub)},
            {"issue_id": "3", "r_num": 0.0, "r_str": "0.0"},
        ],
        col_types={"issue_id": "TEXT", "r_num": "REAL", "r_str": "REAL"},
    )
    assert captured[0] == ("1", None, None)
    assert captured[1] == ("2", min_sub, min_sub)
    assert captured[2] == ("3", 0.0, 0.0)
