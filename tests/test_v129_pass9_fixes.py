"""Regression tests for JiraPipe v1.2.9 (all 28 Pass-9 findings)."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from jirapipe.audit import run_audit
from jirapipe.cli import _redact_secrets
from jirapipe.destinations.bigquery import _serialize_bq_numeric, _serialize_bq_row
from jirapipe.destinations.parquet import _pk_str, rows_to_aligned_arrow_table
from jirapipe.destinations.postgres import _TEXT_PG_TYPES, PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination, parse_s3_uri
from jirapipe.destinations.snowflake import _serialize_sf_number, _serialize_sf_val
from jirapipe.jira_client import JiraClient, _parse_no_proxy_rules
from jirapipe.license import LicenseEntitlements
from jirapipe.pipeline import run_sync
from jirapipe.transform import (
    _clean_json_str,
    _normalize_customfield_raw,
    _redact_nested_pii,
    extract_adf_text,
    transform_issue_batch,
)


def test_clean_json_str_and_pk_str_use_fffd_for_surrogates() -> None:
    assert _clean_json_str("1\ud800") == "1\ufffd"
    assert _clean_json_str("1\ud800") != _clean_json_str("1?")
    assert _pk_str("1\ud800") == "1\ufffd"
    assert _pk_str("1\ud800") != _pk_str("1?")
    tbl = rows_to_aligned_arrow_table([{"issue_id": "1\ud800"}, {"issue_id": "1?"}])
    assert tbl.column("issue_id").to_pylist() == ["1\ufffd", "1?"]


def test_m1_m2_m3_l1_tuple_and_surrogate_transform_handling() -> None:
    # M1: cascading select and scalar dicts holding tuples must redact nested PII
    cascading = {
        "value": ({"accountId": "acct-123", "displayName": "Alice"},),
        "child": {"value": ({"emailAddress": "alice@example.com"},)},
    }
    norm_casc = _normalize_customfield_raw(cascading, pii_salt="salt-1")
    norm_str = json.dumps(norm_casc)
    assert "acct-123" not in norm_str
    assert "Alice" not in norm_str
    assert "alice@example.com" not in norm_str

    scalar_tup = {"value": ({"accountId": "acct-999"},)}
    norm_val = _normalize_customfield_raw(scalar_tup, pii_salt="salt-1")
    assert "acct-999" not in json.dumps(norm_val)

    # M2: tuple lists in _redact_nested_pii
    mention_node = {
        "type": "mention",
        "attrs": {"emails": ("alice@example.com", "bob@example.com")},
    }
    red_mention = _redact_nested_pii(mention_node, "salt-1")
    assert "alice@example.com" not in json.dumps(red_mention)
    assert "bob@example.com" not in json.dumps(red_mention)

    obj_tup = {"approvers": ("alice@example.com",)}
    red_obj = _redact_nested_pii(obj_tup, "salt-1")
    assert "alice@example.com" not in json.dumps(red_obj)

    # M3 & L1: tuple ADF nodes and surrogate stripping in walk() and scalar raw
    adf = {
        "type": "doc",
        "content": (
            {
                "type": "paragraph",
                "content": (
                    {"type": "text", "text": "hi\ud800\x00there"},
                    {"type": "status", "attrs": {"text": "OK\udc00"}},
                ),
            },
        ),
    }
    txt = extract_adf_text(adf)
    assert txt is not None
    assert "\ud800" not in txt and "\udc00" not in txt and "\x00" not in txt
    assert "hi\ufffdthere" in txt and "OK\ufffd" in txt
    assert "\ud800" not in extract_adf_text(({"type": "text", "text": "top\ud800"},))
    assert _normalize_customfield_raw("abc\ud800\x00def") == "abc\ufffddef"


def test_l5_project_key_stripped_in_transform() -> None:
    batch = transform_issue_batch(
        [{"issue": {"id": "1", "key": "P-1", "fields": {"project": {"key": " PROJ\x00\ud800 "}}}}],
        [],
    )
    assert batch.issues[0]["project_key"] == "PROJ\ufffd"


def test_m4_l5_no_proxy_rules_ascii_port_and_consecutive_dots() -> None:
    rules = _parse_no_proxy_rules(
        [
            "example.com:\u00b2",
            "[::1]:\u00b2",
            "example.com:\u0663",
            "..example.com",
            "foo..bar.com",
            "good.example.com:443",
        ]
    )
    assert len(rules) == 1
    assert rules[0].host == "good.example.com"
    assert rules[0].port == 443


def test_l2_l3_pipeline_and_audit_non_dict_fields_and_surrogates() -> None:
    # Pipeline: non-dict issue['fields'] must not raise AttributeError when include_jsm_slas=True
    mock_client = MagicMock(spec=JiraClient)
    mock_client.site_url = "https://acme.atlassian.net"
    mock_client.cloud_id = None
    mock_client.get_fields.return_value = []
    mock_client.get_jsm_project_keys.return_value = {"SUP"}
    mock_client.get_jsm_slas_batch.return_value = {}
    mock_client.iter_issues_jql.return_value = [
        {"id": "100\ud800", "key": "SUP-1\ud800", "fields": "not-a-dict"}
    ]
    mock_client.get_full_changelog.return_value = []
    mock_client.get_full_worklogs.return_value = []
    mock_dest = MagicMock()
    mock_dest.get_watermark.return_value = None
    mock_dest.write_batch.return_value = {"issues": 1}
    mock_dest.defers_commit = False

    ent = LicenseEntitlements(
        tier="scale",
        org="Test",
        max_issues=None,
        audit=True,
        changelog_history=False,
        customfield_ddl=False,
        jsm_slas=True,
        expires_at=None,
    )
    res = run_sync(mock_client, mock_dest, ent, projects=["SUP"], include_jsm_slas=True)
    assert res.issues_fetched == 1
    assert "\ud800" not in mock_client.get_jsm_slas_batch.call_args.args[0][0]

    # Audit: surrogates in id/key/history id cleaned
    mock_audit_client = MagicMock(spec=JiraClient)
    mock_audit_client.site_url = "https://acme.atlassian.net"
    mock_audit_client.cloud_id = None
    mock_audit_client.get_fields.return_value = []
    mock_audit_client.get_active_user_count_estimate.return_value = 5
    mock_audit_client.iter_issues_jql.return_value = [
        {"id": "10\ud800", "key": "SUP-10\ud800", "fields": {}}
    ]
    mock_audit_client.get_full_changelog.return_value = [{"id": "h1\ud800", "items": []}]
    mock_audit_client.get_full_worklogs.return_value = []
    report = run_audit(mock_audit_client, projects=["SUP"], days=30)
    assert report.active_issues_30d == 1
    assert "\ud800" not in mock_audit_client.get_full_changelog.call_args.args[0]


def test_l4_changelog_and_worklog_strip_nul_and_surrogates() -> None:
    client = object.__new__(JiraClient)
    calls: list[dict] = []

    def fake_request(method: str, path: str, params: dict | None = None):
        calls.append({"path": path, "params": params})
        resp = MagicMock()
        resp.status_code = 200
        if "changelog" in path:
            resp.json.return_value = {
                "values": [{"id": "1\x00\ud800", "items": []}],
                "total": 1,
                "isLast": True,
            }
        else:
            resp.json.return_value = {
                "worklogs": [{"id": "2\x00\ud800"}],
                "total": 1,
            }
        return resp

    client._request = fake_request  # type: ignore[method-assign]
    ch = client.get_full_changelog("SUP-1", {"histories": [], "total": 1})
    wl = client.get_full_worklogs("SUP-1", {"worklogs": [], "total": 1})
    assert len(ch) == 1
    assert len(wl) == 1


def test_m6_l7_l8_l9_bigquery_and_snowflake_hardening() -> None:
    class _SF:
        def __init__(self, name: str, field_type: str, precision=None, scale=None):
            self.name = name
            self.field_type = field_type
            self.precision = precision
            self.scale = scale

    # M6: raw string & tuple in JSON/GEOGRAPHY/TIME/DATETIME
    row = _serialize_bq_row(
        {
            "j": "a\ud800\x00b",
            "t": ("x", "y"),
            "i_bytes": b"1_000",
            "i_ba": bytearray(b"123"),
        },
        [
            _SF("j", "JSON"),
            _SF("t", "GEOGRAPHY"),
            _SF("i_bytes", "INT64"),
            _SF("i_ba", "INT64"),
        ],
    )
    assert row["j"] == "a\ufffdb"
    assert row["t"] == '["x","y"]'
    assert row["i_bytes"] is None
    assert row["i_ba"] is None

    # L8 & L9: BQ numeric precision/scale/ASCII checks
    assert _serialize_bq_numeric("1.234", "NUMERIC", precision=None, scale=2) is None
    assert _serialize_bq_numeric("1.200", "NUMERIC", precision=None, scale=2) == "1.2"
    assert _serialize_bq_numeric("1.2", "NUMERIC", precision=0, scale=0) is None
    assert _serialize_bq_numeric("1.2", "NUMERIC", precision=10, scale=-1) is None
    assert _serialize_bq_numeric("1.2", "NUMERIC", precision=10, scale=True) is None
    assert _serialize_bq_numeric("\u0661\u0662\u0663", "NUMERIC") is None
    assert _serialize_bq_numeric("\uff11\uff12\uff13", "NUMERIC") is None
    assert _serialize_bq_numeric(b"1_000", "NUMERIC") is None

    # L7 & L9: Snowflake BIGINT bytes & NUMBER non-ASCII/bytes
    assert _serialize_sf_val(b"1_000", "BIGINT") is None
    assert _serialize_sf_val(bytearray(b"42"), "BIGINT") is None
    assert _serialize_sf_number(b"12.34", 10, 2) is None
    assert _serialize_sf_number("\u0661\u0662\u0663", 10, 2) is None
    assert _serialize_sf_number("\uff11\uff12\uff13", 10, 2) is None
    assert _serialize_sf_number("12.34", 10, 2) == Decimal("12.34")


def test_m7_postgres_character_watermark_and_nontext_sanitization() -> None:
    assert "CHARACTER" in _TEXT_PG_TYPES
    dest = object.__new__(PostgresDestination)
    dest.schema = "public"
    dest._in_write_tx = True
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    conn.cursor.return_value.__exit__.return_value = False
    dest._conn = conn
    dest.get_existing_columns = lambda tbl, rollback_after=None: {  # type: ignore[method-assign]
        "issue_id": "CHARACTER",
        "extra_col": "INET",
    }

    dest._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "extra_col"],
        [{"issue_id": "1\ud800\x00", "extra_col": "bad\ud800\x00"}],
        col_types={"issue_id": "CHARACTER", "extra_col": "INET"},
    )
    tup = cur.executemany.call_args.args[1][0]
    assert tup[0] == "1\ufffd"
    assert tup[1] == "bad\ufffd"

    dest.save_watermark(
        "src\ud800\x00",
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        1,
        metadata={"tier": "team\ud800\x00", "site_host": "a.atlassian.net\ud800\x00"},
    )
    wm_args = cur.execute.call_args.args[1]
    assert wm_args[0] == "src\ufffd"
    assert wm_args[4] == "team\ufffd"
    assert wm_args[7] == "a.atlassian.net\ufffd"


def test_l10_s3_parquet_rejects_surrogates_and_non_ascii_port() -> None:
    with pytest.raises(ValueError):
        parse_s3_uri("s3://my-bucket/pre\ud800fix")
    with pytest.raises(ValueError):
        S3ParquetDestination("s3://my-bucket/ok", endpoint_url="https://ep.example.com/a\ud800b")
    with pytest.raises(ValueError):
        S3ParquetDestination("s3://my-bucket/ok", endpoint_url="ep.example.com:\u0669\u0660\u0660\u0660")


def test_l11_arrow_custom_str_family_object() -> None:
    class EvilStr:
        def __str__(self) -> str:
            return "hello\ud800\x00world"

    tbl = rows_to_aligned_arrow_table([{"id": "1", "val": EvilStr()}])
    assert tbl.column("val").to_pylist() == ["hello\ufffdworld"]


def test_m8_m9_m10_m11_l12_l13_l14_l15_l17_cli_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    # M8: literal '://' inside URI password after non-scheme chars
    for dsn in (
        "postgres://u:p!x://w@db.internal/prod",
        "postgres://u:a_b://w@db.internal/prod",
        "postgres://u:a/b://w@db.internal/prod",
        "postgres://u:p@ss!x://w@db.internal/prod",
    ):
        red = _redact_secrets(dsn)
        assert "db.internal" in red
        assert "w@" not in red
        assert "p!x" not in red and "a_b" not in red and "a/b" not in red and "ss!x" not in red

    # M8 non-over-redaction
    nested = _redact_secrets("https://example.com:8443/?next=https://u:p@secret.com")
    assert "example.com:8443" in nested and "p@" not in nested
    pair = _redact_secrets("postgres://u:p@db1.internal,https://u2:p2@db2.internal")
    assert "db1.internal" in pair and "db2.internal" in pair
    assert "p@" not in pair and "p2@" not in pair

    # M8 O(n) stress guard
    t0 = time.monotonic()
    _redact_secrets("postgres://u:" + "x://" * 5000 + "w@db.internal/prod")
    assert (time.monotonic() - t0) < 2.0

    # M9: log prefixes without trailing key:
    assert "mysecret" not in _redact_secrets("[INFO] password: mysecret")
    assert "mysecret" not in _redact_secrets("2027-01-01T12:00:00Z [INFO] password: mysecret")

    # M10: multiline Authorization header
    assert "tok_12345678" not in _redact_secrets("Authorization:\nToken tok_12345678")
    assert "key_12345678" not in _redact_secrets("Authorization:\nApiKey key_12345678")
    assert "Mysecretpass" not in _redact_secrets("Authorization:\nBasic Mysecretpass")

    # M11: YAML comments between password: and indented scalar / block scalar
    assert "mysecret" not in _redact_secrets("password:\n# note\n  mysecret\nother: ok")
    assert "mysecret" not in _redact_secrets("password: |\n# note\n  mysecret\nother: ok")
    assert "line2secret" not in _redact_secrets('password:\n  "line1\n# line2secret\n  line3"\nother: ok')

    # L12: quoted URI with inner '", ' AND JSON non-regression
    assert "db.internal" in _redact_secrets('dsn="postgres://u:p", w@db.internal/prod"')
    assert "w@" not in _redact_secrets('dsn="postgres://u:p", w@db.internal/prod"')
    j_ok = _redact_secrets('{"url": "https://u:p@host.com", "email": "a@b.com"}')
    assert json.loads(j_ok) == {"url": "https://u:***@host.com", "email": "a@b.com"}
    j_port = _redact_secrets('{"url": "https://host.com:8443/a", "email": "a@b.com"}')
    assert json.loads(j_port) == {"url": "https://host.com:8443/a", "email": "a@b.com"}

    # L13: _YAML_FLOW_PASSWORD_RE preserves quotes & valid JSON
    assert json.loads(_redact_secrets('{"password":"mysecret","user":"bob"}')) == {
        "password": "***",
        "user": "bob",
    }
    assert _redact_secrets("{'password': 'it\\'s s3cr3t'}") == "{'password': '***'}"

    # L14: standalone Bearer leaves no stray backslash
    assert _redact_secrets('{"h":"Bearer s3cr3t\\\\"}') == '{"h":"Bearer ***"}'

    # L15: all 6 reproducers + non-regression
    assert _redact_secrets("postgres://u:pw@host/prod?email=alice@example.com") == (
        "postgres://u:***@host/prod?email=alice@example.com"
    )
    assert _redact_secrets("https://user:p@ss@..:8080/a?e=x@y.com") == (
        "https://user:***@..:8080/a?e=x@y.com"
    )
    assert _redact_secrets('{\\"dsn\\":\\"https://user:s3cr3t@host.com\\",\\"email\\":\\"a@b.com\\"}') == (
        '{\\"dsn\\":\\"https://user:***@host.com\\",\\"email\\":\\"a@b.com\\"}'
    )
    assert _redact_secrets('["https://user:s3cr3t@host.com",123,"a@b.com"]') == (
        '["https://user:***@host.com",123,"a@b.com"]'
    )
    assert _redact_secrets("postgres://u:p@ss/w@[::1]:\u00b2/prod?e=a@b.com") == (
        "postgres://u:***@ss/w@[::1]:\u00b2/prod?e=a@b.com"
    )
    assert _redact_secrets("https://user:s3cr3t@../path?a=b@c.com") == (
        "https://user:***@../path?a=b@c.com"
    )
    assert _redact_secrets("postgres://u:p@ss/w@db.internal/prod") == (
        "postgres://u:***@db.internal/prod"
    )

    # L17: proxy env var passwords added to candidates
    monkeypatch.setenv("HTTPS_PROXY", "https://proxyuser:ProxyTopSecret99@proxy.internal:8443")
    monkeypatch.setenv("HTTP_PROXY", "http://u2:HttpProxySec88@proxy.internal:8080")
    monkeypatch.setenv("ALL_PROXY", "socks5://u3:AllProxySec77@proxy.internal:1080")
    assert "ProxyTopSecret99" not in _redact_secrets("failed with ProxyTopSecret99")
    assert "HttpProxySec88" not in _redact_secrets("failed with HttpProxySec88")
    assert "AllProxySec77" not in _redact_secrets("failed with AllProxySec77")


def test_l16_action_yml_uses_equals_flags_and_forwards_proxy_env() -> None:
    text = (Path(__file__).resolve().parent.parent / "action.yml").read_text(encoding="utf-8")
    for flag in (
        '--site-url="${JIRA_SITE_URL}"',
        '--auth-mode="${JP_AUTH_MODE}"',
        '--projects="${JP_PROJECTS}"',
        '--jql="${JP_JQL}"',
        '--dest="${JP_DEST}"',
        '--output-dir="/data/${OUT_REL}"',
    ):
        assert flag in text
    for env_var in (
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
        "all_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
    ):
        assert env_var in text
