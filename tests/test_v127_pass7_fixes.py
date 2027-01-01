"""Regression tests for Pass-7 audit fixes in JiraPipe v1.2.7."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import time
from unittest.mock import MagicMock

import httpx
import pytest
import respx

from jirapipe.cli import _extract_dsn_secrets, _redact_secrets
from jirapipe.destinations.bigquery import BigQueryDestination, _BQ_BIGNUMERIC_MAX, _parse_strict_int_str, _serialize_bq_numeric
from jirapipe.destinations.parquet import ParquetDestination, _extract_pk_ci, _pk_str
from jirapipe.destinations.postgres import PostgresDestination, _prepare_pg_json_value
from jirapipe.destinations.snowflake import SnowflakeDestination, _parse_strict_sf_int_str, _serialize_sf_number
from jirapipe.jira_client import (
    JiraClient,
    _NoProxyDispatchTransport,
    _build_client_transport_kwargs,
    _parse_env_proxies,
    _parse_no_proxy_rules,
    _proxy_url_for_target,
    _url_matches_no_proxy_rules,
)
from jirapipe.license import LicenseEntitlements
from jirapipe.pipeline import run_sync
from jirapipe.transform import (
    _redact_nested_pii,
    extract_adf_text,
    normalize_customfield_value,
    transform_issue_batch,
)


def test_destinations_decimal_precision_postgres_and_pk_pass7():
    # High #1: Snowflake >28-digit Decimal exactness
    assert _serialize_sf_number(10**38 - 1, 38, 0) == 10**38 - 1
    assert _serialize_sf_number(10**28 + 1, 38, 0) == 10**28 + 1
    assert _serialize_sf_number(Decimal("123456789012345678901234567890.123450"), 38, 5) == Decimal(
        "123456789012345678901234567890.12345"
    )
    assert _serialize_sf_number(Decimal("0.123456789012345678901234567890123456780"), 38, 38) == Decimal(
        "0.12345678901234567890123456789012345678"
    )
    assert _serialize_sf_number("99999999999999999999999999999999999999", 38, 0) == 10**38 - 1

    # High #2 & #3: BigQuery >28-digit Decimal exactness & BIGNUMERIC max_adj=38
    assert (
        _serialize_bq_numeric(Decimal("12345678901234567890123456789.0000000000"), "NUMERIC")
        == "12345678901234567890123456789"
    )
    assert (
        _serialize_bq_numeric(
            Decimal("123456789012345678901234567890.123456789000000000000000000000000000000"),
            "BIGNUMERIC",
        )
        == "123456789012345678901234567890.123456789"
    )
    assert _serialize_bq_numeric(_BQ_BIGNUMERIC_MAX, "BIGNUMERIC") == format(_BQ_BIGNUMERIC_MAX, "f")
    assert _serialize_bq_numeric(Decimal("1e38"), "BIGNUMERIC") == "1" + "0" * 38
    assert (
        _serialize_bq_numeric(
            Decimal("578960446186580977117854925043439539266.349923328202820197287920039565648199680"),
            "BIGNUMERIC",
        )
        is None
    )

    # Low #1: re.ASCII rejects Unicode digits
    assert _parse_strict_int_str("١٢٣", -(1 << 63), (1 << 63) - 1) is None
    assert _parse_strict_sf_int_str("١٢٣") is None

    # Low #3: _pk_str strips NUL and _extract_pk_ci falls through empty exact key
    assert _pk_str("\x00") == ""
    assert _extract_pk_ci({"issue_id": None, "ISSUE_ID": "42"}, "issue_id") == "42"

    # Low #4: save_watermark explicit bounds in BQ and SF
    bq = BigQueryDestination.__new__(BigQueryDestination)
    with pytest.raises(ValueError):
        bq.save_watermark("k", datetime.now(timezone.utc), 10**20)
    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    with pytest.raises(ValueError):
        sf.save_watermark("k", datetime.now(timezone.utc), 10**39)

    # Medium #1 & #2 & Low #2 (Dest): Postgres TEXT NUL, JSONB unpaired surrogate, nested Decimal
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "public"
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    pg._conn = conn

    class _NulObj:
        def __str__(self) -> str:
            return "evil\x00str"

    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "summary", "project_name"],
        [{"issue_id": "1", "summary": "hello\x00world", "project_name": _NulObj()}],
        col_types={"summary": "TEXT", "project_name": "TEXT"},
    )
    vals = cur.executemany.call_args.args[1][0]
    assert "\x00" not in vals[1] and "\x00" not in vals[2]

    assert "\\ud800" not in _prepare_pg_json_value('{"a": "\\uD800"}')
    assert "\\ud800" not in _prepare_pg_json_value({"a": "\ud800"})
    assert _prepare_pg_json_value({"x": Decimal("NaN")}) == '{"x":null}'
    assert _prepare_pg_json_value({"x": Decimal("12.34")}) == '{"x":"12.34"}'


def test_transform_pipeline_and_proxy_pass7(tmp_path: Path, monkeypatch):
    salt = "pass7-salt"

    # High #5: 550-deep nested list does NOT blow up exponentially or hit RecursionError
    deep_list: list = []
    cur = deep_list
    for _ in range(550):
        nxt: list = []
        cur.append(nxt)
        cur = nxt
    t0 = time.monotonic()
    res_deep = normalize_customfield_value(deep_list, pii_salt=salt)
    assert time.monotonic() - t0 < 0.2
    assert isinstance(res_deep, str) and "redacted-depth-limit" in res_deep

    # Medium #1: plain-string and ADF text node accountId=
    assert "5b10ac8d" not in str(extract_adf_text("See https://x.atlassian.net/people?accountId=5b10ac8d", pii_salt=salt))
    assert "5b10ac8d" not in str(
        normalize_customfield_value(
            {"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "See ?accountId=5b10ac8d"}]}]},
            pii_salt=salt,
        )
    )

    # Medium #2: avatarUrls, accountType, self?accountId= user-like detection
    assert "Alice Smith" not in str(
        normalize_customfield_value({"name": "Alice Smith", "avatarUrls": {"48x48": "https://x/?accountId=123"}}, pii_salt=salt)
    )
    assert "Alice Smith" not in str(
        normalize_customfield_value({"name": "Alice Smith", "accountType": "atlassian"}, pii_salt=salt)
    )
    assert "Alice Smith" not in str(
        normalize_customfield_value({"value": "Dept", "child": {"value": "Alice Smith", "avatarUrls": {"48x48": "https://x/"}}}, pii_salt=salt)
    )
    assert "Alice Smith" not in str(
        normalize_customfield_value({"name": "Alice Smith", "self": "https://x.atlassian.net/rest/api/3/user?accountId=5b10ac8d"}, pii_salt=salt)
    )
    red_self = _redact_nested_pii({"name": "Alice Smith", "self": "https://x.atlassian.net/rest/api/3/user?accountId=5b10ac8d"}, salt)
    assert red_self["name"] != "Alice Smith"

    # Low #2: non-user dict with active: True preserved
    assert _redact_nested_pii({"name": "Sprint 4", "key": "S4", "active": True}, salt) == {
        "name": "Sprint 4",
        "key": "S4",
        "active": True,
    }

    # Medium #3 & #4: whitespace/NUL IDs stripped & reverse-order SLA ID reservation
    batch = transform_issue_batch(
        [
            {
                "issue": {
                    "id": "   ",
                    "key": " PROJ-1 ",
                    "fields": {
                        "created": "2026-12-01T00:00:00Z",
                        "updated": "2026-12-01T01:00:00Z",
                        "project": {"key": "PROJ"},
                        "status": {"id": "1", "name": "Open"},
                        "issuetype": {"id": "1", "name": "Task"},
                    },
                },
                "histories": [],
                "worklogs": [{"id": "   ", "timeSpentSeconds": 60}],
                "slas": [
                    {"completedCycles": [{"breached": False, "elapsedTime": {"millis": 10}}]},
                    {"id": "__sla_idx_0", "name": "Real SLA", "completedCycles": [{"breached": True, "elapsedTime": {"millis": 99}}]},
                    {"name": "X", "completedCycles": [{"elapsedTime": {"millis": 20}}]},
                    {"id": "name:X", "name": "Real X", "completedCycles": [{"elapsedTime": {"millis": 30}}]},
                ],
            }
        ],
        [],
        include_jsm_slas=True,
    )
    assert batch.issues[0]["issue_id"] == "" and batch.issues[0]["issue_key"] == "PROJ-1"
    assert batch.worklogs == []
    assert len(batch.jsm_sla_cycles) == 4

    # Medium #3: pipeline flush strips whitespace-only key
    dest = ParquetDestination(tmp_path / "p7pipe")
    ent = LicenseEntitlements("free", "Free", 5, True, True, True, True)
    with respx.mock(base_url="https://pipe7.atlassian.net") as mock:
        mock.get("/rest/api/3/myself").mock(return_value=httpx.Response(200, json={"timeZone": "UTC"}))
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.get("/rest/servicedeskapi/servicedesk").mock(return_value=httpx.Response(403, json={}))
        mock.post("/rest/api/3/search/jql").mock(
            return_value=httpx.Response(
                200,
                json={
                    "issues": [
                        {
                            "id": "101",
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
                    ],
                    "isLast": True,
                },
            )
        )
        with JiraClient("https://pipe7.atlassian.net", "a@b.com", "tok") as client:
            res = run_sync(client, dest, ent, projects=["PROJ"], include_jsm_slas=True)
            assert res.issues_fetched == 1

    # High #6 & Low #1: unified NO_PROXY matching & mount behavior
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:8080")
    cases = [
        ("example.com:443", "https://example.com/rest/api/3/myself", False),
        ("example.com:443", "https://example.com:8443/rest/api/3/myself", True),
        ("[2001:db8::1]:8443", "https://[2001:db8::1]/rest/api/3/myself", True),
        ("[2001:db8::1]:8443", "https://[2001:db8::1]:8443/rest/api/3/myself", False),
        ("2001:db8::1", "https://[2001:db8::1]/rest/api/3/myself", False),
        ("[2001:0db8::1]:443", "https://[2001:db8::1]/rest/api/3/myself", False),
        ("*.example.com", "https://sub.example.com/rest/api/3/myself", False),
        ("*.example.com", "https://example.com/rest/api/3/myself", True),
        ("192.0.2.1/32", "https://192.0.2.1/rest/api/3/myself", False),
        ("192.0.2.0/24", "https://192.0.2.42/rest/api/3/myself", False),
    ]
    for np_val, target_url, expect_proxy in cases:
        monkeypatch.setenv("NO_PROXY", np_val)
        monkeypatch.delenv("no_proxy", raising=False)
        assert bool(_proxy_url_for_target(target_url)) is expect_proxy, (np_val, target_url)
        kw = _build_client_transport_kwargs(None)
        with httpx.Client(**kw) as c:
            tr = c._transport_for_url(httpx.URL(target_url))
            if isinstance(tr, _NoProxyDispatchTransport):
                rules = _parse_no_proxy_rules([np_val])
                is_proxied = not _url_matches_no_proxy_rules(target_url, rules)
            else:
                is_proxied = tr is not kw["transport"]
            assert is_proxied is expect_proxy, (np_val, target_url)

    # Whitespace NO_PROXY falls back to no_proxy
    monkeypatch.setenv("NO_PROXY", "   ")
    monkeypatch.setenv("no_proxy", "direct.example.com")
    assert _proxy_url_for_target("https://direct.example.com/x") is None

    # Invalid port / CRLF rejected
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp:99999")
    with pytest.raises(ValueError):
        _parse_env_proxies()
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp:8080\r\nX-Inject: 1")
    with pytest.raises(ValueError):
        _parse_env_proxies()
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    # Low #3: get_jsm_project_keys page-1 non-dict returns None
    with respx.mock(base_url="https://jsm7.atlassian.net") as mock:
        mock.get("/rest/servicedeskapi/servicedesk").mock(return_value=httpx.Response(200, json=[]))
        with JiraClient("https://jsm7.atlassian.net", "a@b.com", "tok") as client:
            assert client.get_jsm_project_keys() is None

    # Low #4: mixed-page changelog preserves new id-less item on page 2
    with respx.mock(base_url="https://cl7.atlassian.net") as mock:
        mock.get("/rest/api/3/issue/PROJ-1/changelog").mock(
            side_effect=[
                httpx.Response(200, json={"total": 4, "isLast": False, "values": [{"id": "1", "items": [{"field": "a"}]}, {"items": [{"field": "anon1"}]}]}),
                httpx.Response(200, json={"total": 4, "isLast": True, "values": [{"id": "1", "items": [{"field": "a"}]}, {"items": [{"field": "anon2"}]}]}),
            ]
        )
        with JiraClient("https://cl7.atlassian.net", "a@b.com", "tok") as client:
            hist = client.get_full_changelog("PROJ-1", {"total": 4, "histories": []})
            assert len(hist) == 3


def test_cli_redaction_pass7():
    # High #4: 20k-backslash ReDoS eliminated
    t0 = time.monotonic()
    _redact_secrets("Authorization: Bearer " + "\\" * 20000 + "!")
    assert time.monotonic() - t0 < 0.25

    # Medium #1: consecutive embedded URIs
    assert "s3cr3t" not in _redact_secrets("redirect https://example.com/cb?next=https://user:s3cr3t@other.com/db")
    assert "pass" not in _redact_secrets("https://a.com/x,https://user:pass@b.com/db")

    # Medium #2: password with @ before /
    dsn = "postgres://user:p@ss/word@db.internal/prod"
    assert "ss/word" not in _redact_secrets(f"connect failed: {dsn}", extra_secrets=[dsn])
    assert "p@ss/word" in _extract_dsn_secrets(dsn)

    # Medium #3: IPv6 literal & no-slash query/fragment @ preserved
    assert _redact_secrets("http://[::1]:8080/@org") == "http://[::1]:8080/@org"
    assert _redact_secrets("http://[::1]:8080?email=a@b.com") == "http://[::1]:8080?email=a@b.com"
    assert _redact_secrets("postgres://user:pass@db.internal?email=a@b.com") == "postgres://user:***@db.internal?email=a@b.com"
    assert _redact_secrets("postgres://user:pass@host#section@2") == "postgres://user:***@host#section@2"

    # Low #1: quoted URI with inner matching quote
    assert "p'ss" not in _redact_secrets("url='postgres://user:p'ss@db.internal/prod'")
    assert 'p"ss' not in _redact_secrets('url="postgres://user:p"ss@db.internal/prod"')

    # Medium #4, Low #2, Low #3: YAML list/tag multiline, sibling preserved, multi-token prefix
    assert "line2" not in _redact_secrets('password:\n  - "line1\nline2"\nnext: ok\n')
    assert "line2" not in _redact_secrets('password: !str "line1\nline2"\nnext: ok\n')
    yaml_sib = _redact_secrets("items:\n  - password:\n      s3cr3t\n  - name: alice\n")
    assert "s3cr3t" not in yaml_sib and "alice" in yaml_sib
    assert "secret123" not in _redact_secrets("2027-01-01 INFO: password: secret123\n")

    # Low #4: auth header formatting, ;/\ in token, prose/newline guards
    assert _redact_secrets("Authorization: Bearer mytoken1234") == "Authorization: Bearer ***"
    assert "secret123" not in _redact_secrets("Authorization: Bearer abcd;secret123")
    assert "secret123" not in _redact_secrets(r"Authorization: Bearer abcd\secret123")
    assert _redact_secrets("Basic Authentication required") == "Basic Authentication required"
    assert _redact_secrets("Basic auth: failed") == "Basic auth: failed"
    assert _redact_secrets("Basic setup.") == "Basic setup."
    assert _redact_secrets("Invalid Bearer\nHeader missing") == "Invalid Bearer\nHeader missing"

    # Low #5: even backslash prefix before quote in kv
    red_ev = _redact_secrets(r'password=\\"a\\" next=ok')
    assert '"a' not in red_ev and "next=ok" in red_ev
