"""Regression tests for Pass-8 audit fixes in JiraPipe v1.2.8."""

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

from jirapipe.cli import _extract_dsn_secrets, _redact_secrets, _redact_uri_passwords
from jirapipe.destinations.bigquery import _parse_strict_int_str, _serialize_bq_numeric, _serialize_bq_row
from jirapipe.destinations.parquet import ParquetDestination, rows_to_aligned_arrow_table
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.snowflake import _parse_strict_sf_int_str, _serialize_sf_number, _serialize_sf_val
from jirapipe.jira_client import JiraClient, _build_client_transport_kwargs, _parse_no_proxy_rules
from jirapipe.license import LicenseEntitlements, _extract_host
from jirapipe.pipeline import run_sync
from jirapipe.transform import (
    _hash_pii,
    _redact_nested_pii,
    extract_adf_text,
    normalize_customfield_value,
    reconstruct_field_history,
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


def test_destinations_redos_surrogates_and_bignumeric_pass8():
    from google.cloud import bigquery

    # Medium #1: non-overlapping _STRICT_INT_STR_RE (no quadratic ReDoS on 20k leading zeros)
    t0 = time.monotonic()
    assert _parse_strict_int_str("0" * 20000 + "x", -(1 << 63), (1 << 63) - 1) is None
    assert _parse_strict_sf_int_str("0" * 20000 + "x") is None
    assert time.monotonic() - t0 < 0.2

    # Medium #2: unpaired UTF-16 surrogates sanitized across all non-JSON destination text paths
    tbl = rows_to_aligned_arrow_table([{"id": "1", "s": "a\ud800b"}])
    assert "\ud800" not in tbl.column("s").to_pylist()[0]

    bq_row = _serialize_bq_row(
        {"by": "a\ud800b", "st": "a\ud800b"},
        [bigquery.SchemaField("by", "BYTES"), bigquery.SchemaField("st", "STRING")],
    )
    assert "\ud800" not in bq_row["st"] and bq_row["by"]
    assert "\ud800" not in _serialize_sf_val("a\ud800b", "VARCHAR")

    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "public"
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    pg._conn = conn
    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "summary"],
        [{"issue_id": "1", "summary": "a\ud800b"}],
        col_types={"summary": "TEXT"},
    )
    assert "\ud800" not in cur.executemany.call_args.args[1][0][1]

    # Low #1: BigQuery BIGNUMERIC exact minimum accepted
    bq_min = Decimal("-578960446186580977117854925043439539266.34992332820282019728792003956564819968")
    assert _serialize_bq_numeric(bq_min, "BIGNUMERIC") == format(bq_min, "f")

    # Low #2: underscore strings rejected in Decimal parsers
    assert _serialize_bq_numeric("1_000", "NUMERIC") is None
    assert _serialize_sf_number("1_000", 38, 0) is None
    assert _serialize_sf_number("1_000.5", 38, 5) is None

    # Low #3: parameterized BigQuery NUMERIC(10,2) enforced
    p_row = _serialize_bq_row(
        {"n_over": Decimal("1e+20"), "n_ok": Decimal("12345678.99")},
        [
            bigquery.SchemaField("n_over", "NUMERIC", precision=10, scale=2),
            bigquery.SchemaField("n_ok", "NUMERIC", precision=10, scale=2),
        ],
    )
    assert p_row["n_over"] is None
    assert p_row["n_ok"] == "12345678.99"


def test_core_transform_proxy_license_pass8(tmp_path: Path, monkeypatch):
    now = datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc)

    # Medium #1: unpaired UTF-16 surrogate in _hash_pii does not crash
    assert _hash_pii("Alice\ud800", "salt").startswith("pii_")
    batch_s = transform_issue_batch(
        [{"issue": {"id": "1", "key": "P-1", "fields": {"assignee": {"accountId": "a1", "displayName": "Alice\ud800"}}}}],
        [],
        synced_at=now,
        hash_user_pii=True,
        pii_salt="salt",
    )
    assert batch_s.issues[0]["assignee_display_name"].startswith("pii_")

    # Medium #2: whitespace-only fieldId falls back to field name for free-text redaction & history_id
    hist_rows = reconstruct_field_history(
        {"id": "1", "key": "P-1", "fields": {}},
        [{"id": "10", "created": "2027-01-01T00:00:00Z", "items": [{"fieldId": "   ", "field": "Notes", "fromString": "secret", "toString": "secret2"}]}],
        now,
        exclude_free_text=True,
        free_text_field_names={"notes"},
    )
    assert all(r["from_string"] is None and r["to_string"] is None for r in hist_rows)
    assert hist_rows[0]["history_id"] == "1:created:notes"

    # Low #1 & #2: extract_adf_text list input & tuple handling in PII helpers
    assert "SECRET123" not in str(extract_adf_text([{"type": "text", "text": "https://x?accountId=SECRET123"}], pii_salt="s"))
    assert "alice@example.com" not in str(
        normalize_customfield_value({"meta": ({"email": "alice@example.com"}, "https://x?accountId=SECRET123")}, pii_salt="s")
    )
    assert "alice@example.com" not in str(_redact_nested_pii(({"email": "alice@example.com"},), "s"))

    # Low #6: sprint_id stripped
    b_sp = transform_issue_batch(
        [
            {
                "issue": {
                    "id": "1",
                    "key": "P-1",
                    "fields": {"customfield_10020": [{"id": " 42 ", "name": "Sprint 42", "state": "active"}]},
                }
            }
        ],
        [{"id": "customfield_10020", "name": "Sprint", "schema": {"custom": "com.pyxis.greenhopper.jira:gh-sprint"}}],
        synced_at=now,
    )
    assert b_sp.sprints[0]["sprint_id"] == "42"

    # Medium #3: _parse_no_proxy_rules skips CRLF/spaces/delimiters/*:8443
    assert _parse_no_proxy_rules(["bad\r\nhost", "a b.com", "foo@bar.com", "x?y", "x#y", "*:8443"]) == []
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.internal:8080")
    monkeypatch.setenv("NO_PROXY", "bad\r\nhost,foo@bar.com,*:8443")
    with httpx.Client(**_build_client_transport_kwargs(None)):
        pass
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)

    # Low #3: mixed-page changelog deduplicates repeated id-less item A while preserving new B
    item_a = {"created": "2027-01-01T00:00:00Z", "items": [{"field": "A"}]}
    item_b = {"created": "2027-01-01T00:01:00Z", "items": [{"field": "B"}]}
    with respx.mock(base_url="https://cl8.atlassian.net") as mock:
        mock.get("/rest/api/3/issue/P-1/changelog").mock(
            side_effect=[
                httpx.Response(200, json={"total": 4, "isLast": False, "values": [{"id": "1"}, item_a]}),
                httpx.Response(200, json={"total": 4, "isLast": True, "values": [{"id": "2"}, item_a, item_b]}),
            ]
        )
        with JiraClient("https://cl8.atlassian.net", "a@b.com", "tok") as client:
            h = client.get_full_changelog("P-1", {"total": 4, "histories": []})
            assert len(h) == 4

    # Low #4: non-list JSM values returns None
    with respx.mock(base_url="https://jsm8.atlassian.net") as mock:
        mock.get("/rest/servicedeskapi/servicedesk").mock(
            return_value=httpx.Response(200, json={"values": "oops", "isLastPage": True})
        )
        with JiraClient("https://jsm8.atlassian.net", "a@b.com", "tok") as client:
            assert client.get_jsm_project_keys() is None

    # Low #5: pipeline flush strips whitespace project.key
    dest = ParquetDestination(tmp_path / "p8pipe")
    ent = LicenseEntitlements("free", "Free", 5, True, True, True, True)
    with respx.mock(base_url="https://pipe8.atlassian.net") as mock:
        mock.get("/rest/api/3/myself").mock(return_value=httpx.Response(200, json={"timeZone": "UTC"}))
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.get("/rest/servicedeskapi/servicedesk").mock(
            return_value=httpx.Response(200, json={"values": [{"id": "1", "projectKey": "SD"}], "isLastPage": True})
        )
        mock.post("/rest/api/3/search/jql").mock(
            return_value=httpx.Response(
                200,
                json={
                    "issues": [
                        {
                            "id": "1",
                            "key": "SD-2",
                            "changelog": {"total": 0, "histories": []},
                            "fields": {"project": {"key": " sd "}},
                        }
                    ],
                    "isLast": True,
                },
            )
        )
        sla_route = mock.get("/rest/servicedeskapi/request/SD-2/sla").mock(
            return_value=httpx.Response(200, json={"values": [], "isLastPage": True})
        )
        with JiraClient("https://pipe8.atlassian.net", "a@b.com", "tok") as client:
            run_sync(client, dest, ent, projects=["SD"], include_jsm_slas=True)
            assert sla_route.called

    # Low #8: trailing ? and # rejected in license.py & keygen.py
    keygen = _import_keygen()
    for bad in ("https://a.atlassian.net?", "https://a.atlassian.net#", "https://@a.atlassian.net"):
        assert _extract_host(bad) == ""
        with pytest.raises(ValueError):
            keygen._normalize_site_host(bad)


def test_cli_redaction_pass8():
    # Medium #1: O(n) on 20k consecutive '@' characters
    t0 = time.monotonic()
    _redact_uri_passwords("postgres://u:" + "@" * 20000 + "a/b@c")
    assert time.monotonic() - t0 < 0.25

    # Medium #2: Unicode superscript and >4300-digit ports never crash
    assert _redact_secrets("postgres://u:p@ss@host:\u00b2/prod")
    assert _redact_secrets("postgres://u:p@ss/w@[::1]:\u00b2/prod")
    assert _redact_uri_passwords("postgres://u:p@ss@host:" + "9" * 5000 + "/prod")
    assert _redact_uri_passwords("postgres://u:p@ss/w@[::1]:" + "9" * 20000 + "/prod")

    # Medium #3: wrapped punctuation, dot-segment ?/#, dotless host /, literal ://, inner ",
    for wrapped in (
        "(postgres://u:p@ss/word@db.internal:5432)",
        "<postgres://u:p@ss/word@db.internal:5432>",
        "postgres://u:p@ss/word@db.internal:5432,",
        r'{\"dsn\":\"postgres://u:p@ss/word@db.internal:5432\"}',
    ):
        assert "ss/word" not in _redact_secrets(wrapped), wrapped
    assert "ss.io" not in _redact_secrets("postgres://u:p@ss.io?x=1@db.internal/prod")
    assert "ss.io" not in _redact_secrets("postgres://u:p@ss.io#x@db.internal/prod")
    assert "ss/word" not in _redact_secrets("postgres://u:p@ss/word@host/prod")
    assert "p@ss/word" in _extract_dsn_secrets("postgres://u:p@ss/word@host/prod")
    assert "p://w" not in _redact_secrets("postgres://u:p://w@db.internal/prod")
    assert 'p",w' not in _redact_secrets('dsn="postgres://u:p",w@db.internal/prod"')

    # Low #1: query email after / preserved
    assert _redact_secrets("postgres://u:pw@db.internal/prod?email=alice@example.com") == (
        "postgres://u:***@db.internal/prod?email=alice@example.com"
    )

    # Low #2 & #3: standalone YAML tag/anchor, 5-token & bracketed log prefixes
    assert "mysecret" not in _redact_secrets("password: !!str\n  mysecret\nother: ok")
    assert "mysecret" not in _redact_secrets("password: &pw\n  mysecret\nother: ok")
    assert "mysecret" not in _redact_secrets("2027-01-01 12:00:00 INFO app auth: password: mysecret")
    assert "mysecret" not in _redact_secrets("[INFO] auth: password: mysecret")

    # Low #4: standalone Bearer ;/\ & single-line Authorization:
    assert "def123" not in _redact_secrets("Bearer abc;def123")
    assert "def123" not in _redact_secrets(r"Bearer abc\def123")
    assert _redact_secrets("Authorization:\nBearer mytoken123") == "Authorization:\nBearer ***"

    # Low #5: mismatched JSON backslash depth
    assert "secret" not in _redact_secrets(r'\"password\":"secret"')
