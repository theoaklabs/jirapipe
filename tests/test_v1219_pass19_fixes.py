"""Regression tests for JiraPipe v1.2.19 (Pass-19 audit fixes)."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from jirapipe import __version__
from jirapipe.cli import _redact_secrets, _redact_uri_passwords
from jirapipe.destinations.parquet import ParquetDestination, _extract_pk_ci
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import SnowflakeDestination
from jirapipe.jira_client import (
    JiraApiError,
    JiraClient,
    _parse_env_proxies,
    _parse_no_proxy_rules,
    _validate_api_path,
    _validate_site_url,
)
from jirapipe.license import _extract_host
from jirapipe.pipeline import run_sync
from jirapipe.transform import (
    SyncBatch,
    _hash_pii,
    _redact_url_account_id,
    extract_adf_text,
    normalize_customfield_value,
    parse_jira_timestamp,
    transform_issue_batch,
)


def test_version_at_least_1219() -> None:
    parts = tuple(int(p) for p in __version__.split("."))
    assert parts >= (1, 2, 19)


def test_cli19_h1_find_uri_span_linear_scaling() -> None:
    for maker in (
        lambda n: "https://u:p@" + ("," * n) + "@b.com",
        lambda n: "https://u:p@" + (";" * n) + "@b.com",
        lambda n: "https://u:p@=" + ("," * n) + "@b.com",
    ):
        timings: list[float] = []
        for n in (4000, 8000, 16000, 32000):
            s = maker(n)
            t0 = time.perf_counter()
            _redact_uri_passwords(s)
            timings.append(time.perf_counter() - t0)
        assert timings[-1] < 0.3, timings


def test_cli19_m2_m3_l4_l5_l6() -> None:
    # M2: quoted parameter names in Digest / AWS4 continuations
    for sample in (
        'Authorization: Digest\n"username"="alice", response="secret"',
        "Authorization: Digest\n'username'='alice', response='secret'",
        'Authorization: Digest\\n"username"="alice"',
        'Authorization: AWS4-HMAC-SHA256\n"Credential"="AKIA/2027/us-east-1/s3/aws4_request"',
        'Authorization: "Digest"\n"username"="alice"',
    ):
        red = _redact_secrets(sample)
        assert "alice" not in red and "secret" not in red and "AKIA" not in red, (sample, red)

    # L4: unquoted double-escaped \\n / \\r\\n preserve non-param continuations
    for keep in (
        "Authorization: Digest\\\\nX-Foo: pub",
        "Authorization: Digest\\\\r\\\\nX-Foo: pub",
    ):
        assert _redact_secrets(keep) == keep, keep

    # M3: quoted comma URI lookahead with spaces / email= / mailto:
    assert _redact_uri_passwords('"https://u:p1\\\\", https://u2:p2@db2/app"') == (
        '"https://u:p1\\\\", https://u2:***@db2/app"'
    )
    assert _redact_uri_passwords("'https://u:p1\\\\', https://u2:p2@db2/app'") == (
        "'https://u:p1\\\\', https://u2:***@db2/app'"
    )
    assert _redact_uri_passwords('"https://u:p1\\\\", email=alice@example.com"') == (
        '"https://u:p1\\\\", email=alice@example.com"'
    )
    assert _redact_uri_passwords('"https://u:p1\\\\",mailto:alice@example.com"') == (
        '"https://u:p1\\\\",mailto:alice@example.com"'
    )

    # L5: compound hyphen/underscore secret keys
    for sample in (
        '{"api-key": "sec123"}',
        '{"api-token": "sec123"}',
        '{"access-token": "sec123"}',
        '{"refresh_token": "sec123"}',
        '{"client-secret": "sec123"}',
        '{"private_key": "sec123"}',
        '{"x_api_key": "sec123"}',
        "x_api_key: sec123",
    ):
        red = _redact_secrets(sample)
        assert "sec123" not in red, (sample, red)
    assert _redact_secrets("missing api_key: check env") == "missing api_key: check env"

    # L6: YAML flow bare '&' followed by newline redacts quoted secret; block preserves next key
    flow_red = _redact_secrets('{password: &\n  "secret123", other: 1}')
    assert "secret123" not in flow_red
    assert "keep_this_public" in _redact_secrets("password: &\n  other_key: keep_this_public")


def test_core19_f1_nested_wiki_and_linear_scaling() -> None:
    salt = "salt"
    for sample in (
        "[~accountid:alice[~accountid:bob]]",
        "[~accountid:alice [~accountid:bob]",
    ):
        red = _redact_url_account_id(sample, salt)
        assert "alice" not in red, (sample, red)
        assert "bob" not in red, (sample, red)

    timings: list[float] = []
    for n in (1000, 2000, 4000, 8000):
        s = ("[~accountid:foo " * n) + "]"
        t0 = time.perf_counter()
        _redact_url_account_id(s, salt)
        timings.append(time.perf_counter() - t0)
    assert timings[-1] < 0.3, timings


def test_core19_f2_f3_bytes_cascading_adf_and_summary_sanitize() -> None:
    salt = "salt"
    assert normalize_customfield_value({"value": b"Parent", "child": {"value": b"Child"}}) == "Parent - Child"
    exp_alice = _hash_pii("Alice", salt)
    exp_bob = _hash_pii("Bob", salt)
    assert normalize_customfield_value(
        {"value": b"Alice", "child": {"value": b"Bob"}, "accountId": "712020:alice"},
        pii_salt=salt,
    ) == f"{exp_alice} - {exp_bob}"

    cf_url = normalize_customfield_value(
        {"value": b"https://x?accountId=alice", "child": {"value": b"sub"}},
        pii_salt=salt,
    )
    assert f"accountId={_hash_pii('alice', salt)}" in cf_url
    assert not cf_url.startswith("b'")

    adf = extract_adf_text(
        {
            "type": "doc",
            "content": [
                {"type": "status", "attrs": {"text": b"Done"}},
                {"type": "emoji", "attrs": {"text": b"ok"}},
            ],
        },
        pii_salt=salt,
    )
    assert "b'" not in (adf or "")

    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    batch = transform_issue_batch(
        issues_with_details=[
            {
                "issue": {
                    "id": "1",
                    "key": "P-1",
                    "fields": {"summary": {"a": "x\x00y", "b": float("nan"), "c": 1 << 15000}},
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
    summary_s = json.dumps(batch.issues[0]["summary"])
    assert "\\u0000" not in summary_s
    assert batch.issues[0]["summary"]["b"] is None
    assert batch.issues[0]["summary"]["c"] is None


def test_core19_f4_f5_f6_f7(monkeypatch: pytest.MonkeyPatch) -> None:
    # F4: unassigned Default_Ignorable code points rejected in Python
    for ch in ("\u2065", "\U000e0000", "\U000e0080"):
        with pytest.raises(ValueError):
            _validate_site_url(f"https://ex{ch}ample.atlassian.net")
        assert _extract_host(f"https://example.com{ch}") == ""

    # F5: unpaired surrogates and non-ASCII spaces rejected in _validate_api_path
    for bad_path in ("/rest/api/3/issue/a\ud800b", "/rest/api/3/issue/a\u00a0b", "/rest/api/3/issue/a b"):
        with pytest.raises(JiraApiError):
            _validate_api_path(bad_path)

    # F6: naive prior_watermark and bool partial_issues handled cleanly
    client = MagicMock()
    client.cloud_id = None
    client.site_url = "https://demo.atlassian.net"
    client.get_myself_timezone.return_value = "UTC"
    client.get_fields.return_value = []
    client.iter_issues_jql.return_value = iter(
        [{"id": "1", "key": "ENG-1", "fields": {"updated": "2026-01-01T00:00:00Z"}}]
    )
    client.get_full_changelog.return_value = []
    client.get_comments.return_value = []
    client.get_worklogs.return_value = []
    dest = MagicMock()
    dest.list_source_keys.return_value = []
    dest.get_state_metadata.return_value = {"is_partial": True, "partial_issues": True}
    dest.get_watermark.return_value = datetime(2025, 1, 1, 0, 0, 0)
    dest.get_existing_issue_ids = None
    ent = MagicMock()
    ent.tier = "free"
    ent.max_issues = 1500
    ent.changelog_history = False
    ent.customfield_ddl = False
    ent.jsm_slas = False
    ent.allowed_destinations = ("parquet",)
    res = run_sync(client, dest, ent, projects=["ENG"])
    assert res.issues_fetched == 1

    # F7: NO_PROXY rejects non-ASCII whitespace before .strip() and proxy env rejects non-ASCII space
    assert _parse_no_proxy_rules(["\u00a0example.com"]) == []
    monkeypatch.setenv("NO_PROXY", "\u00a0example.com,good.example")
    _, np_list = _parse_env_proxies()
    assert _parse_no_proxy_rules(np_list)[0].host == "good.example"
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "\u00a0http://proxy.corp:8080")
    with pytest.raises(ValueError):
        _parse_env_proxies()
    monkeypatch.delenv("HTTPS_PROXY", raising=False)

    # JiraClient.__init__ trims site_url for proxy detection
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp:8080")
    with JiraClient(" https://demo.atlassian.net ", "bot@example.com", "tok") as jc:
        assert jc.site_url == "https://demo.atlassian.net"
    monkeypatch.delenv("HTTPS_PROXY", raising=False)


def test_dest19_h1_h2_m3_m4_l5(tmp_path: Path) -> None:
    # H1: ParquetDestination(deferred_compaction=True) preserves distinct numeric/decimal PKs
    pq_dest = ParquetDestination(str(tmp_path / "pq"), deferred_compaction=True)
    batch = SyncBatch(
        issues=[
            {"issue_id": 1, "project_key": "A", "summary": "int_one"},
            {"issue_id": 1.0, "project_key": "A", "summary": "float_one"},
        ]
    )
    pq_dest.write_batch(batch)
    pq_dest.finalize()
    tbl = pq.read_table(tmp_path / "pq" / "issues" / "part-00000.parquet")
    assert pa.types.is_string(tbl.schema.field("issue_id").type)
    assert tbl.num_rows == 2

    # H2: S3ParquetDestination._stage_chunk widens mixed decimal/int/float PKs
    s3_dest = S3ParquetDestination("s3://bucket/pfx", endpoint_url="https://example.com")
    s3_dest._stage_chunk(
        "issues.parquet",
        "issue_id",
        [
            {"issue_id": Decimal("1.0"), "summary": "a"},
            {"issue_id": Decimal("1.00"), "summary": "b"},
        ],
    )
    staged = next(iter(s3_dest._staged_targets.values()))[1][0]
    stbl = pq.read_table(staged)
    assert pa.types.is_string(stbl.schema.field("issue_id").type)
    assert stbl.num_rows == 2
    s3_dest.close()

    # M3: Snowflake _get_ci matches _extract_pk_ci when mixed-case key precedes uppercase col
    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf.conn = MagicMock()
    sf_cur = MagicMock()
    sf.conn.cursor.return_value = sf_cur
    row = {"Issue_Id": "mixed", "ISSUE_ID": "upper"}
    assert _extract_pk_ci(row, "issue_id") == "mixed"
    sf._merge_table("issues", "issue_id", [("ISSUE_ID", "VARCHAR")], [row])
    assert sf_cur.executemany.call_args[0][1] == [("mixed",)]

    # M4: parse_jira_timestamp clamps year 1 / 9999 offset OverflowError
    assert parse_jira_timestamp("0001-01-01T00:00:00+05:00") == datetime(1, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    assert parse_jira_timestamp("9999-12-31T23:59:59-05:00") == datetime.max.replace(tzinfo=timezone.utc)

    # L5: Postgres _upsert_rows(..., col_types=None) keeps non-finite PK as string
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "jirapipe"
    pg._conn = MagicMock()
    pg_cur = MagicMock()
    pg._conn.cursor.return_value.__enter__.return_value = pg_cur
    pg._upsert_rows("issues", "issue_id", ["issue_id"], [{"issue_id": float("nan")}], col_types=None)
    assert pg_cur.executemany.call_args[0][1] == [("nan",)]
