"""Regression tests for Pass-15 audit findings shipped in JiraPipe v1.2.15."""

from __future__ import annotations

import json
import time
from datetime import date, datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from google.cloud import bigquery

from jirapipe import __version__
from jirapipe.cli import _redact_secrets
from jirapipe.destinations.bigquery import _serialize_bq_row
from jirapipe.destinations.parquet import ParquetDestination
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import SnowflakeDestination
from jirapipe.jira_client import JiraClient, _validate_site_url
from jirapipe.license import (
    DEFAULT_PUBLIC_KEY_B64,
    LicenseError,
    _b64_decode_pubkey,
    _extract_host,
)
from jirapipe.pipeline import _extract_site_host, run_sync
from jirapipe.transform import (
    _classify_custom_fields,
    _normalize_customfield_raw,
    _redact_nested_pii,
    extract_custom_fields_catalog,
    normalize_customfield_value,
    transform_issue_batch,
)


def test_version_is_at_least_1_2_15() -> None:
    assert tuple(int(p) for p in __version__.split(".")) >= (1, 2, 15)
    repo_root = Path(__file__).resolve().parent.parent
    pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in pyproject


def test_cli_15_m1_unspaced_tag_anchor_before_collection() -> None:
    cases = [
        ("{password: !{a: SECRET, b: SECRET2}, user: alice}", "SECRET2"),
        ('{password: !{a: "1,2", b: SECRET}, user: alice}', "SECRET"),
        ("{password: ![SECRET1, SECRET2], user: alice}", "SECRET2"),
        ("{password: !tag{a: SECRET, b: SECRET2}, user: alice}", "SECRET2"),
        ("{password: !tag[SECRET1, SECRET2], user: alice}", "SECRET2"),
        ("{password: &a{a: SECRET, b: SECRET2}, user: alice}", "SECRET2"),
        ("{password: &a[SECRET1, SECRET2], user: alice}", "SECRET2"),
    ]
    for raw, leaked in cases:
        red = _redact_secrets(raw)
        assert leaked not in red, f"Leaked {leaked!r} from {raw!r}: {red!r}"
        assert "user: alice}" in red, f"Lost sibling key for {raw!r}: {red!r}"

    t0 = time.perf_counter()
    assert "SECRET" not in _redact_secrets("{password: " + ("! " * 10000) + "SECRET, user: alice}")
    assert time.perf_counter() - t0 < 0.25


def test_cli_15_m2_quoted_digest_and_aws4_scheme() -> None:
    for raw, secret in [
        ('Authorization: "Digest""SECRET"', "SECRET"),
        ("Authorization: 'Digest''SECRET'", "SECRET"),
        ('Authorization: "AWS4-HMAC-SHA256""Credential=SECRET"', "SECRET"),
        ('Authorization: "Digest"x=1, response="SECRET"', "SECRET"),
        ('Authorization: "Digest"username="a", response="SECRET"', "SECRET"),
    ]:
        red = _redact_secrets(raw)
        assert secret not in red, f"Leaked {secret!r} from {raw!r}: {red!r}"


def test_cli_15_l1_yaml_sq_bs_close_in_mapping_vs_seq() -> None:
    from jirapipe.cli import _is_yaml_sq_bs_close

    # Unbalanced 3-quote case: verify mapping context does NOT treat non-key quoted string as a closing delimiter
    s_unbal = "{password: 'sec\\', 'NEXT_SECRET', user: alice}"
    assert _is_yaml_sq_bs_close(s_unbal, s_unbal.index("\\"), len(s_unbal), in_seq=False) is False

    # Unbalanced 1-quote case: redacts safely to EOL (zero leak)
    red_dq = _redact_secrets('{password: \'sec\\\', "NEXT_SECRET", user: alice}')
    assert "NEXT_SECRET" not in red_dq

    # Balanced mapping value with bare quoted key:redacts value AND keeps trailing key
    red_k = _redact_secrets('{password: \'sec\\\', "k":1\', user: alice}')
    assert '"k":1' not in red_k
    assert "user: alice}" in red_k

    assert "user: alice}" in _redact_secrets("{password: ['sec\\', 'next'], user: alice}")
    assert "'user': 'alice'}" in _redact_secrets("{password: 'sec\\', 'user': 'alice'}")


def test_p15_m1_m2_m3_core_pii_and_ipv6() -> None:
    # P15-M1: _has_user_self_url handles bytes/bytearray self URLs
    red_obj = _redact_nested_pii(
        {"self": b"https://demo.atlassian.net/rest/api/3/user?accountId=secret-1", "name": "Alice Secret", "key": "alice_key"},
        "salt",
    )
    assert "secret-1" not in json.dumps(red_obj)
    assert "Alice Secret" not in json.dumps(red_obj)
    assert "alice_key" not in json.dumps(red_obj)
    norm_val = _normalize_customfield_raw(
        {"self": b"https://demo.atlassian.net/rest/api/3/user?accountId=secret-2", "value": "Alice Secret"},
        pii_salt="salt",
    )
    assert "Alice Secret" not in str(norm_val)

    # P15-M2: uppercase scheme IPv6 in _extract_site_host
    assert _extract_site_host("HTTPS://[2001:4860:4860::8888]::ALL") == "2001:4860:4860::8888"
    assert _extract_site_host("HTTP://[::1]::ALL") == "::1"

    # P15-M3: user context preserved in _normalize_customfield_raw fallback and mention.attrs
    norm_prof = normalize_customfield_value(
        {"profile": {"name": "Alice Secret", "key": "alice"}},
        pii_salt="s",
        is_user_field=True,
    )
    assert "Alice Secret" not in norm_prof
    assert '"alice"' not in norm_prof

    red_mention = _redact_nested_pii(
        {"owner": {"type": "mention", "attrs": {"id": "1", "meta": {"name": "Alice Secret", "key": "alice_key"}}}},
        "salt",
    )
    assert "Alice Secret" not in json.dumps(red_mention)
    assert "alice_key" not in json.dumps(red_mention)


def test_p15_l1_to_l9_encoding_host_worklog_and_pubkey() -> None:
    huge = 10**5000
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)

    # P15-L1: huge int str() safety
    assert _classify_custom_fields([{"id": huge, "name": huge, "schema": {"type": huge, "items": huge, "custom": huge}}])
    assert extract_custom_fields_catalog([{"id": "customfield_1", "name": huge, "schema": {"type": huge, "custom": huge}}], now)
    batch = transform_issue_batch(
        [
            {
                "issue": {
                    "id": huge,
                    "key": huge,
                    "fields": {
                        "project": {"key": huge},
                        "status": {"id": huge, "name": "Open"},
                        "priority": {"id": huge, "name": "High"},
                        "issuetype": {"id": huge, "name": "Task"},
                        "created": "2027-01-01T00:00:00Z",
                        "updated": "2027-01-01T00:00:00Z",
                    },
                },
                "histories": [],
                "worklogs": [
                    {"id": "1", "timeSpentSeconds": 60, "started": "2027-01-01T00:00:00Z"},
                    {"id": "01", "timeSpentSeconds": 60, "started": "2027-01-01T00:00:00Z"},
                ],
                "slas": [],
            }
        ],
        fields_meta=[],
        synced_at=now,
    )
    # P15-L7: numeric worklog IDs "1" and "01" deduplicate to 1 row
    assert len(batch.worklogs) == 1

    # P15-L1 in JiraClient
    client = JiraClient.__new__(JiraClient)
    client.site_url = "https://demo.atlassian.net"
    client.cloud_id = None
    resp_sla = MagicMock(status_code=200)
    resp_sla.json.return_value = {"values": [{"id": huge, "name": "SLA"}], "isLastPage": True}
    client._request = MagicMock(return_value=resp_sla)
    assert len(client.get_jsm_slas("ENG-1")) == 1

    # P15-L2: run_sync skips non-dict issue entries
    sync_client = MagicMock()
    sync_client.cloud_id = None
    sync_client.site_url = "https://demo.atlassian.net"
    sync_client.get_fields.return_value = []
    sync_client.get_myself_timezone.return_value = "UTC"
    sync_client.iter_issues_jql.return_value = iter(["not-a-dict"])
    dest = MagicMock()
    dest.list_source_keys.return_value = []
    dest.get_state_metadata.return_value = None
    dest.get_watermark.return_value = None
    ent = MagicMock(tier="team", max_issues=1000, audit=True)
    res = run_sync(sync_client, dest, ent, projects=["ENG"])
    assert res.issues_fetched == 0

    # P15-L3: percent-encoding, spaced wiki mention, and base64-wrapped bytes
    for raw, secret in [
        ("https://a.net/u?account%69%64=sec3", "sec3"),
        ("https://a.net/u?%61ccountId=sec4", "sec4"),
        ("https://a.net/u?accountId%25253Dsec5", "sec5"),
        ("[~accountid: sec9]", "sec9"),
        (b"\x00https://a.net/u?accountId=sec11", "sec11"),
        (b"\xffhttps://a.net/u?accountId=sec12", "sec12"),
    ]:
        red = _redact_nested_pii(raw, "salt")
        assert secret not in str(red) and "base64:" not in str(red), f"Leaked {secret!r}: {red!r}"

    # P15-L4 & L5: mixed trailing dot "\u3002.", invisible Unicode, empty port ':'
    for bad in (
        "https://acme.atlassian.net\u3002.",
        "https://acme.atlassian.net\u200b",
        "https://acme.atlassian.net\u2028",
        "https://acme.atlassian.net:",
    ):
        with pytest.raises(ValueError):
            _validate_site_url(bad)
        assert _extract_host(bad) == ""

    # P15-L6: canonical IPv6 returned by _validate_site_url
    assert _validate_site_url("https://[2001:4860:4860:0:0:0:0:8888]") == "https://[2001:4860:4860::8888]"

    # P15-L9: strict base64 validation in _b64_decode_pubkey
    with pytest.raises(LicenseError):
        _b64_decode_pubkey(DEFAULT_PUBLIC_KEY_B64 + "!!!")


def test_dest_15_m1_m2_l1_l2_l3(tmp_path: Path) -> None:
    # DEST-15-M1: Snowflake _merge_table case-insensitive row lookup
    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf.conn = MagicMock()
    sf_cur = MagicMock()
    sf_vals: list[tuple] = []
    sf_cur.executemany = lambda sql, vals: sf_vals.extend(vals)
    sf.conn.cursor.return_value = sf_cur
    sf._merge_table(
        "issues",
        "issue_id",
        [("issue_id", "VARCHAR"), ("issue_key", "VARCHAR")],
        [
            {"ISSUE_ID": "123", "ISSUE_KEY": "ENG-1"},
            {"issue_id": None, "ISSUE_ID": "456", "issue_key": None, "ISSUE_KEY": "ENG-2"},
        ],
    )
    assert sf_vals == [("123", "ENG-1"), ("456", "ENG-2")]

    # DEST-15-M2: Postgres _upsert_rows guards int non-numerics and datetime on numeric/BOOLEAN
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "jirapipe"
    pg._conn = MagicMock()
    cur = MagicMock()
    pg_vals: list[tuple] = []
    cur.executemany = lambda stmt, vals: pg_vals.extend(vals)
    pg._conn.cursor.return_value.__enter__.return_value = cur
    dt = datetime(2027, 1, 1, tzinfo=timezone.utc)
    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "c_sm", "c_int", "c_big", "c_dt_int", "c_dt_dbl", "c_dt_num", "c_dt_bool"],
        [
            {
                "issue_id": "1",
                "c_sm": date(2027, 1, 1),
                "c_int": complex(1, 2),
                "c_big": object(),
                "c_dt_int": dt,
                "c_dt_dbl": dt,
                "c_dt_num": dt,
                "c_dt_bool": dt,
            }
        ],
        col_types={
            "issue_id": "TEXT",
            "c_sm": "SMALLINT",
            "c_int": "INTEGER",
            "c_big": "BIGINT",
            "c_dt_int": "SMALLINT",
            "c_dt_dbl": "DOUBLE PRECISION",
            "c_dt_num": "NUMERIC",
            "c_dt_bool": "BOOLEAN",
        },
    )
    assert pg_vals[0] == ("1", None, None, None, None, None, None, None)

    # DEST-15-L1: BigQuery _serialize_bq_row falls back past None/empty exact-case key
    assert _serialize_bq_row(
        {"issue_id": None, "ISSUE_ID": "123"},
        [bigquery.SchemaField("issue_id", "STRING")],
    ) == {"issue_id": "123"}
    assert _serialize_bq_row(
        {"issue_id": "", "ISSUE_ID": "123"},
        [bigquery.SchemaField("issue_id", "STRING")],
    ) == {"issue_id": "123"}

    # DEST-15-L2: Parquet & S3 INT64 bounds and no int since\x00_days overwrite
    pq_dest = ParquetDestination(str(tmp_path / "pq"))
    with pytest.raises(ValueError, match="INT64"):
        pq_dest.save_watermark("src", dt, 10**5000)
    pq_dest.save_watermark("src", dt, 1, metadata={"since_days": 7, "since\x00_days": 99})
    assert json.loads(pq_dest.state_path.read_text(encoding="utf-8"))["src"]["since_days"] == 7

    s3_dest = S3ParquetDestination("s3://my-bucket/pfx", endpoint_url="https://example.com")
    s3_dest.fs = MagicMock()
    s3_buf: list[bytes] = []

    class _Buf:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def write(self, data: bytes):
            s3_buf.append(data)

    s3_dest.fs.open_output_stream.return_value = _Buf()
    s3_dest._load_state = lambda: {}
    with pytest.raises(ValueError, match="INT64"):
        s3_dest.save_watermark("src", dt, 10**5000)
    s3_dest.save_watermark("src", dt, 1, metadata={"since_days": 7, "since\x00_days": 99})
    assert json.loads(b"".join(s3_buf).decode("utf-8"))["src"]["since_days"] == 7

    # DEST-15-L3: S3 endpoint_url rejects leading-zero port
    with pytest.raises(ValueError, match="leading-zero"):
        S3ParquetDestination("s3://my-bucket/pfx", endpoint_url="https://example.com:09000")
