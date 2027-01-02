"""Regression tests for Pass-14 audit findings shipped in JiraPipe v1.2.14."""

from __future__ import annotations

import ipaddress
import json
import time
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from google.cloud import bigquery

from jirapipe import __version__
from jirapipe.audit import run_audit
from jirapipe.cli import _redact_secrets
from jirapipe.destinations.bigquery import (
    BigQueryDestination,
    _serialize_bq_numeric,
    _serialize_bq_row,
)
from jirapipe.destinations.parquet import ParquetDestination, _extract_pk_ci
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_number
from jirapipe.jira_client import (
    JiraApiError,
    _check_global_ip,
    _proxy_url_for_target,
    _validate_issue_ref,
    _validate_site_url,
)
from jirapipe.license import _extract_host
from jirapipe.pipeline import _extract_site_host, run_sync
from jirapipe.transform import (
    _normalize_customfield_raw,
    _redact_nested_pii,
    _safe_json_dumps,
    select_promoted_custom_fields,
    transform_issue_batch,
)


def test_version_is_at_least_1_2_14() -> None:
    assert tuple(int(p) for p in __version__.split(".")) >= (1, 2, 14)
    repo_root = Path(__file__).resolve().parent.parent
    pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in pyproject


def test_cli_14_m1_standalone_yaml_bang_tag_and_scaling() -> None:
    for raw, secret in [
        ("password: ! |\n  SECRET_LINE\nnext: ok", "SECRET_LINE"),
        ("password: ! >\n  SECRET_LINE\nnext: ok", "SECRET_LINE"),
        ("password: !\n  SECRET_LINE\nnext: ok", "SECRET_LINE"),
        ("{password: !\n  SECRET_VAL, user: alice}", "SECRET_VAL"),
    ]:
        red = _redact_secrets(raw)
        assert secret not in red, f"Leaked {secret!r} from {raw!r}: {red!r}"

    times: list[float] = []
    for n in (5000, 10000, 20000, 40000):
        payload = "password: " + ("! " * (n // 2)) + "x"
        t0 = time.perf_counter()
        _redact_secrets(payload)
        times.append(time.perf_counter() - t0)
    assert times[-1] < 0.25, f"Slow standalone ! tag probe: {times}"
    if times[-1] > 0.005:
        assert (times[-1] / max(times[-2], 1e-6)) < 3.5, f"Superlinear ! tag scaling: {times}"


def test_cli_14_l1_l2_l3_digest_and_yaml_sq_boundaries() -> None:
    # CLI-14-L1: 0-backslash quoted Digest / AWS4
    assert "SECRET_VAL" not in _redact_secrets('Authorization: Digest"response=SECRET_VAL"')
    assert "SECRET_VAL" not in _redact_secrets("Authorization: Digest'response=SECRET_VAL'")
    assert "SECRET_VAL" not in _redact_secrets('Authorization: AWS4-HMAC-SHA256"Credential=SECRET_VAL"')

    # CLI-14-L3: no spurious *** on empty Digest before blank line
    assert _redact_secrets("Authorization: Digest \n\n  X-Next: safe") == "Authorization: Digest \n\n  X-Next: safe"

    # CLI-14-L2: _is_yaml_sq_bs_close boundaries
    assert "user: alice}" in _redact_secrets("{password: 'sec\\'     , user: alice}")
    long_key = "k" * 65
    assert f"{long_key}: alice}}" in _redact_secrets(f"{{password: 'sec\\', {long_key}: alice}}")
    assert "user: alice}" in _redact_secrets("{password: 'sec\\' # comment\n  user: alice}")
    assert "user: alice}" in _redact_secrets("{password: ['sec\\', 'next'], user: alice}")
    # Unquoted bare colon without whitespace (a:1) must NOT close early
    red_bare = _redact_secrets("{password: 'sec\\', a:1', user: alice}")
    assert "a:1" not in red_bare
    assert "user: alice}" in red_bare


def test_p14_m1_m2_m3_scalar_bytes_and_labels_json() -> None:
    # P14-M1: scalar bytes PII in _redact_nested_pii
    cases = [
        ({"email": b"alice@corp.com"}, "alice@corp.com"),
        ({"type": "mention", "attrs": {"text": b"Alice Secret"}}, "Alice Secret"),
        ({"type": "mention", "attrs": {"id": b"5b10ac8d82e05b22cc7d4ef5", "text": "ok"}}, "5b10ac8d82e05b22cc7d4ef5"),
        ({"self": b"https://demo.atlassian.net/u?accountId=secret-999"}, "secret-999"),
        ({"avatarUrls": {"48x48": b"https://demo.atlassian.net/u?accountId=avatar-999"}}, "avatar-999"),
        (b"https://demo.atlassian.net/u?accountId=top-bytes-secret", "top-bytes-secret"),
    ]
    for obj, secret in cases:
        out = _safe_json_dumps(_redact_nested_pii(obj, "salt"))
        assert secret not in out, f"Leaked {secret!r} from {obj!r}: {out!r}"

    # P14-M3: scalar bytes in _normalize_customfield_raw
    assert "alice@corp.com" not in str(_normalize_customfield_raw(b"alice@corp.com", pii_salt="s", is_user_field=True))
    assert "cf-bytes" not in str(_normalize_customfield_raw(b"https://a.net?accountId=cf-bytes", pii_salt="s"))

    # P14-M2: labels_json non-list and bytes/dict list elements
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    for labels_val, secret in [
        ([b"https://demo.atlassian.net/u?accountId=lbl-bytes-123", {"u": "https://demo.atlassian.net/u?accountId=lbl-dict-456"}], "lbl-bytes-123"),
        ([{"u": "https://demo.atlassian.net/u?accountId=lbl-dict-456"}], "lbl-dict-456"),
        ("https://demo.atlassian.net/u?accountId=lbl-nonlist-999", "lbl-nonlist-999"),
    ]:
        batch = transform_issue_batch(
            [
                {
                    "issue": {
                        "id": "1",
                        "key": "ENG-1",
                        "fields": {
                            "labels": labels_val,
                            "project": {"key": "ENG", "name": "Eng"},
                            "issuetype": {"name": "Task"},
                            "status": {"name": "Open"},
                            "created": "2027-01-01T00:00:00.000+0000",
                            "updated": "2027-01-01T00:00:00.000+0000",
                        },
                    },
                    "histories": [],
                    "worklogs": [],
                    "slas": [],
                }
            ],
            fields_meta=[],
            hash_user_pii=True,
            pii_salt="salt",
            synced_at=now,
        )
        assert secret not in batch.issues[0]["labels_json"]


def test_p14_m4_ipv6_extract_site_host_and_multisite_guard() -> None:
    assert _extract_site_host("https://[2001:4860:4860::8888]::ALL") == "2001:4860:4860::8888"
    assert _extract_site_host("https://[2001:4860:4860::8888]") == "2001:4860:4860::8888"

    client = MagicMock()
    client.cloud_id = None
    client.site_url = "https://[2001:4860:4860::8888]"
    dest = MagicMock()
    dest.list_source_keys.return_value = ["https://demo.atlassian.net::ALL"]
    ent = MagicMock()
    with pytest.raises(ValueError, match="already contains state"):
        run_sync(client, dest, ent, projects=["ENG"])


def test_p14_l1_to_l10_core_proxy_license_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    # P14-L1: >4300-digit customfield ID sorting
    huge_fid = "customfield_" + ("9" * 5000)
    promoted = select_promoted_custom_fields([{"id": "customfield_1"}, {"id": huge_fid}], 1)
    assert promoted == {"customfield_1"}

    # P14-L2: wiki-markup mention, percent-encoded key/delim, nested child_user_ctx
    red_wiki = _redact_nested_pii("Hi [~accountid:5b10ac8d82e05b22cc7d4ef5]", "salt")
    assert "5b10ac8d82e05b22cc7d4ef5" not in red_wiki
    assert "sec" not in _redact_nested_pii("https://a.atlassian.net/u?account%49d=sec", "salt")
    assert "double_sec" not in _redact_nested_pii("https://a.atlassian.net/u?accountId%253Ddouble_sec%2526other=1", "salt")
    red_nested = _redact_nested_pii({"owner": {"profile": {"name": "Alice Secret", "key": "alice"}}}, "salt")
    assert "Alice Secret" not in json.dumps(red_nested)
    assert '"alice"' not in json.dumps(red_nested)

    # P14-L3: uncaught urlparse in _proxy_url_for_target
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp:8080")
    assert _proxy_url_for_target("https://[invalid") is None
    monkeypatch.delenv("HTTPS_PROXY", raising=False)

    # P14-L4: \x85 rejected before .strip()
    with pytest.raises(ValueError):
        _validate_site_url("https://a.com\x85")
    assert _extract_host("https://a.com\x85") == ""
    with pytest.raises(JiraApiError):
        _validate_issue_ref("ENG-1\x85")

    # P14-L5 & L7: huge int in _validate_issue_ref and run_audit
    huge = 10**5000
    assert _validate_issue_ref(huge)
    client = MagicMock()
    client.cloud_id = None
    client.site_url = "https://demo.atlassian.net"
    client.get_fields.return_value = [{"id": huge}]
    client.get_active_user_count_estimate.return_value = 1
    client.iter_issues_jql.return_value = iter([{"id": huge, "key": "ENG-1", "fields": {}}])
    client.get_full_changelog.return_value = [{"id": huge, "created": "2027-01-01T00:00:00Z", "items": []}]
    assert run_audit(client, projects=["ENG"]).active_issues_30d == 1

    # P14-L8: trailing '..', ':0443', >253-char hostname rejected in both Python modules
    long_host = f"https://{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 63}.com"
    assert len(long_host) - len("https://") > 253
    for bad_url in ("https://acme.atlassian.net..", "https://acme.atlassian.net:0443", long_host):
        with pytest.raises(ValueError):
            _validate_site_url(bad_url)
        assert _extract_host(bad_url) == ""

    # P14-L10: deprecated RFC 7526 6to4 relay 192.88.99.1 blocked
    with pytest.raises(ValueError):
        _check_global_ip(ipaddress.ip_address("192.88.99.1"), "192.88.99.1")


def test_p14_dest_m1_m2_m3_l1_l2(tmp_path: Path) -> None:
    huge = 10**5000

    # P14-DEST-M1 & DEST-16-L2: dirty-only since\x00_days rejected; clean since_days wins when paired
    pq_dest = ParquetDestination(str(tmp_path / "pq"))
    with pytest.raises(ValueError, match="since_days"):
        pq_dest.save_watermark(
            "src",
            datetime(2027, 1, 1, tzinfo=timezone.utc),
            1,
            metadata={"since\x00_days": "evil"},
        )
    pq_dest.save_watermark(
        "src",
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        1,
        metadata={"since_days": 7, "since\x00_days": "evil"},
    )
    assert pq_dest.get_state_metadata("src")["since_days"] == 7

    s3_dest = S3ParquetDestination("s3://my-bucket/pfx", endpoint_url="https://example.com")
    s3_dest.fs = MagicMock()
    s3_dest._load_state = lambda: {}
    with pytest.raises(ValueError, match="since_days"):
        s3_dest.save_watermark(
            "src",
            datetime(2027, 1, 1, tzinfo=timezone.utc),
            1,
            metadata={"since\x00_days": "evil"},
        )
    saved_payload: list[bytes] = []

    class _FakeOutStream:
        def __enter__(self) -> "_FakeOutStream":
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def write(self, data: bytes) -> int:
            saved_payload.append(data)
            return len(data)

    s3_dest.fs.open_output_stream.return_value = _FakeOutStream()
    s3_dest.save_watermark(
        "src",
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        1,
        metadata={"since_days": 7, "since\x00_days": "evil"},
    )
    assert json.loads(saved_payload[0].decode("utf-8"))["src"]["since_days"] == 7

    # P14-DEST-M2 & L1: remaining str() sites handle huge ints and tuple-wrapped huge ints
    assert _extract_pk_ci({huge: "x", "ISSUE_ID": "1"}, "issue_id") == "1"
    assert _serialize_bq_row({huge: "x", "issue_id": "1"}, [bigquery.SchemaField("issue_id", "STRING")]) == {"issue_id": "1"}
    assert _serialize_bq_numeric((huge,), "NUMERIC") is None
    assert _serialize_sf_number((huge,), 10, 2) is None

    # P14-DEST-L2: BigQuery FLOAT64 rejects underscore numeric strings
    assert _serialize_bq_row({"f": "1_000.5"}, [bigquery.SchemaField("f", "FLOAT64")]) == {"f": None}

    # P14-DEST-M2: pg / bq / sf get_watermark & get_state_metadata accept huge int source_key
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "jirapipe"
    pg._conn = MagicMock()
    cur = MagicMock()
    cur.fetchone.return_value = None
    pg._conn.cursor.return_value.__enter__.return_value = cur
    assert pg.get_watermark(huge) is None  # type: ignore[arg-type]
    assert pg.get_state_metadata(huge) is None  # type: ignore[arg-type]

    bq = BigQueryDestination.__new__(BigQueryDestination)
    bq.project_id = "proj"
    bq.dataset_id = "ds"
    bq._query = lambda *a, **k: MagicMock(result=lambda: [])
    assert bq.get_watermark(huge) is None  # type: ignore[arg-type]
    assert bq.get_state_metadata(huge) is None  # type: ignore[arg-type]

    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf.conn = MagicMock()
    sf_cur = MagicMock()
    sf_cur.fetchone.return_value = None
    sf.conn.cursor.return_value = sf_cur
    assert sf.get_watermark(huge) is None  # type: ignore[arg-type]
    assert sf.get_state_metadata(huge) is None  # type: ignore[arg-type]

    # P14-DEST-M3: Postgres _upsert_rows guards non-string scalars
    captured: list[tuple] = []
    cur.executemany = lambda stmt, vals: captured.extend(vals)
    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "c_real", "c_dbl", "c_dbl_d", "c_num_i", "c_num_f", "c_bool", "c_date", "c_ts"],
        [
            {
                "issue_id": "1",
                "c_real": 1e100,
                "c_dbl": 10**400,
                "c_dbl_d": Decimal("1e400"),
                "c_num_i": 10**131072,
                "c_num_f": 1.5,
                "c_bool": 1.5,
                "c_date": 123,
                "c_ts": 123,
            }
        ],
        col_types={
            "issue_id": "TEXT",
            "c_real": "REAL",
            "c_dbl": "DOUBLE PRECISION",
            "c_dbl_d": "DOUBLE PRECISION",
            "c_num_i": "NUMERIC",
            "c_num_f": "NUMERIC",
            "c_bool": "BOOLEAN",
            "c_date": "DATE",
            "c_ts": "TIMESTAMPTZ",
        },
    )
    assert captured[0] == ("1", None, None, None, None, Decimal("1.5"), None, None, None)
