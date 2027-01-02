"""Regression tests for JiraPipe v1.2.20 (Pass-20 audit fixes)."""

from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock

import pyarrow as pa
import pyarrow.parquet as pq
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jirapipe import __version__
from jirapipe.cli import _redact_secrets, _redact_uri_passwords
from jirapipe.destinations.bigquery import BigQueryDestination
from jirapipe.destinations.parquet import ParquetDestination, merge_arrow_tables
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import SnowflakeDestination
from jirapipe.jira_client import _parse_env_proxies
from jirapipe.license import LicenseError, verify_license_key
from jirapipe.transform import (
    _hash_pii,
    _redact_nested_pii,
    _redact_url_account_id,
    extract_adf_text,
    parse_jira_timestamp,
    transform_issue_batch,
)


def _sign_test_license(payload: dict[str, object]) -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.urlsafe_b64encode(priv.public_key().public_bytes_raw()).rstrip(b"=").decode("ascii")
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body_b64 = base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")
    sig_b64 = base64.urlsafe_b64encode(priv.sign(body_b64.encode("ascii"))).rstrip(b"=").decode("ascii")
    return f"JP1.{body_b64}.{sig_b64}", pub_b64


def test_version_at_least_1220() -> None:
    parts = tuple(int(p) for p in __version__.split("."))
    assert parts >= (1, 2, 20)


def test_core20_h1_u0130_wiki_no_index_shift_and_linear_scaling() -> None:
    salt = "salt"
    expected_alice = _hash_pii("alice", salt)
    assert _redact_url_account_id("\u0130 [~accountid:alice]", salt) == f"\u0130 [~accountid:{expected_alice}]"

    nested = _redact_url_account_id("\u0130" * 5 + "[~accountid:alice [~accountid:bob]", salt)
    assert "alice" not in nested and "bob" not in nested

    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    prefix = "\u0130" * 15
    batch = transform_issue_batch(
        issues_with_details=[
            {
                "issue": {
                    "id": "1",
                    "key": "P-1",
                    "fields": {
                        "summary": f"{prefix}[~accountid:alice-secret]",
                        "description": {
                            "type": "doc",
                            "content": [{"type": "text", "text": f"{prefix}[~accountid:bob-secret]"}],
                        },
                    },
                    "changelog": {
                        "histories": [
                            {
                                "id": "h1",
                                "created": "2027-01-01T00:00:00Z",
                                "items": [{"field": "notes", "toString": f"{prefix}[~accountid:carol-secret]"}],
                            }
                        ]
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
    assert "alice-secret" not in batch.issues[0]["summary"]
    assert "bob-secret" not in (batch.issues[0]["description_text"] or "")

    timings: list[float] = []
    for n in (1000, 2000, 4000, 8000):
        s = ("\u0130" * n) + ("[~~]" * 0) + ("[a]" * 0) + ("[~accountid:foo " * (n // 2)) + "]"
        t0 = time.perf_counter()
        _redact_url_account_id(s, salt)
        timings.append(time.perf_counter() - t0)
    assert timings[-1] < 0.3, timings


def test_core20_m2_license_overflow_and_now_clamp() -> None:
    for bad_exp in ("9999-12-31T23:59:59-05:00", "0001-01-01T00:00:00+05:00"):
        key, pub = _sign_test_license({"v": "1", "tier": "team", "org": "Acme", "expires_at": bad_exp})
        with pytest.raises(LicenseError):
            verify_license_key(key, public_key_b64=pub)

    valid_key, pub = _sign_test_license(
        {"v": "1", "tier": "team", "org": "Acme", "expires_at": "2099-01-01T00:00:00z"}
    )
    extreme_now = datetime(9999, 12, 31, 23, 59, tzinfo=timezone(timedelta(hours=-5)))
    with pytest.raises(LicenseError, match="expired"):
        verify_license_key(valid_key, public_key_b64=pub, now=extreme_now)


def test_core20_l3_l5_l6_l7_l8(monkeypatch: pytest.MonkeyPatch) -> None:
    # L3: scalar non-string summary sanitization
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    for raw_sum in (10**5000, float("nan"), float("inf"), Decimal("NaN")):
        batch = transform_issue_batch(
            issues_with_details=[
                {"issue": {"id": "1", "key": "P-1", "fields": {"summary": raw_sum}}, "changelogs": [], "comments": [], "worklogs": []}
            ],
            fields_meta=[],
            synced_at=now,
        )
        assert batch.issues[0]["summary"] is None

    # L5: NUL-tainted typ\x00e does not overwrite mention detection
    red_m = _redact_nested_pii({"type": "mention", "attrs": {"text": "Alice"}, "typ\x00e": "text"}, "salt")
    assert "Alice" not in json.dumps(red_m)

    # L6: ADF status/emoji non-string attrs redact PII
    adf = extract_adf_text(
        {"type": "doc", "content": [{"type": "status", "attrs": {"text": {"email": "alice@example.com"}}}]},
        pii_salt="salt",
    )
    assert "alice@example.com" not in (adf or "")

    # L7: lowercase trailing 'z'
    assert parse_jira_timestamp("2025-01-01T00:00:00z") == datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    # L8: NBSP-only HTTPS_PROXY raises ValueError
    monkeypatch.setenv("HTTPS_PROXY", "\u00a0")
    with pytest.raises(ValueError):
        _parse_env_proxies()
    monkeypatch.delenv("HTTPS_PROXY", raising=False)


def test_dest20_m1_l2_l3_l4(tmp_path: Path) -> None:
    # M1: Decimal scientific / signed zero widen to string on batch 1 across roundtrip
    for d1, d2 in (
        (Decimal("1E+2"), Decimal("100")),
        (Decimal("-0"), Decimal("0")),
        (Decimal("-0.0"), Decimal("0.0")),
    ):
        pq_dest = ParquetDestination(str(tmp_path / f"pq_{abs(hash(str(d1)))}"), deferred_compaction=True)
        b1 = MagicMock()
        b1.issues = [{"issue_id": d1, "project_key": "A", "summary": "first"}]
        for t in ("issue_changelog_items", "issue_comments", "issue_worklogs", "jsm_sla_cycles", "issue_sprints", "issue_field_history"):
            setattr(b1, t, [])
        pq_dest.write_batch(b1)
        pq_dest.finalize()
        t1 = pq.read_table(Path(pq_dest.output_dir) / "issues" / "part-00000.parquet")
        assert pa.types.is_string(t1.schema.field("issue_id").type), (d1, d2)
        merged = merge_arrow_tables(t1, [{"issue_id": d2, "project_key": "A", "summary": "second"}], "issue_id")
        assert merged.num_rows == 2

    # L2: Postgres col_types=None stringifies bytes/dict PKs
    pg = PostgresDestination.__new__(PostgresDestination)
    pg.schema = "jirapipe"
    pg._conn = MagicMock()
    pg_cur = MagicMock()
    pg._conn.cursor.return_value.__enter__.return_value = pg_cur
    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "summary"],
        [{"issue_id": b"\x00abc", "summary": "b"}, {"issue_id": {"k": 1}, "summary": "d"}],
        col_types=None,
    )
    assert pg_cur.executemany.call_args[0][1] == [("base64:AGFiYw==", "b"), ('{"k":1}', "d")]

    # L3: PK-only non_pk == [] generates valid SQL across pg / bq / sf
    pg._upsert_rows("issues", "issue_id", ["issue_id"], [{"issue_id": "1"}], col_types={"issue_id": "TEXT"})
    pg_sql = pg_cur.executemany.call_args[0][0].as_string(None)
    assert "DO NOTHING" in pg_sql

    bq = BigQueryDestination.__new__(BigQueryDestination)
    bq.project_id = "p"
    bq.dataset_id = "d"
    bq.load_chunk_size = 100
    bq.client = MagicMock()
    bq._load_json = MagicMock()
    bq._query = MagicMock()
    from google.cloud import bigquery

    bq._merge_rows("issues", "issue_id", [bigquery.SchemaField("issue_id", "STRING")], [{"issue_id": "1"}])
    bq_sql = bq._query.call_args[0][0]
    assert "WHEN MATCHED" not in bq_sql

    sf = SnowflakeDestination.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf.conn = MagicMock()
    sf_cur = MagicMock()
    sf.conn.cursor.return_value = sf_cur
    sf._merge_table("issues", "issue_id", [("issue_id", "VARCHAR")], [{"issue_id": "1"}])
    sf_sql = [c[0][0] for c in sf_cur.execute.call_args_list if "MERGE INTO" in c[0][0]][0]
    assert "WHEN MATCHED" not in sf_sql

    # L4: S3 endpoint_url rejects trailing CRLF before .strip()
    with pytest.raises(ValueError):
        S3ParquetDestination("s3://valid-bucket/p", endpoint_url="http://example.com\r\n")


def test_cli20_m1_m2_m3_l1_l2_l3() -> None:
    # M1: bare '&' + newline in YAML block & flow parsers
    for sample in (
        'password: &\n  "s3cr3t"\n',
        "password: &\n  s3cr3t\n",
        "password: &\n  |\n    s3cr3t\n",
        "{password: &\n  s3cr3t}",
        '{password: &\n# c\n  "s3cr3t"}',
        "{password: &\n  |\n    s3cr3t\n}",
    ):
        red = _redact_secrets(sample)
        assert "s3cr3t" not in red, (sample, red)
    assert "keep_this_public" in _redact_secrets("password: &\n  other_key: keep_this_public")

    # M2 & L3: balanced quotes in Digest/AWS4, escaped \n\t, JSON-escaped quotes, triple-escaped \\\n
    for keep in (
        'Authorization: Digest" "foo=bar',
        "Authorization: Digest' 'foo=bar",
        'Authorization: AWS4-HMAC-SHA256" "foo=bar',
    ):
        assert _redact_secrets(keep) == keep, keep

    for secret_sample in (
        'Authorization: Digest\\" \\"username\\"=\\"s3cr3t\\""',
        'Authorization: Digest\\n\\tusername="s3cr3t"',
        "Authorization: Digest\\r\\n\\tCredential=AKIA12345/20270101",
        "Authorization: Digest\\\\\\nusername=s3cr3t",
    ):
        red = _redact_secrets(secret_sample)
        assert "s3cr3t" not in red and "AKIA12345" not in red, (secret_sample, red)

    # M3: quoted comma & space lookaheads preserve trailing email= / mailto:
    assert _redact_secrets('"https://user:pw",  email = alice@example.com"') == (
        '"https://user:pw",  email = alice@example.com"'
    )
    assert _redact_secrets('"https://user:my secret", email=alice@example.com"') == (
        '"https://user:my secret", email=alice@example.com"'
    )
    assert _redact_secrets('"https://user:my secret", mailto:alice@example.com"') == (
        '"https://user:my secret", mailto:alice@example.com"'
    )

    # L1: non-credential host:port/path?x=1@y preserved; credential user.name:1234/pw@host redacted
    keep_url = "https://docs.example.com:8443/path?x=1@y"
    assert _redact_uri_passwords(keep_url) == keep_url
    assert "pw" not in _redact_uri_passwords("https://user.name:1234/pw@db.example.com/app")

    # L2 & L3: ISO T log-line compound keys and extra compound keys
    for sample, secret in (
        ("2027-01-01T00:00:00Z INFO refresh_token: rt1\n", "rt1"),
        ("2027-01-01T00:00:00Z INFO api_key: ak1\n", "ak1"),
        ("db_password=s3cr3t", "s3cr3t"),
        ('{"api_secret": "s3cr3t"}', "s3cr3t"),
        ('{"oauth_token": "s3cr3t"}', "s3cr3t"),
        ('{"auth_token": "s3cr3t"}', "s3cr3t"),
    ):
        assert secret not in _redact_secrets(sample), sample
    assert _redact_secrets("missing api_key: check env") == "missing api_key: check env"
