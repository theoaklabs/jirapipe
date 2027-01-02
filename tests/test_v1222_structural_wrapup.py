"""Tests for JiraPipe v1.2.22 structural wrap-up fixes."""

from __future__ import annotations

import base64
import time
from decimal import Decimal
from unittest.mock import MagicMock
from urllib.parse import quote

import pyarrow as pa
import pyarrow.fs as pafs
import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from google.cloud import bigquery

from jirapipe.audit import run_audit
from jirapipe.cli import _redact_secrets, main
from jirapipe.destinations.bigquery import _serialize_bq_row
from jirapipe.destinations.parquet import merge_arrow_tables, rows_to_aligned_arrow_table
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_val
from jirapipe.jira_client import _validate_site_url
from jirapipe.license import LicenseError, _extract_host, verify_license_key
from jirapipe.pipeline import build_incremental_jql, run_sync
from jirapipe.transform import (
    _has_account_id_param,
    _redact_url_account_id,
    extract_adf_text,
    transform_issue_batch,
)


def _sign_license_key(payload: dict[str, object]) -> tuple[str, str]:
    import json

    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.urlsafe_b64encode(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).rstrip(b"=").decode("ascii")
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    p_b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    sig_b64 = base64.urlsafe_b64encode(priv.sign(p_b64.encode("ascii"))).rstrip(b"=").decode("ascii")
    return f"JP1.{p_b64}.{sig_b64}", pub_b64


def test_exact_runtime_secret_scrubbing_encoded_forms() -> None:
    secret = "s3cr3t/tok+val=99"
    pct = quote(secret, safe="")
    b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    msg = f"raw={secret} pct={pct} b64={b64}"
    red = _redact_secrets(msg, extra_secrets=[secret])
    assert secret not in red
    assert pct not in red
    assert b64 not in red
    assert red == "raw=*** pct=*** b64=***"


def test_cli22_h1_db_dsn_never_exempted() -> None:
    for dsn, leak in (
        ("postgres://user.name:1234/p/s@db.example.com", "1234/p/s"),
        ("postgres://localhost:1234/a/b@db.example.com", "1234/a/b"),
        ("postgres://user.name:1234?pw@db.example.com/mydb", "1234?pw"),
        ("postgres://user.name:1234#pw@db.example.com/mydb", "1234#pw"),
    ):
        red = _redact_secrets(dsn)
        assert leak not in red, (dsn, red)
        assert "***@" in red, (dsn, red)


def test_cli22_h2_yaml_block_bare_amp_before_anchor_or_tag() -> None:
    r1 = _redact_secrets("password: & &a\n  secret123\nuser: alice")
    assert "secret123" not in r1, r1
    assert "user: alice" in r1, r1

    r2 = _redact_secrets("password: & !str\n  secret123\nuser: alice")
    assert "secret123" not in r2, r2
    assert "user: alice" in r2, r2


def test_cli22_m2_yaml_flow_apostrophe_and_unclosed_quote() -> None:
    assert _redact_secrets("{password: > don't, user: alice}") == "{password: ***, user: alice}"
    assert _redact_secrets("{password: |'s secret, user: alice}") == "{password: ***, user: alice}"
    assert _redact_secrets('{password: >foo"bar, user: alice}') == "{password: ***, user: alice}"
    assert _redact_secrets("{password: | 's secret, user: alice}") == "{password: ***, user: alice}"


def test_cli22_l3_parquet_empty_output_dir_fails_fast() -> None:
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "sync",
            "--dest",
            "parquet",
            "--output-dir",
            "",
            "--site-url",
            "https://example.atlassian.net",
            "--email",
            "bot@example.com",
            "--api-token",
            "tok12345678",
        ],
    )
    assert res.exit_code != 0
    assert "--output-dir must be non-empty for --dest parquet." in res.output


def test_dest22_h1_snowflake_merge_table_linear_scaling() -> None:
    timings: list[float] = []
    for ncols in (100, 200, 400, 800):
        cols = [("issue_id", "VARCHAR")] + [(f"customfield_{10000 + i}", "VARCHAR") for i in range(ncols)]
        rows = [
            {"issue_id": str(r), **{f"customfield_{10000 + i}": None for i in range(ncols)}}
            for r in range(20)
        ]
        sf = object.__new__(SnowflakeDestination)
        sf.database = "DB"
        sf.schema = "PUBLIC"
        conn = MagicMock()
        cur = MagicMock()
        conn.cursor.return_value = cur
        sf.conn = conn

        t0 = time.perf_counter()
        sf._merge_table("issues", "issue_id", cols, rows)
        timings.append(time.perf_counter() - t0)
    # Linear ~8x for 8x columns (previously ~64x quadratic)
    assert timings[-1] < 0.5, timings
    assert timings[-1] < max(0.05, timings[0] * 18.0), timings


def test_dest22_m2_and_l2_strict_ascii_and_underflow_float_guards() -> None:
    # Snowflake
    assert _serialize_sf_val("1e-400", "DOUBLE") is None
    assert _serialize_sf_val(Decimal("1e-400"), "DOUBLE") is None
    assert _serialize_sf_val("1e-324", "DOUBLE") is None
    assert _serialize_sf_val("\u0661.\u0665", "DOUBLE") is None
    assert _serialize_sf_val("\uff11.\uff15", "DOUBLE") is None
    assert _serialize_sf_val("0.0", "DOUBLE") == 0.0
    assert _serialize_sf_val(Decimal("0.0"), "DOUBLE") == 0.0
    assert _serialize_sf_val("1.5", "DOUBLE") == 1.5

    # BigQuery
    sf_f = [bigquery.SchemaField("v", "FLOAT64")]
    for bad in ("1e-400", Decimal("1e-400"), "1e-324", Decimal("1e-324"), "\u0661.\u0665", "\uff11.\uff15"):
        assert _serialize_bq_row({"v": bad}, sf_f)["v"] is None, bad
    assert _serialize_bq_row({"v": "0.0"}, sf_f)["v"] == 0.0
    assert _serialize_bq_row({"v": "2.5"}, sf_f)["v"] == 2.5

    # Postgres
    pg = object.__new__(PostgresDestination)
    pg.schema = "public"
    pg.max_rows = None
    captured: list[tuple] = []
    conn = MagicMock()
    cur = MagicMock()
    cur.executemany.side_effect = lambda stmt, params: captured.extend(params)
    conn.cursor.return_value.__enter__.return_value = cur
    pg._conn = conn
    pg._upsert_rows(
        table_name="issues",
        pk="issue_id",
        columns=["issue_id", "r_str", "r_dec", "d_str", "d_dec"],
        rows=[
            {"issue_id": "1", "r_str": "1e-400", "r_dec": Decimal("1e-400"), "d_str": "1e-324", "d_dec": Decimal("1e-400")},
            {"issue_id": "2", "r_str": "\u0661.\u0665", "r_dec": Decimal("0"), "d_str": "\uff11.\uff15", "d_dec": Decimal("0")},
            {"issue_id": "3", "r_str": "0.0", "r_dec": Decimal("1.5"), "d_str": "0.0", "d_dec": Decimal("2.5")},
        ],
        col_types={
            "issue_id": "TEXT",
            "r_str": "REAL",
            "r_dec": "REAL",
            "d_str": "DOUBLE PRECISION",
            "d_dec": "DOUBLE PRECISION",
        },
    )
    assert captured[0] == ("1", None, None, None, None)
    assert captured[1] == ("2", None, 0.0, None, 0.0)
    assert captured[2] == ("3", 0.0, 1.5, 0.0, 2.5)


def test_dest22_m1_s3_prune_anchored_to_issues_segment() -> None:
    # Case A: project=OLD in prefix must NOT cause non-partitioned issues/part-00000.parquet deletion
    dest_a = object.__new__(S3ParquetDestination)
    dest_a.bucket = "bkt"
    dest_a.prefix = "project=OLD"
    entry_a = pafs.FileInfo("/mnt/custom/project=OLD/issues/part-00000.parquet", pafs.FileType.File)
    dir_a = pafs.FileInfo("bkt/project=OLD/issues", pafs.FileType.Directory)
    fs_a = MagicMock()
    fs_a.get_file_info.side_effect = lambda arg: [entry_a] if isinstance(arg, pafs.FileSelector) else dir_a
    dest_a.fs = fs_a
    dest_a._prune_moved_issues_from_other_partitions({"1": "bkt/project=OLD/issues/project=A/part-00000.parquet"})
    fs_a.delete_file.assert_not_called()

    # Case B: nested stale project=X/sub/project=A/part-00000.parquet MUST be pruned
    dest_b = object.__new__(S3ParquetDestination)
    dest_b.bucket = "bkt"
    dest_b.prefix = "data"
    entry_b = pafs.FileInfo(
        "/mnt/custom/data/issues/project=X/sub/project=A/part-00000.parquet",
        pafs.FileType.File,
    )
    dir_b = pafs.FileInfo("bkt/data/issues", pafs.FileType.Directory)
    fs_b = MagicMock()
    fs_b.get_file_info.side_effect = lambda arg: [entry_b] if isinstance(arg, pafs.FileSelector) else dir_b
    dest_b.fs = fs_b
    dest_b._read_remote_parquet = MagicMock(return_value=pa.table({"issue_id": ["1"]}))
    dest_b._prune_moved_issues_from_other_partitions({"1": "bkt/data/issues/project=A/part-00000.parquet"})
    fs_b.delete_file.assert_called_once_with(entry_b.path)

    # Case C: winning partition with different custom mount prefix MUST NOT be deleted
    dest_c = object.__new__(S3ParquetDestination)
    dest_c.bucket = "bkt"
    dest_c.prefix = "data"
    entry_c = pafs.FileInfo("/mnt/custom/data/issues/project=A/part-00000.parquet", pafs.FileType.File)
    fs_c = MagicMock()
    fs_c.get_file_info.side_effect = lambda arg: [entry_c] if isinstance(arg, pafs.FileSelector) else dir_b
    dest_c.fs = fs_c
    dest_c._prune_moved_issues_from_other_partitions({"1": "bkt/data/issues/project=A/part-00000.parquet"})
    fs_c.delete_file.assert_not_called()


def test_dest22_m3_parquet_mixed_scale_decimal_pks_widen_to_string() -> None:
    t1 = rows_to_aligned_arrow_table(
        [{"id": Decimal("1.00"), "v": "a"}, {"id": Decimal("2.000"), "v": "b"}],
        pk="id",
    )
    assert pa.types.is_string(t1.schema.field("id").type)
    t2 = merge_arrow_tables(t1, [{"id": Decimal("1.00"), "v": "updated"}], pk="id")
    assert t2.num_rows == 2
    by_id = {r["id"]: r["v"] for r in t2.to_pylist()}
    assert by_id == {"1.00": "updated", "2.000": "b"}


def test_structural_nfkc_host_guard_keeps_real_idn() -> None:
    # Real IDN passes
    assert _extract_host("https://b\u00fccher.example") == "xn--bcher-kva.example"

    # Structural NFKC/invisible smuggling chars rejected
    for ch in ("\u1806", "\u2024", "\u2488", "\uff0f", "\uff1a", "\uff20", "\uff3c"):
        assert _extract_host(f"https://a{ch}atlassian.net") == "", repr(ch)
        with pytest.raises(ValueError):
            _validate_site_url(f"https://a{ch}atlassian.net", resolve_dns=False)


def test_core22_m3_accountid_qs_allows_all_whitespace_before_eq() -> None:
    for ws in ("\x0b", "\x0c", "\u2003", "%0b"):
        url = f"https://example.com/?accountid{ws}=secret123"
        assert _has_account_id_param(url) is True, repr(url)
        red = _redact_url_account_id(url, "salt")
        assert "secret123" not in red, (url, red)
        assert "pii_" in red, (url, red)


def test_core22_l5_strict_int_validation_pipeline_and_audit() -> None:
    for bad in (1.9, float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            build_incremental_jql([], None, "UTC", since_days=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            run_sync(MagicMock(), MagicMock(), MagicMock(), batch_size=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            run_audit(MagicMock(), days=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            run_audit(MagicMock(), max_issues=bad)  # type: ignore[arg-type]


def test_core22_l6_license_nbsp_key_and_nul_org() -> None:
    with pytest.raises(LicenseError):
        verify_license_key("\u00a0")
    assert verify_license_key("   ").tier == "free"

    key, pub = _sign_license_key(
        {
            "tier": "team",
            "org": "Acme\x00Corp",
            "expires_at": "2099-01-01T00:00:00+00:00",
        }
    )
    ent = verify_license_key(key, public_key_b64=pub)
    assert ent.org == "AcmeCorp"
