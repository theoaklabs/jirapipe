"""Regression tests for JiraPipe v1.2.10 (all Pass-10 findings)."""

from __future__ import annotations

import json
import time
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock

import pyarrow as pa
import pytest

from jirapipe.audit import run_audit
from jirapipe.cli import _redact_secrets, _redact_uri_passwords
from jirapipe.destinations.bigquery import BigQueryDestination, _serialize_bq_row
from jirapipe.destinations.parquet import (
    ParquetDestination,
    _safe_partition_key,
    rows_to_aligned_arrow_table,
)
from jirapipe.destinations.postgres import PostgresDestination, _prepare_pg_json_value
from jirapipe.destinations.s3_parquet import S3ParquetDestination
from jirapipe.destinations.snowflake import SnowflakeDestination, _serialize_sf_val
from jirapipe.jira_client import JiraClient, _parse_no_proxy_rules
from jirapipe.pipeline import _validate_jql_filter, validate_project_keys
from jirapipe.transform import (
    _normalize_customfield_raw,
    _redact_nested_pii,
    transform_issue_batch,
)


def test_h1_redact_uri_passwords_strictly_linear() -> None:
    for payload, label in (
        ("http://u:p@h.co," * 4000, "http_csv_4000"),
        ("a://x," * 4000, "a_sep_csv_4000"),
        ("a://" * 5000, "a_sep_5000"),
        ("http://a.co:1/x," * 2000, "http_port_2000"),
        ('"http://u:p",' * 2000, "quoted_no_at_2000"),
    ):
        t0 = time.monotonic()
        _redact_uri_passwords(payload)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.5, f"{label} took {elapsed:.3f}s (expected < 0.5s)"


def test_m1_m2_m3_l1_l2_l3_l4_cli_redaction_pass10() -> None:
    # M1: quoted URIs with inner space or comma-space (no inner unescaped quote)
    for sample, secret in (
        ('{"dsn":"postgres://u:a, b@host.example.com/db"}', "a, b"),
        ('{"dsn":"postgres://u:a\\", b@host.example.com/db"}', "a\\"),
        ('{"dsn":"postgres://u:my secret@host.example.com/db"}', "my secret"),
        ("{'dsn':'postgres://u:a, b@host.example.com/db'}", "a, b"),
    ):
        red = _redact_secrets(sample)
        assert secret not in red, f"leaked {secret!r} in {red!r}"
        assert "host.example.com" in red

    # M2: tab-separated header comments on YAML block scalars
    assert "mysecret" not in _redact_secrets("password: |\t# hdr\n  mysecret\nnext: ok")
    assert "mysecret" not in _redact_secrets("password: |2-\t# hdr\n  mysecret\nnext: ok")

    # M3: Authorization newline between scheme and token, '!', and Digest
    assert "tok_secret123" not in _redact_secrets("Authorization: Bearer\n  tok_secret123")
    assert "tok!secret1234" not in _redact_secrets("Authorization: Bearer tok!secret1234")
    assert "digest_secret99" not in _redact_secrets("Authorization: Digest digest_secret99")

    # L1: log prefixes with (), /, =, or 7+ tokens
    for line in (
        "2027-01-01T12:00:00Z [INFO] (db) password: secret123",
        "jirapipe/sync ERROR password: secret123",
        "run_id=42 ERROR password: secret123",
        "t1 t2 t3 t4 t5 t6 t7 password: secret123",
    ):
        assert "secret123" not in _redact_secrets(line), line

    # L2: nested YAML flow mappings/lists and escaped single quote
    assert "s2" not in _redact_secrets("{password: {k: s1, k2: s2}, ok: 1}")
    assert "s2" not in _redact_secrets("{password: [s1, s2], ok: 1}")
    assert "s_sec" not in _redact_secrets("{password: 'it\\'s_sec', user: bob}")

    # L3: standalone Bearer backslash edge cases
    assert "1234" not in _redact_secrets('Bearer tok\\"1234')
    assert "1234" not in _redact_secrets("Bearer tok\\'1234")
    assert "ab" not in _redact_secrets("Bearer \\\\ab")

    # L4: dotless host before second URI and query @ with port-like suffix
    assert _redact_secrets("postgres://u:s1@pgdb/app,https://u2:s2@b.example.com/x") == (
        "postgres://u:***@pgdb/app,https://u2:***@b.example.com/x"
    )
    assert _redact_secrets("postgres://u:s1@db.example.com/app?email=bob@co.com:80") == (
        "postgres://u:***@db.example.com/app?email=bob@co.com:80"
    )


def test_l5_action_yml_ca_bundle_mount() -> None:
    text = (Path(__file__).resolve().parent.parent / "action.yml").read_text(encoding="utf-8")
    assert "mount_ca_bundle SSL_CERT_FILE ssl-cert-file.pem" in text
    assert "mount_ca_bundle REQUESTS_CA_BUNDLE requests-ca-bundle.pem" in text
    assert "mount_ca_bundle AWS_CA_BUNDLE aws-ca-bundle.pem" in text
    assert "AWS_CA_BUNDLE" in text
    assert '/etc/ssl/*|/usr/share/ca-certificates/*' not in text


def test_cm2_cm3_cl3_cl6_cl8_transform_pass10() -> None:
    salt = "salt-p10"
    # CM2: NUL bytes in dict keys or splitting accountId=
    r1 = _redact_nested_pii({"\x00email": "alice@example.com", "\x00accountId": "5b10ac8d"}, salt)
    assert "alice@example.com" not in json.dumps(r1)
    assert "5b10ac8d" not in json.dumps(r1)

    assert _normalize_customfield_raw({"\x00accountId": "5b10ac8d", "value": "Alice Smith"}, pii_salt=salt) != "Alice Smith"
    casc = _normalize_customfield_raw({"value": "Parent", "child": {"value": "Alice", "\x00accountId": "123"}}, pii_salt=salt)
    assert "Alice" not in str(casc)
    r_url = _redact_nested_pii({"url": "https://example.com/u?acc\x00ountId=5b10ac8d"}, salt)
    assert "5b10ac8d" not in json.dumps(r_url)
    assert _normalize_customfield_raw({"name": "Alice", "key": "alice", "emailAddress\x00": "alice@example.com"}, pii_salt=salt) != "Alice"

    # CM3: legacy Server/DC user objects under owner/approvers keep parent context
    legacy = {
        "owner": {"name": "jdoe", "key": "JIRAUSER10001"},
        "approvers": [{"name": "alice", "key": "JIRAUSER10002"}],
    }
    red_legacy = _redact_nested_pii(legacy, salt)
    dumped = json.dumps(red_legacy)
    assert "jdoe" not in dumped and "JIRAUSER10001" not in dumped
    assert "alice" not in dumped and "JIRAUSER10002" not in dumped

    # CL3: leaf URL surrogate cleaned
    leaf = _redact_nested_pii("https://example.com/u?accountId=5b10ac8d&note=\ud800", salt)
    assert "\ud800" not in leaf and "5b10ac8d" not in leaf

    # CL6 & CL8: non-iterable histories/worklogs/slas and ADF sprint goal
    batch = transform_issue_batch(
        [
            {
                "issue": {
                    "id": "1",
                    "key": "P-1",
                    "fields": {
                        "customfield_10020": [
                            {"id": 7, "name": "Sprint 7", "goal": {"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "Ship it"}]}]}}
                        ]
                    },
                },
                "histories": 123,
                "worklogs": "bad",
                "slas": {"nope": True},
            }
        ],
        [{"id": "customfield_10020", "schema": {"custom": "com.pyxis.greenhopper.jira:gh-sprint"}}],
    )
    assert batch.sprints[0]["goal"] == "Ship it"


def test_cl1_cl2_cl4_cl5_cl6_cl7_core_pass10() -> None:
    # CL4: NO_PROXY edge cases
    rules = _parse_no_proxy_rules(
        [
            "*.127.0.0.1",
            ".[::1]",
            "*.[::1]",
            "example.com...",
            "example.com:0443",
            "b\u00fccher.example",
        ]
    )
    assert len(rules) == 1
    assert rules[0].host == "xn--bcher-kva.example"

    # CL2: get_jsm_project_keys cleans NUL and surrogates
    client = object.__new__(JiraClient)
    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {
        "values": [{"id": "1", "projectKey": "SUP\x00"}, {"id": "2", "projectKey": "IT\ud800"}],
        "isLastPage": True,
    }
    client._request = lambda *a, **kw: resp  # type: ignore[method-assign]
    assert client.get_jsm_project_keys() == {"SUP", "IT\ufffd"}

    # CL1 & CL5: audit worklog dedup cleans surrogates & preserves zero-padding distinction
    ac = object.__new__(JiraClient)
    ac.site_url = "https://acme.atlassian.net"
    ac.cloud_id = None
    ac.get_fields = lambda: []  # type: ignore[method-assign]
    ac.get_active_user_count_estimate = lambda: 5  # type: ignore[method-assign]
    ac.get_full_changelog = lambda *a, **kw: []  # type: ignore[method-assign]
    ac.iter_issues_jql = lambda *a, **kw: [  # type: ignore[method-assign]
        {
            "id": "1",
            "key": "P-1",
            "fields": {
                "worklog": {
                    "total": 3,
                    "worklogs": [{"id": "123\ud800"}, {"id": "123\ufffd"}, {"id": "01"}, {"id": "1"}],
                }
            },
        }
    ]
    ac.get_full_worklogs = lambda *a, **kw: [  # type: ignore[method-assign]
        {"id": "123\ud800"},
        {"id": "123\ufffd"},
        {"id": "01"},
        {"id": "1"},
    ]
    rep = run_audit(ac, projects=["P"], days=30)
    assert rep.worklogs_30d == 2

    # CL6 & CL7: pipeline validation
    with pytest.raises(ValueError):
        validate_project_keys([123])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        _validate_jql_filter("labels = 'a\x00'")
    with pytest.raises(ValueError):
        _validate_jql_filter("labels = 'a\ud800'")


def test_destinations_pass10_hardening(tmp_path: Path) -> None:
    # DM5: Postgres JSON preserves Decimal precision & large exponents
    assert _prepare_pg_json_value('{"a": 1e400}') == '{"a":1E+400}'
    assert _prepare_pg_json_value('{"a": 1.00000000000000000001}') == '{"a":1.00000000000000000001}'

    # DM1, DM6, DL8: Postgres get_state_metadata, constrained column evolution, save_watermark bytes, int bounds
    pg = object.__new__(PostgresDestination)
    pg.schema = "public"
    pg._in_write_tx = True
    cur = MagicMock()
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cur
    conn.cursor.return_value.__exit__.return_value = False
    pg._conn = conn
    cur.fetchone.return_value = None
    pg.get_state_metadata("src\x00\ud800")
    assert cur.execute.call_args.args[1] == ("src\ufffd",)

    cur.fetchall.return_value = [
        ("customfield_100", "character varying", 20, None, None),
        ("customfield_101", "numeric", None, 10, 2),
    ]
    cur.execute.reset_mock()
    pg.evolve_customfield_columns(
        {"customfield_100": "TEXT", "customfield_101": "DOUBLE PRECISION"},
        commit=False,
    )
    sqls = [str(c.args[0]) for c in cur.execute.call_args_list]
    assert any("TYPE TEXT" in s for s in sqls)
    assert any("TYPE NUMERIC" in s for s in sqls)

    pg.save_watermark(
        "src",
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        1,
        metadata={"tier": b"team", "site_host": b"a.atlassian.net"},
    )
    wm_args = cur.execute.call_args.args[1]
    assert wm_args[4] == "team" and wm_args[7] == "a.atlassian.net"

    pg._upsert_rows(
        "issues",
        "issue_id",
        ["issue_id", "n_small", "n_int", "n_big", "bad_obj"],
        [{"issue_id": "1", "n_small": 40000, "n_int": 3_000_000_000, "n_big": 10**25, "bad_obj": b"raw"}],
        col_types={"issue_id": "TEXT", "n_small": "SMALLINT", "n_int": "INTEGER", "n_big": "BIGINT", "bad_obj": "INTEGER"},
    )
    assert cur.executemany.call_args.args[1][0] == ("1", None, None, None, None)

    # DL5, DM3, DL2, DL4: Parquet partition cap, tuple complex, int64+float widen, timestamp[ns] overflow, strict JSON state
    pk_long = _safe_partition_key("A" * 300)
    assert len(pk_long) == 64
    t_tup = rows_to_aligned_arrow_table([{"id": "1", "v": (1, 2)}])
    assert t_tup.column("v").to_pylist() == ["[1,2]"]
    t_if = rows_to_aligned_arrow_table(
        [{"id": "1", "n": 1.5}],
        existing_schema=pa.schema([("id", pa.string()), ("n", pa.int64())]),
    )
    assert pa.types.is_string(t_if.schema.field("n").type)
    t_ns = rows_to_aligned_arrow_table(
        [{"id": "1", "ts": datetime(9999, 1, 1, tzinfo=timezone.utc)}],
        existing_schema=pa.schema([("id", pa.string()), ("ts", pa.timestamp("ns", tz="UTC"))]),
    )
    assert t_ns.schema.field("ts").type == pa.timestamp("us", tz="UTC")
    pq_dest = ParquetDestination(tmp_path)
    pq_dest.save_watermark(
        "s\ud800",
        datetime(2027, 1, 1, tzinfo=timezone.utc),
        1,
        metadata={"nan_val": float("nan")},
    )
    state_raw = (tmp_path / "_jirapipe_state.json").read_text(encoding="utf-8")
    assert "NaN" not in state_raw
    assert pq_dest.get_watermark("s\ufffd") is not None

    # DL6: S3 rejects bare https:12345
    with pytest.raises(ValueError):
        S3ParquetDestination("s3://my-bucket/ok", endpoint_url="https:12345")

    # DM2, DM3, DL1: BigQuery state key cleaning, STRING tuple, fallback date/Decimal/NaN
    class _SF:
        def __init__(self, name: str, field_type: str):
            self.name = name
            self.field_type = field_type
            self.precision = None
            self.scale = None

    bq_row = _serialize_bq_row(
        {"s": (1, 2), "d": date(2027, 1, 1), "dec": Decimal("1.50"), "nf": float("nan")},
        [_SF("s", "STRING"), _SF("d", "JSON"), _SF("dec", "JSON"), _SF("nf", "JSON")],
    )
    assert bq_row == {"s": "[1,2]", "d": "2027-01-01", "dec": "1.50", "nf": None}

    bq = object.__new__(BigQueryDestination)
    bq.project_id = "proj"
    bq.dataset_id = "ds"
    bq.location = "US"
    bq._query = MagicMock()
    bq._query.return_value.result.return_value = []
    bq.get_watermark("src\x00\ud800")
    assert bq._query.call_args.kwargs["job_config"].query_parameters[0].value == "src\ufffd"

    # DM2, DM3, DM4, DL7: Snowflake bytes in DOUBLE/FLOAT, VARCHAR tuple, deferred column cache, state key cleaning
    assert _serialize_sf_val(b"3.14", "DOUBLE") is None
    assert _serialize_sf_val(bytearray(b"3.14"), "FLOAT") is None
    assert _serialize_sf_val((1, 2), "VARCHAR") == "[1,2]"

    sf = object.__new__(SnowflakeDestination)
    sf.database = "DB"
    sf.schema = "SC"
    sf._issue_columns = {}
    sf_cur = MagicMock()
    sf.conn = MagicMock()
    sf.conn.cursor.return_value = sf_cur
    sf._safe_commit = MagicMock(side_effect=RuntimeError("commit failed"))  # type: ignore[method-assign]
    sf._safe_rollback = MagicMock()  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        sf.evolve_customfield_columns({"customfield_123": "TEXT"})
    assert "customfield_123" not in sf._issue_columns
    sf_cur.fetchone.return_value = None
    sf.get_watermark("src\x00\ud800")
    assert sf_cur.execute.call_args.args[1] == ("src\ufffd",)
