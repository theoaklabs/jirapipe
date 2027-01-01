"""Regression test suite for JiraPipe v1.2.0 Batch 1 hardening."""

from __future__ import annotations

import base64
import json
import math
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import respx
from click.testing import CliRunner

from jirapipe import __version__
from jirapipe.audit import format_audit_report, run_audit
from jirapipe.cli import _redact_password_kv, _redact_secrets, main
from jirapipe.destinations.parquet import ParquetDestination
from jirapipe.jira_client import JiraApiError, JiraAuthError, JiraClient
from jirapipe.license import LicenseEntitlements, LicenseError, verify_license_key
from jirapipe.pipeline import build_incremental_jql, format_jql_watermark, run_sync
from jirapipe.transform import (
    extract_adf_text,
    normalize_customfield_value,
    parse_jira_timestamp,
    reconstruct_field_history,
    transform_issue_batch,
)
from scripts.keygen import init_keys, sign_license


def test_license_strict_b64url_multi_site_and_empty_host_bypass(tmp_path):
    priv = tmp_path / "k.pem"
    pub = init_keys(priv)

    key = sign_license(priv, tier="team", org="Acme", days=30, sites=["one.atlassian.net", "two.atlassian.net"])
    ent = verify_license_key(key, public_key_b64=pub, site_url="https://TWO.atlassian.net.")
    assert ent.sites == ("one.atlassian.net", "two.atlassian.net")
    assert ent.site == "one.atlassian.net"
    assert ent.max_sites == 3
    assert ent.license_fingerprint and len(ent.license_fingerprint) == 16

    # Reject wrong site and malformed empty-host site URL
    with pytest.raises(LicenseError, match="scoped to site"):
        verify_license_key(key, public_key_b64=pub, site_url="https://evil.atlassian.net")
    with pytest.raises(LicenseError, match="scoped to site"):
        verify_license_key(key, public_key_b64=pub, site_url="https://user:pass@one.atlassian.net")

    # Standard-base64 pubkey remains accepted
    std_pub = base64.b64encode(base64.urlsafe_b64decode(pub + "=" * (-len(pub) % 4))).decode("ascii")
    assert verify_license_key(key, public_key_b64=std_pub).tier == "team"

    # Reject padded / non-ASCII / non-canonical / naive-now edge cases
    p0, p1, p2 = key.split(".")
    with pytest.raises(LicenseError):
        verify_license_key(f"{p0}.{p1}=.{p2}", public_key_b64=pub)
    with pytest.raises(LicenseError):
        verify_license_key(f"{p0}.{p1}.\u00e9", public_key_b64=pub)

    # Non-dict JSON payload rejected
    from cryptography.hazmat.primitives import serialization
    priv_key = serialization.load_pem_private_key(priv.read_bytes(), password=None)
    arr_b64 = base64.urlsafe_b64encode(b'["not-an-object"]').rstrip(b"=").decode("ascii")
    arr_sig = base64.urlsafe_b64encode(priv_key.sign(arr_b64.encode("ascii"))).rstrip(b"=").decode("ascii")
    with pytest.raises(LicenseError, match="JSON object"):
        verify_license_key(f"JP1.{arr_b64}.{arr_sig}", public_key_b64=pub)

    # Naive datetime now does not crash
    naive_future = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=90)
    with pytest.raises(LicenseError, match="expired"):
        verify_license_key(key, public_key_b64=pub, now=naive_future)

    # keygen days bounds
    with pytest.raises(ValueError, match="days"):
        sign_license(priv, tier="starter", org="Acme", days=0)
    with pytest.raises(ValueError, match="days"):
        sign_license(priv, tier="starter", org="Acme", days=4000)


def test_jira_client_ssrf_cloud_id_redirect_and_retry_clamping():
    for bad_url in [
        "http://demo.atlassian.net",
        "https://169.254.169.254",
        "https://127.0.0.1",
        "https://localhost",
        "https://user:pass@demo.atlassian.net",
        "https://demo.atlassian.net?foo=bar",
    ]:
        with pytest.raises(ValueError):
            JiraClient(bad_url, "a@b.com", "tok")

    for bad_cid in ["../etc/passwd", "short", "abc def 1234", "cloud-id?x=1"]:
        with pytest.raises(ValueError):
            JiraClient("https://demo.atlassian.net", "a@b.com", "tok", cloud_id=bad_cid)

    # Retry-After clamps inf, huge values, and HTTP-dates
    resp_inf = httpx.Response(429, headers={"Retry-After": "inf"})
    assert 1.0 <= JiraClient._compute_backoff(resp_inf, 0) <= 1.5
    resp_huge = httpx.Response(429, headers={"Retry-After": "99999"})
    assert JiraClient._compute_backoff(resp_huge, 0) == 300.0
    resp_tiny = httpx.Response(429, headers={"Retry-After": "0.1"})
    assert JiraClient._compute_backoff(resp_tiny, 0) == 0.5
    future_date = (datetime.now(timezone.utc) + timedelta(seconds=10)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    resp_date = httpx.Response(429, headers={"Retry-After": future_date})
    assert 1.0 <= JiraClient._compute_backoff(resp_date, 0) <= 12.0

    # Cloud ID binding mismatch rejected
    def mismatch_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/_edge/tenant_info":
            return httpx.Response(200, json={"cloudId": "actual-cloud-id-123"})
        return httpx.Response(200, json={})

    with JiraClient(
        "https://demo.atlassian.net",
        "a@b.com",
        "tok",
        cloud_id="spoofed-cloud-id-999",
        transport=httpx.MockTransport(mismatch_handler),
    ) as client:
        with pytest.raises(JiraApiError, match="does not match"):
            client.verify_cloud_id_binding()

    # 3xx redirect fails loudly instead of returning HTML/JSONDecodeError
    def redirect_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.example/"})

    with JiraClient(
        "https://demo.atlassian.net",
        "a@b.com",
        "tok",
        transport=httpx.MockTransport(redirect_handler),
    ) as client:
        with pytest.raises(JiraApiError, match="redirect"):
            client.get_myself_timezone()


def test_jira_client_pagination_cycle_non_jsm_and_mid_sync_404():
    with respx.mock(base_url="https://demo.atlassian.net") as mock:
        # Empty first page with isLast=False continues; repeated token aborts
        mock.post("/rest/api/3/search/jql").mock(
            side_effect=[
                httpx.Response(200, json={"issues": [], "nextPageToken": "p2", "isLast": False}),
                httpx.Response(200, json={"issues": [{"id": "1", "key": "ENG-1"}], "isLast": True}),
            ]
        )
        mock.get("/rest/servicedeskapi/servicedesk").mock(return_value=httpx.Response(404))
        mock.get("/rest/api/3/issue/999/changelog").mock(return_value=httpx.Response(404))
        mock.get("/rest/api/3/issue/999/worklog").mock(return_value=httpx.Response(403))
        mock.get("/rest/api/3/users/search").mock(return_value=httpx.Response(403))

        with JiraClient("https://demo.atlassian.net", "a@b.com", "tok") as client:
            issues = list(client.iter_issues_jql("project = ENG"))
            assert [i["key"] for i in issues] == ["ENG-1"]
            assert client.get_jsm_project_keys() == set()
            assert client.get_full_changelog("999", None) == []
            assert client.get_full_worklogs("999", None) == []
            assert client.get_active_user_count_estimate() is None

        # Cycle detection
        mock.post("/rest/api/3/search/jql").mock(
            side_effect=[
                httpx.Response(200, json={"issues": [], "nextPageToken": "loop", "isLast": False}),
                httpx.Response(200, json={"issues": [], "nextPageToken": "loop", "isLast": False}),
            ]
        )
        with JiraClient("https://demo.atlassian.net", "a@b.com", "tok") as client:
            with pytest.raises(JiraApiError, match="repeated nextPageToken"):
                list(client.iter_issues_jql("project = ENG"))


def test_transform_immutable_pks_sanitization_privacy_and_cf_cap():
    # Move issue from OLD-1 to NEW-99 keeping same issue_id=42 -> identical child PKs
    base = {
        "id": "42",
        "fields": {
            "created": "2026-12-01T00:00:00Z",
            "updated": "2026-12-02T00:00:00Z",
            "project": {"key": "NEW", "name": "New\x00Proj"},
            "issuetype": {"id": "1", "name": "Task", "subtask": False},
            "status": {"id": "1", "name": "Open"},
            "summary": "Secret\x00Summary",
            "assignee": {"accountId": "u1", "displayName": "Alice Example"},
            "description": {
                "type": "doc",
                "content": [
                    {
                        "type": "paragraph",
                        "content": [
                            {"type": "mention", "attrs": {"text": "@Bob"}},
                            {"type": "text", "text": " see "},
                            {"type": "inlineCard", "attrs": {"url": "https://example.com"}},
                            {"type": "status", "attrs": {"text": "READY"}},
                            {"type": "emoji", "attrs": {"shortName": ":rocket:"}},
                            {"type": "date", "attrs": {"timestamp": "1735689600000"}},
                        ],
                    }
                ],
            },
            "customfield_10001": {"value": "NA", "child": {"value": "Canada"}},
            "customfield_10002": float("nan"),
            "customfield_10003": 9007199254740993,  # > 2^53
            "customfield_10004": "2026-W01-1",  # ISO week, invalid strict YYYY-MM-DD
            "customfield_10005": "overflow-value",
        },
    }
    meta = [
        {"id": "customfield_10001", "name": "Region", "custom": True, "schema": {"type": "option-with-child"}},
        {"id": "customfield_10002", "name": "BadFloat", "custom": True, "schema": {"type": "number"}},
        {"id": "customfield_10003", "name": "BigInt", "custom": True, "schema": {"type": "number"}},
        {"id": "customfield_10004", "name": "BadDate", "custom": True, "schema": {"type": "date"}},
        {"id": "customfield_10005", "name": "Overflow", "custom": True, "schema": {"type": "string", "custom": "com.atlassian.jira.plugin.system.customfieldtypes:select"}},
    ]
    hists = [{"id": "9", "created": "2026-12-01T01:00:00Z", "items": [{"field": "status", "from": "1", "fromString": "Open", "to": "2", "toString": "Doing"}]}]
    wls = [{"id": "55", "timeSpentSeconds": 60, "comment": "Private note", "author": {"accountId": "u1", "displayName": "Alice Example"}}]
    slas = [{"id": "7", "name": "TTF", "completedCycles": [{"breached": False, "paused": False}]}]

    b_old = transform_issue_batch(
        [{"issue": {**base, "key": "OLD-1"}, "histories": hists, "worklogs": wls, "slas": slas}],
        meta,
        max_custom_field_columns=4,
        exclude_free_text=True,
        hash_user_pii=True,
        pii_salt="somesalt",
    )
    b_new = transform_issue_batch(
        [{"issue": {**base, "key": "NEW-99"}, "histories": hists, "worklogs": wls, "slas": slas}],
        meta,
        max_custom_field_columns=4,
        exclude_free_text=True,
        hash_user_pii=True,
        pii_salt="somesalt",
    )

    assert {r["history_id"] for r in b_old.issue_field_history} == {r["history_id"] for r in b_new.issue_field_history}
    assert b_old.worklogs[0]["worklog_id"] == "42:55"
    assert b_old.jsm_sla_cycles[0]["sla_cycle_id"] == "42:7:0"
    assert any(r["history_id"] == "42:000000000009:0000" for r in b_old.issue_field_history)

    row = b_new.issues[0]
    assert "\x00" not in row["project_name"]
    assert row["summary"] is None
    assert row["description_text"] is None
    assert b_new.worklogs[0]["comment_text"] is None
    assert row["assignee_display_name"].startswith("pii_")
    assert row["customfield_10001"] == "NA - Canada"
    assert row["customfield_10003"] == "9007199254740993"
    assert b_new.customfield_types["customfield_10003"] == "TEXT"
    assert b_new.customfield_types["customfield_10004"] == "TEXT"
    assert "customfield_10005" not in b_new.customfield_types
    assert json.loads(row["custom_fields_json"])["customfield_10005"] == "overflow-value"
    assert "NaN" not in row["custom_fields_json"]

    # ADF mention / inlineCard / status / emoji / date extraction
    txt = extract_adf_text(base["fields"]["description"])
    assert "@Bob" in txt and "https://example.com" in txt and "READY" in txt and ":rocket:" in txt and "2025-01-01" in txt

    # Invalid timestamp returns None instead of throwing
    assert parse_jira_timestamp("not-a-timestamp") is None
    assert parse_jira_timestamp(12345) is None
    assert normalize_customfield_value(math.inf) is None


def test_pipeline_reserved_jql_multisite_guard_free_to_paid_and_timeout(tmp_path):
    # Reserved JQL keywords quoted; ORDER BY rejected
    jql = build_incremental_jql(["in", "on"], None, "UTC", since_days=7)
    assert 'project in ("IN", "ON")' in jql
    with pytest.raises(ValueError, match="ORDER BY"):
        build_incremental_jql(["ENG"], None, "UTC", jql_filter="status = Open ORDER BY created DESC")
    with pytest.raises(ValueError, match="positive"):
        build_incremental_jql(["ENG"], None, "UTC", since_days=0)

    # Naive watermark handled cleanly
    assert format_jql_watermark(datetime(2026, 12, 1, 12, 0), "UTC") == "2026-12-01 11:55"

    dest = ParquetDestination(tmp_path)
    dest.save_watermark(
        "https://alpha.atlassian.net::ENG",
        datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc),
        10,
        metadata={"tier": "free", "since_days": 14, "site_host": "alpha.atlassian.net"},
    )

    with respx.mock(base_url="https://beta.atlassian.net", assert_all_called=False) as mock:
        mock.get("/rest/api/3/myself").mock(return_value=httpx.Response(200, json={"timeZone": "UTC"}))
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.post("/rest/api/3/search/jql").mock(return_value=httpx.Response(200, json={"issues": [], "isLast": True}))
        with JiraClient("https://beta.atlassian.net", "a@b.com", "tok") as client:
            ent = LicenseEntitlements("team", "Acme", 250_000, True, True, True, True)
            with pytest.raises(ValueError, match="already contains state for Jira site"):
                run_sync(client, dest, ent, projects=["ENG"])

    # Free -> Paid resets watermark for clean full backfill
    captured_jql: list[str] = []
    with respx.mock(base_url="https://alpha.atlassian.net") as mock:
        mock.get("/rest/api/3/myself").mock(return_value=httpx.Response(200, json={"timeZone": "UTC"}))
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))

        def jql_cb(request: httpx.Request) -> httpx.Response:
            captured_jql.append(json.loads(request.content)["jql"])
            return httpx.Response(
                200,
                json={
                    "issues": [
                        {
                            "id": "1",
                            "key": "ENG-1",
                            "changelog": {"total": 0, "histories": []},
                            "fields": {
                                "created": "2026-01-01T00:00:00Z",
                                "updated": "2026-12-12T00:00:00Z",
                                "project": {"key": "ENG", "name": "Eng"},
                                "issuetype": {"id": "1", "name": "Task", "subtask": False},
                                "status": {"id": "1", "name": "Open"},
                            },
                        }
                    ],
                    "isLast": True,
                },
            )

        mock.post("/rest/api/3/search/jql").mock(side_effect=jql_cb)
        with JiraClient("https://alpha.atlassian.net", "a@b.com", "tok") as client:
            ent = LicenseEntitlements("starter", "Acme", 25_000, True, True, True, True)
            res = run_sync(client, dest, ent, projects=["ENG"])
            assert res.issues_fetched == 1
            assert 'updated >= "1970-01-01 00:00"' in captured_jql[0]
            assert dest.get_state_metadata(res.source_key)["tier"] == "starter"


def test_audit_filters_old_rows_and_handles_401_403():
    old_ts = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
    new_ts = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()

    with respx.mock(base_url="https://audit.atlassian.net") as mock:
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[]))
        mock.get("/rest/api/3/users/search").mock(return_value=httpx.Response(403))
        mock.post("/rest/api/3/search/jql").mock(
            return_value=httpx.Response(
                200,
                json={
                    "issues": [
                        {
                            "id": "1",
                            "key": "ENG-1",
                            "changelog": {
                                "total": 2,
                                "histories": [
                                    {"id": "1", "created": old_ts, "items": [{"field": "status"}]},
                                    {"id": "2", "created": new_ts, "items": [{"field": "status"}]},
                                ],
                            },
                            "fields": {
                                "worklog": {
                                    "total": 2,
                                    "worklogs": [
                                        {"id": "w1", "updated": old_ts},
                                        {"id": "w2", "updated": new_ts},
                                    ],
                                }
                            },
                        }
                    ],
                    "isLast": True,
                },
            )
        )
        with JiraClient("https://audit.atlassian.net", "a@b.com", "tok") as client:
            rep = run_audit(client, projects=["ENG"], days=30)
            assert rep.changelog_events_30d == 1
            assert rep.worklogs_30d == 1
            assert rep.active_users_estimate is None
            assert rep.estimated_alphaserve_yearly_usd is None
            txt = format_audit_report(rep)
            assert "unavailable (token lacks Browse Users permission)" in txt
            assert "$0/yr" not in txt

    # 401 fails fast
    with respx.mock(base_url="https://audit.atlassian.net") as mock:
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(401))
        runner = CliRunner()
        res = runner.invoke(
            main,
            ["audit", "--site-url", "https://audit.atlassian.net", "--email", "a@b.com", "--api-token", "supersecret"],
        )
        assert res.exit_code != 0
        assert "supersecret" not in res.output


def test_cli_version_doctor_check_license_and_redaction():
    runner = CliRunner()
    ver = runner.invoke(main, ["--version"])
    assert ver.exit_code == 0
    assert __version__ in ver.output

    with respx.mock(base_url="https://doc.atlassian.net") as mock:
        mock.get("/rest/api/3/myself").mock(return_value=httpx.Response(200, json={"timeZone": "UTC"}))
        mock.get("/rest/api/3/field").mock(return_value=httpx.Response(200, json=[{"id": "customfield_1"}]))
        mock.post("/rest/api/3/search/jql").mock(return_value=httpx.Response(200, json={"issues": []}))
        mock.get("/rest/api/3/users/search").mock(return_value=httpx.Response(403))
        res = runner.invoke(
            main,
            ["doctor", "--site-url", "https://doc.atlassian.net", "--email", "a@b.com", "--api-token", "tok", "--json-output"],
        )
        assert res.exit_code == 0, res.output
        data = json.loads(res.output)
        assert data["ok"] is True
        assert data["checks"]["users_search"]["browse_users"] is False

    cl = runner.invoke(main, ["check-license"])
    assert cl.exit_code == 0
    assert json.loads(cl.output)["tier"] == "free"

    # Linear-time redactor handles escaping & URI passwords
    assert "s3cr3t" not in _redact_secrets("postgres://u:s3cr3t@h/db")
    assert "s3cr3t" not in _redact_password_kv("password='s3''cr3t' user=x")
    assert "s3cr3t" not in _redact_password_kv('password=\\"s3cr3t\\\\\\" user=x')
    # 4k+2 backslash edge case (regression guard from ZendeskPipe Pass-12)
    t0 = time.monotonic()
    out = _redact_password_kv("password=" + "\\" * 2000 + " end")
    assert (time.monotonic() - t0) < 0.2
    assert "end" in out
    assert "secret123" not in _redact_password_kv('password=\\"secret123\\\\" host=db')
