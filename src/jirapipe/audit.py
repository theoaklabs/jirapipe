"""Local trailing-window Jira Cloud audit estimator (free mode, zero outbound phone-home)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

from jirapipe.jira_client import JiraClient
from jirapipe.pipeline import validate_project_keys
from jirapipe.transform import (
    _clean_json_str,
    _format_history_id_part,
    _safe_int,
    _safe_str,
    parse_jira_timestamp,
)


@dataclass
class AuditReport:
    site_url: str
    projects: list[str]
    active_issues_30d: int
    changelog_events_30d: int
    changelog_field_items_30d: int
    worklogs_30d: int
    custom_fields_count: int
    active_users_estimate: int | None
    estimated_monthly_mar: int
    estimated_fivetran_monthly_usd: float
    estimated_alphaserve_yearly_usd: int | None
    recommended_jirapipe_tier: str
    recommended_jirapipe_monthly_usd: int
    days: int = 30
    truncated_by_max_issues: bool = False


def estimate_alpha_serve_yearly_usd(user_count: int) -> int:
    """Estimate Alpha Serve BigQuery/SQL Connector for Jira Cloud annual tier."""
    if user_count <= 10:
        return 0
    if user_count <= 50:
        return 1986
    if user_count <= 100:
        return 3972
    if user_count <= 250:
        return 6930
    if user_count <= 500:
        return 9000
    return 12000


def estimate_fivetran_monthly_usd(estimated_mar: int) -> float:
    """Estimate incremental Fivetran monthly spend on a paid account ($5 min/conn, ~$0.50/1K MAR)."""
    if estimated_mar <= 0:
        return 0.0
    if estimated_mar <= 5_000_000:
        return max(5.0, round(estimated_mar * 0.0005, 2))
    return round(2500.0 + (estimated_mar - 5_000_000) * 0.00035, 2)


def recommend_jirapipe_tier(issue_count_30d: int) -> tuple[str, int]:
    if issue_count_30d <= 1500:
        return ("free", 0)
    if issue_count_30d <= 25_000:
        return ("starter", 49)
    if issue_count_30d <= 250_000:
        return ("team", 119)
    return ("scale", 249)


def run_audit(
    client: JiraClient,
    projects: list[str] | None = None,
    days: int = 30,
    max_issues: int | None = None,
) -> AuditReport:
    """Inspect trailing-window Jira Cloud activity and estimate MAR / connector spend."""
    if isinstance(days, bool) or not isinstance(days, int) or days < 1 or days > 3650:
        raise ValueError("days must be an integer between 1 and 3650.")
    if max_issues is not None and (isinstance(max_issues, bool) or not isinstance(max_issues, int) or max_issues < 1):
        raise ValueError("max_issues must be a positive integer.")

    proj_list = validate_project_keys(projects)

    if client.cloud_id:
        client.verify_cloud_id_binding()

    raw_fields = client.get_fields()
    fields_meta = [f for f in raw_fields if isinstance(f, dict)]
    custom_fields_count = sum(
        1 for f in fields_meta if _clean_json_str(_safe_str(f.get("id") or "")).startswith("customfield_")
    )
    active_users = client.get_active_user_count_estimate()
    if proj_list:
        joined = ", ".join(f'"{p}"' for p in proj_list)
        jql = f"project in ({joined}) AND updated >= -{int(days)}d ORDER BY updated ASC"
    else:
        jql = f"updated >= -{int(days)}d ORDER BY updated ASC"

    cutoff_utc = datetime.now(timezone.utc) - timedelta(days=days)
    issues_count = 0
    changelog_events = 0
    changelog_items = 0
    worklogs_count = 0
    truncated = False

    for issue in client.iter_issues_jql(jql, expand_changelog=True, page_size=100):
        if not isinstance(issue, dict):
            continue
        if max_issues is not None and issues_count >= max_issues:
            truncated = True
            break
        issues_count += 1
        raw_issue_id = issue.get("id")
        clean_issue_id = _clean_json_str(_safe_str(raw_issue_id)).strip() if raw_issue_id is not None else ""
        raw_issue_key = issue.get("key")
        clean_issue_key = _clean_json_str(_safe_str(raw_issue_key)).strip() if raw_issue_key is not None else ""
        issue_ref = clean_issue_id if clean_issue_id else clean_issue_key
        histories = client.get_full_changelog(issue_ref, issue.get("changelog"))
        seen_hist_ids: set[str] = set()
        for hist in histories:
            if not isinstance(hist, dict):
                continue
            raw_hid = hist.get("id")
            clean_hid = _clean_json_str(_safe_str(raw_hid)).strip() if raw_hid is not None else ""
            if clean_hid:
                canon_hid = _format_history_id_part(clean_hid)
                if canon_hid in seen_hist_ids:
                    continue
                seen_hist_ids.add(canon_hid)
            hist_ts = parse_jira_timestamp(hist.get("created"))
            if hist_ts is not None and hist_ts < cutoff_utc:
                continue
            changelog_events += 1
            raw_items = hist.get("items")
            if isinstance(raw_items, list):
                changelog_items += sum(1 for it in raw_items if isinstance(it, dict))

        fields_obj = issue.get("fields") if isinstance(issue.get("fields"), dict) else {}
        wl_obj = fields_obj.get("worklog")
        if isinstance(wl_obj, dict):
            raw_wls = wl_obj.get("worklogs")
            inline_wls = [w for w in raw_wls if isinstance(w, dict)] if isinstance(raw_wls, list) else []
            wl_total = _safe_int(wl_obj.get("total"), len(inline_wls)) or 0
            wls = (
                client.get_full_worklogs(issue_ref, wl_obj)
                if wl_total > len(inline_wls)
                else inline_wls
            )
            seen_wl_ids: set[str] = set()
            for wl in wls:
                if not isinstance(wl, dict):
                    continue
                raw_wl_id = wl.get("id")
                clean_wl_id = _clean_json_str(_safe_str(raw_wl_id)).strip() if raw_wl_id is not None else ""
                if clean_wl_id:
                    canon_wl_id = _format_history_id_part(clean_wl_id)
                    if canon_wl_id in seen_wl_ids:
                        continue
                    seen_wl_ids.add(canon_wl_id)
                wl_ts = (
                    parse_jira_timestamp(wl.get("updated"))
                    or parse_jira_timestamp(wl.get("created"))
                    or parse_jira_timestamp(wl.get("started"))
                )
                if wl_ts is not None and wl_ts < cutoff_utc:
                    continue
                worklogs_count += 1

    # Normalize trailing-window MAR to a 30-day monthly run rate when days != 30.
    raw_mar = issues_count + changelog_items + worklogs_count
    estimated_mar = round(raw_mar * 30.0 / days) if days != 30 else raw_mar
    estimated_fivetran_usd = estimate_fivetran_monthly_usd(estimated_mar)

    alpha_yearly = (
        estimate_alpha_serve_yearly_usd(active_users)
        if active_users is not None
        else None
    )
    rec_tier, rec_usd = recommend_jirapipe_tier(issues_count)

    return AuditReport(
        site_url=client.site_url,
        projects=proj_list,
        active_issues_30d=issues_count,
        changelog_events_30d=changelog_events,
        changelog_field_items_30d=changelog_items,
        worklogs_30d=worklogs_count,
        custom_fields_count=custom_fields_count,
        active_users_estimate=active_users,
        estimated_monthly_mar=estimated_mar,
        estimated_fivetran_monthly_usd=estimated_fivetran_usd,
        estimated_alphaserve_yearly_usd=alpha_yearly,
        recommended_jirapipe_tier=rec_tier,
        recommended_jirapipe_monthly_usd=rec_usd,
        days=days,
        truncated_by_max_issues=truncated,
    )


def format_audit_report(report: AuditReport, as_json: bool = False) -> str:
    if as_json:
        return json.dumps(asdict(report), indent=2)
    scope = ", ".join(report.projects) if report.projects else "All Accessible Projects"
    fivetran_line = (
        f"  Est. Fivetran Paid Conn.: ~${report.estimated_fivetran_monthly_usd:,.2f}/mo "
        "(paid acct incremental MAR ~$0.50/1K; $0 only while total acct <500K MAR)"
    )

    if report.active_users_estimate is None or report.estimated_alphaserve_yearly_usd is None:
        users_line = "  Active Jira Users (est.): unavailable (token lacks Browse Users permission)"
        alphaserve_line = (
            "  Est. Alpha Serve Spend:   unavailable (requires Browse Users permission)"
        )
    elif report.active_users_estimate <= 10:
        users_line = f"  Active Jira Users (est.): {report.active_users_estimate:,}"
        alphaserve_line = (
            "  Est. Alpha Serve Spend:   $0/yr (free on Atlassian Marketplace for 1-10 Jira users)"
        )
    elif report.active_users_estimate > 500:
        users_line = f"  Active Jira Users (est.): {report.active_users_estimate:,}"
        alphaserve_line = (
            f"  Est. Alpha Serve Spend:   ~${report.estimated_alphaserve_yearly_usd:,}+/yr "
            f"(${report.estimated_alphaserve_yearly_usd / 12:,.0f}+/mo by Jira seat tier)"
        )
    else:
        users_line = f"  Active Jira Users (est.): {report.active_users_estimate:,}"
        alphaserve_line = (
            f"  Est. Alpha Serve Spend:   ~${report.estimated_alphaserve_yearly_usd:,}/yr "
            f"(${report.estimated_alphaserve_yearly_usd / 12:,.0f}/mo by Jira seat tier)"
        )

    cap_note = " (capped by --max-issues)" if report.truncated_by_max_issues else ""
    tier_note = (
        f"capped sample >= {report.active_issues_30d:,} issues; actual tier may be higher"
        if report.truncated_by_max_issues
        else f"based on {report.days}d active issues, full historical backfill may need a higher tier"
    )
    lines = [
        f"JiraPipe Local MAR & Cost Audit (Trailing {report.days} Days){cap_note}",
        f"  Site:                     {report.site_url}",
        f"  Scope:                    {scope}",
        f"  Active Issues ({report.days}d):      {report.active_issues_30d:,}",
        f"  Changelog Events ({report.days}d):   {report.changelog_events_30d:,}",
        f"  Field History Items:      {report.changelog_field_items_30d:,}",
        f"  Worklog Rows ({report.days}d):       {report.worklogs_30d:,}",
        f"  Custom Fields Detected:   {report.custom_fields_count:,}",
        users_line,
        "",
        "Cost Comparison (Zero-Egress Customer-VPC vs. Hosted Connectors):",
        f"  Est. Monthly Active Rows: {report.estimated_monthly_mar:,} MAR (normalized 30d rate; full backfill spikes higher)",
        fivetran_line,
        alphaserve_line,
        (
            f"  JiraPipe Flat VPC Runner: ${report.recommended_jirapipe_monthly_usd}/mo "
            f"({report.recommended_jirapipe_tier} tier, $0/MAR, unlimited seats; {tier_note})"
        ),
    ]
    return "\n".join(lines)
