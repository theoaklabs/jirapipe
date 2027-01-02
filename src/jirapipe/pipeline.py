"""Incremental Jira & JSM Cloud sync orchestrator."""

from __future__ import annotations

import inspect
import ipaddress
import math
import re
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from jirapipe.jira_client import JiraClient
from jirapipe.license import LicenseEntitlements
from jirapipe.transform import (
    SyncBatch,
    _clean_json_str,
    _safe_str,
    select_promoted_custom_fields,
    transform_issue_batch,
)

_PROJECT_KEY_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\Z")
_ORDER_BY_RE = re.compile(r"(?i)\border\s+by\b")


class SyncDestination(Protocol):
    def get_watermark(self, source_key: str) -> datetime | None: ...
    def save_watermark(self, source_key: str, watermark_utc: datetime, synced_issues: int) -> None: ...
    def write_batch(self, batch: SyncBatch) -> dict[str, int]: ...


@dataclass
class SyncResult:
    source_key: str
    tier: str
    issues_fetched: int
    truncated_by_tier_limit: bool
    counts: dict[str, int]
    watermark_utc: datetime | None
    timed_out: bool = False


def validate_project_keys(projects: list[str] | None) -> list[str]:
    """Normalize, validate, deduplicate, and sort Jira project keys."""
    seen: set[str] = set()
    for raw in projects or []:
        if not isinstance(raw, str):
            raise ValueError(f"Invalid Jira project key {raw!r}. Expected string.")
        key = raw.strip().upper()
        if not key:
            continue
        if not _PROJECT_KEY_RE.match(key):
            raise ValueError(
                f"Invalid Jira project key '{raw}'. Expected uppercase letters, digits, or underscores starting with a letter."
            )
        seen.add(key)
    return sorted(seen)


def _extract_site_host(source_key: str) -> str:
    s = source_key.strip()
    if not s:
        return ""
    if s.lower().startswith(("https://[", "http://[", "[")):
        bracket_end = s.find("]")
        if bracket_end == -1:
            return ""
        tail = s[bracket_end + 1 :]
        sep_idx = tail.find("::")
        prefix = s[: bracket_end + 1 + sep_idx] if sep_idx != -1 else s
    else:
        prefix = s.split("::", 1)[0].strip()
    if not prefix:
        return ""
    try:
        parsed = urlparse(prefix if "://" in prefix else f"https://{prefix}")
    except ValueError:
        return ""
    host = (parsed.hostname or "").rstrip(".").lower()
    if ":" in host:
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            return ""
    return host


def _validate_jql_filter(jql_filter: str) -> str:
    """Validate balanced parentheses and reject unquoted ORDER BY outside Jira JQL string literals."""
    if "\x00" in jql_filter or any(0xD800 <= ord(ch) <= 0xDFFF for ch in jql_filter):
        raise ValueError("Custom --jql filter must not contain NUL bytes or unpaired surrogates.")
    cleaned = jql_filter.strip()
    depth = 0
    in_quote: str | None = None
    unquoted_parts: list[str] = []
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
                unquoted_parts.append(" ")
            i += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
            unquoted_parts.append(" ")
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("Custom --jql filter has unbalanced parentheses.")
        unquoted_parts.append(ch)
        i += 1
    if in_quote is not None:
        raise ValueError("Custom --jql filter has an unterminated string literal.")
    if depth != 0:
        raise ValueError("Custom --jql filter has unbalanced parentheses.")
    unquoted_text = "".join(unquoted_parts)
    if _ORDER_BY_RE.search(unquoted_text):
        raise ValueError(
            "Custom --jql filter must not include ORDER BY; JiraPipe appends ORDER BY updated ASC automatically."
        )
    return cleaned


def format_jql_watermark(watermark_utc: datetime, tz_name: str, overlap_minutes: int = 5) -> str:
    """Format a UTC watermark minus overlap buffer into Jira JQL 'YYYY-MM-DD HH:MM' in user TZ.

    Automatically widens the overlap buffer during DST fall-back windows to avoid skipping issues.
    """
    aware_wm = (
        watermark_utc.replace(tzinfo=timezone.utc)
        if watermark_utc.tzinfo is None
        else watermark_utc.astimezone(timezone.utc)
    )
    try:
        shifted_utc = aware_wm - timedelta(minutes=overlap_minutes)
    except OverflowError:
        shifted_utc = aware_wm
    try:
        tz: Any = ZoneInfo(tz_name)
    except Exception:
        print(
            f"[JiraPipe] WARNING: Unknown timezone '{tz_name}'; falling back to UTC for JQL watermark.",
            file=sys.stderr,
        )
        tz = timezone.utc

    try:
        off_before = (shifted_utc - timedelta(hours=2)).astimezone(tz).utcoffset()
        off_after = (shifted_utc + timedelta(hours=2)).astimezone(tz).utcoffset()
        if off_before is not None and off_after is not None and off_before > off_after:
            shifted_utc = shifted_utc - (off_before - off_after)
    except OverflowError:
        pass

    try:
        local_dt = shifted_utc.astimezone(tz)
    except OverflowError:
        local_dt = shifted_utc
    return f"{local_dt.year:04d}-{local_dt.month:02d}-{local_dt.day:02d} {local_dt.hour:02d}:{local_dt.minute:02d}"


def build_incremental_jql(
    projects: list[str] | None,
    watermark_utc: datetime | None,
    tz_name: str,
    jql_filter: str | None = None,
    since_days: int | None = None,
) -> str:
    clauses: list[str] = []
    proj_list = validate_project_keys(projects)
    if proj_list:
        quoted = ", ".join(f'"{p}"' for p in proj_list)
        clauses.append(f"project in ({quoted})")
    if jql_filter and jql_filter.strip():
        cleaned_jql = _validate_jql_filter(jql_filter)
        clauses.append(f"({cleaned_jql})")
    if since_days is not None:
        if isinstance(since_days, bool) or not isinstance(since_days, int) or since_days <= 0:
            raise ValueError("--since-days must be a positive integer.")
    if watermark_utc is not None:
        since_str = format_jql_watermark(watermark_utc, tz_name)
        clauses.append(f'updated >= "{since_str}"')
    elif since_days is not None:
        clauses.append(f"updated >= -{int(since_days)}d")
    else:
        # Jira Cloud /rest/api/3/search/jql rejects unbounded queries without filters.
        clauses.append('updated >= "1970-01-01 00:00"')
    return f"{' AND '.join(clauses)} ORDER BY updated ASC"


def _save_watermark_compat(
    destination: SyncDestination,
    source_key: str,
    watermark_utc: datetime,
    synced_issues: int,
    metadata: dict[str, Any],
) -> None:
    save_fn = destination.save_watermark
    try:
        sig = inspect.signature(save_fn)
        accepts_metadata = "metadata" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
    except (TypeError, ValueError):
        accepts_metadata = False
    if accepts_metadata:
        save_fn(source_key, watermark_utc, synced_issues, metadata=metadata)  # type: ignore[call-arg]
    else:
        save_fn(source_key, watermark_utc, synced_issues)


def run_sync(
    client: JiraClient,
    destination: SyncDestination,
    entitlements: LicenseEntitlements,
    projects: list[str] | None = None,
    full_refresh: bool = False,
    include_jsm_slas: bool = False,
    batch_size: int = 100,
    jql_filter: str | None = None,
    since_days: int | None = None,
    checkpoint_every_batches: int = 5,
    sla_workers: int = 4,
    max_runtime_minutes: float | None = None,
    max_custom_field_columns: int = 150,
    exclude_free_text: bool = False,
    hash_user_pii: bool = False,
    pii_salt: str | None = None,
) -> SyncResult:
    """Run an incremental (or full) Jira Cloud sync respecting license entitlements."""
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
        raise ValueError("batch_size must be a positive integer.")
    if since_days is not None and (isinstance(since_days, bool) or not isinstance(since_days, int) or since_days <= 0):
        raise ValueError("--since-days must be a positive integer.")
    if max_runtime_minutes is not None:
        if (
            isinstance(max_runtime_minutes, bool)
            or not math.isfinite(max_runtime_minutes)
            or max_runtime_minutes <= 0
        ):
            raise ValueError("--max-runtime-minutes must be a finite positive number.")

    proj_list = validate_project_keys(projects)
    clean_jql_filter = _validate_jql_filter(jql_filter) if (jql_filter and jql_filter.strip()) else None

    if client.cloud_id:
        client.verify_cloud_id_binding()
    norm_site = client.site_url.rstrip("/").lower()
    raw_site = client.site_url.rstrip("/")
    scope_tail = [",".join(proj_list) or "ALL"]
    if client.cloud_id:
        scope_tail.append(f"cloud:{client.cloud_id.lower()}")
    if clean_jql_filter:
        scope_tail.append(f"jql:{clean_jql_filter}")
    source_key = "::".join([norm_site, *scope_tail])
    legacy_source_key = "::".join([raw_site, *scope_tail]) if raw_site != norm_site else None
    current_host = _extract_site_host(norm_site)

    # Multi-site destination guard: never allow two Jira sites to silently share one destination namespace.
    list_keys_fn = getattr(destination, "list_source_keys", None)
    existing_keys: list[str] = []
    if callable(list_keys_fn):
        existing_keys = [str(k) for k in list_keys_fn()]
        for existing_key in existing_keys:
            existing_host = _extract_site_host(existing_key)
            if existing_host and current_host and existing_host != current_host:
                raise ValueError(
                    f"Destination already contains state for Jira site '{existing_host}'. "
                    "Use a separate output directory, S3 prefix, schema, or dataset per Jira site."
                )

    get_meta_fn = getattr(destination, "get_state_metadata", None)
    state_meta: dict[str, Any] | None = None
    if callable(get_meta_fn):
        state_meta = get_meta_fn(source_key)
        if state_meta is None and legacy_source_key:
            state_meta = get_meta_fn(legacy_source_key)

    persisted_tier = (state_meta or {}).get("tier")
    is_free_to_paid = persisted_tier == "free" and entitlements.tier != "free"
    is_free_over_paid = (
        persisted_tier is not None and persisted_tier != "free" and entitlements.tier == "free"
    )
    effective_state_tier = str(persisted_tier) if is_free_over_paid else entitlements.tier

    prior_watermark = destination.get_watermark(source_key)
    if prior_watermark is None and legacy_source_key:
        prior_watermark = destination.get_watermark(legacy_source_key)
    if isinstance(prior_watermark, datetime):
        if prior_watermark.tzinfo is None:
            prior_watermark = prior_watermark.replace(tzinfo=timezone.utc)
        else:
            try:
                prior_watermark = prior_watermark.astimezone(timezone.utc)
            except OverflowError:
                prior_watermark = (
                    datetime.min.replace(tzinfo=timezone.utc)
                    if prior_watermark.year == 1
                    else datetime.max.replace(tzinfo=timezone.utc)
                )

    # Track distinct issue IDs persisted in the destination when supported so max_issues
    # is enforced accurately across multiple project scopes AND overlap-window resumes.
    get_ids_fn = getattr(destination, "get_existing_issue_ids", None)
    has_id_tracker = entitlements.max_issues is not None and callable(get_ids_fn)
    known_issue_ids: set[str] = set()
    if has_id_tracker:
        known_issue_ids = {str(i) for i in get_ids_fn() if i}

    prior_partial_issues = 0
    if (
        not has_id_tracker
        and not full_refresh
        and not is_free_to_paid
        and isinstance(state_meta, dict)
        and state_meta.get("is_partial")
    ):
        raw_pi = state_meta.get("partial_issues")
        if isinstance(raw_pi, bool):
            prior_partial_issues = 0
        else:
            try:
                prior_partial_issues = max(0, int(raw_pi or 0))
            except (TypeError, ValueError, OverflowError):
                prior_partial_issues = 0

    if full_refresh:
        watermark = None
    elif is_free_to_paid:
        print(
            "[JiraPipe] Detected upgrade from 'free' sandbox to paid tier; resetting saved watermark for a clean full backfill.",
            file=sys.stderr,
        )
        watermark = None
    else:
        watermark = prior_watermark

    tz_name = client.get_myself_timezone()
    fields_meta = client.get_fields()
    allowed_custom_fields = select_promoted_custom_fields(fields_meta, max_custom_field_columns)
    jql = build_incremental_jql(
        proj_list,
        watermark,
        tz_name,
        jql_filter=clean_jql_filter,
        since_days=since_days,
    )

    want_history = entitlements.changelog_history
    want_ddl = entitlements.customfield_ddl
    want_slas = include_jsm_slas and entitlements.jsm_slas
    jsm_project_keys = client.get_jsm_project_keys() if want_slas else None

    deadline = (
        time.monotonic() + max_runtime_minutes * 60.0
        if max_runtime_minutes is not None
        else None
    )

    issues_fetched = 0
    anonymous_issue_count = 0
    truncated = False
    timed_out = False
    total_counts: dict[str, int] = {}
    max_updated: datetime | None = watermark
    buffer: list[dict] = []
    batches_flushed = 0
    defers_commit = bool(getattr(destination, "defers_commit", False))

    def wm_meta(*, is_partial: bool) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "tier": effective_state_tier,
            "is_partial": is_partial,
            "since_days": since_days,
            "site_host": current_host,
            "partial_issues": (
                (len(known_issue_ids) + anonymous_issue_count)
                if has_id_tracker
                else ((prior_partial_issues + issues_fetched) if is_partial else 0)
            ),
        }
        if client.cloud_id:
            meta["cloud_id"] = client.cloud_id.lower()
        return meta

    def flush(entries: list[dict]) -> None:
        nonlocal max_updated, batches_flushed
        if not entries:
            return
        if want_slas:
            sla_keys: list[str] = []
            for entry in entries:
                issue = entry["issue"]
                key = _clean_json_str(_safe_str(issue.get("key") or "")).strip()
                fields_obj = issue.get("fields") if isinstance(issue.get("fields"), dict) else {}
                proj_obj = fields_obj.get("project")
                pkey = _clean_json_str(_safe_str((proj_obj if isinstance(proj_obj, dict) else {}).get("key") or "")).strip().upper()
                if not key:
                    continue
                if jsm_project_keys is not None and pkey and pkey not in jsm_project_keys:
                    continue
                if jsm_project_keys is not None and not jsm_project_keys:
                    continue
                sla_keys.append(key)
            if sla_keys:
                slas_by_key = client.get_jsm_slas_batch(sla_keys, max_workers=sla_workers)
                for entry in entries:
                    k = _clean_json_str(_safe_str(entry["issue"].get("key") or "")).strip()
                    entry["slas"] = slas_by_key.get(k, [])

        batch = transform_issue_batch(
            entries,
            fields_meta,
            include_changelog_history=want_history,
            include_customfield_ddl=want_ddl,
            include_jsm_slas=want_slas,
            max_custom_field_columns=max_custom_field_columns,
            exclude_free_text=exclude_free_text,
            hash_user_pii=hash_user_pii,
            pii_salt=pii_salt,
            allowed_custom_fields=allowed_custom_fields,
        )
        written = destination.write_batch(batch)
        for tbl, n in written.items():
            total_counts[tbl] = total_counts.get(tbl, 0) + n
        if batch.max_updated_utc and (max_updated is None or batch.max_updated_utc > max_updated):
            max_updated = batch.max_updated_utc
        batches_flushed += 1
        if (
            not defers_commit
            and checkpoint_every_batches > 0
            and batches_flushed % checkpoint_every_batches == 0
            and max_updated is not None
            and entitlements.max_issues is None
        ):
            _save_watermark_compat(
                destination,
                source_key,
                max_updated,
                issues_fetched,
                wm_meta(is_partial=True),
            )

    for issue in client.iter_issues_jql(jql, expand_changelog=want_history, page_size=min(100, batch_size)):
        if not isinstance(issue, dict):
            continue
        raw_id = issue.get("id")
        clean_id = _clean_json_str(_safe_str(raw_id)).strip() if raw_id is not None else ""
        raw_key = issue.get("key")
        clean_key = _clean_json_str(_safe_str(raw_key)).strip() if raw_key is not None else ""
        issue_id_str = clean_id if clean_id else clean_key
        if entitlements.max_issues is not None:
            if has_id_tracker:
                is_known = bool(issue_id_str) and issue_id_str in known_issue_ids
                if not is_known and (len(known_issue_ids) + anonymous_issue_count) >= entitlements.max_issues:
                    truncated = True
                    break
            elif (prior_partial_issues + issues_fetched) >= entitlements.max_issues:
                truncated = True
                break
        if deadline is not None and issues_fetched > 0 and time.monotonic() >= deadline:
            timed_out = True
            break

        issues_fetched += 1
        if has_id_tracker:
            if issue_id_str:
                known_issue_ids.add(issue_id_str)
            else:
                anonymous_issue_count += 1
        issue_ref = issue_id_str
        histories = (
            client.get_full_changelog(issue_ref, issue.get("changelog")) if want_history else []
        )
        fields_obj = issue.get("fields") if isinstance(issue.get("fields"), dict) else {}
        wl_obj = fields_obj.get("worklog")
        worklogs = (
            client.get_full_worklogs(issue_ref, wl_obj)
            if isinstance(wl_obj, dict)
            else []
        )

        buffer.append(
            {
                "issue": issue,
                "histories": histories,
                "worklogs": worklogs,
                "slas": [],
            }
        )
        if len(buffer) >= batch_size:
            flush(buffer)
            buffer.clear()

    if buffer:
        flush(buffer)
        buffer.clear()

    finalize_fn = getattr(destination, "finalize", None)
    if callable(finalize_fn):
        finalize_fn()

    # Persist site ownership marker even if a first run truncates before saving source_key watermark.
    if truncated and issues_fetched > 0 and callable(list_keys_fn) and not existing_keys:
        _save_watermark_compat(
            destination,
            f"{norm_site}::__site__",
            datetime(1970, 1, 1, tzinfo=timezone.utc),
            0,
            {"tier": entitlements.tier, "is_partial": True, "site_host": current_host},
        )

    wm_would_regress_paid = (
        is_free_over_paid
        and prior_watermark is not None
        and max_updated is not None
        and max_updated < prior_watermark
    )
    skip_save_for_free_over_paid = (
        is_free_over_paid
        and (since_days is not None or full_refresh or timed_out or wm_would_regress_paid)
    )
    if max_updated is not None and issues_fetched > 0 and not truncated and not skip_save_for_free_over_paid:
        _save_watermark_compat(
            destination,
            source_key,
            max_updated,
            issues_fetched,
            wm_meta(is_partial=timed_out),
        )

    return SyncResult(
        source_key=source_key,
        tier=entitlements.tier,
        issues_fetched=issues_fetched,
        truncated_by_tier_limit=truncated,
        counts=total_counts,
        watermark_utc=(
            prior_watermark
            if (truncated or skip_save_for_free_over_paid)
            else max_updated
        ),
        timed_out=timed_out,
    )
