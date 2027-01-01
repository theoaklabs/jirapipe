"""Jira Cloud REST API v3 client with bounded JQL pagination, 429 backoff, and sub-pagination."""

from __future__ import annotations

import email.utils
import ipaddress
import math
import random
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable, Iterator
from urllib.parse import quote, urljoin, urlparse

import httpx

from jirapipe import __version__

_CLOUD_ID_RE = re.compile(r"\A[a-zA-Z0-9-]{8,128}\Z")
_MAX_SUBPAGES = 10_000


class JiraApiError(RuntimeError):
    """Raised when Jira Cloud returns a non-retryable HTTP error."""


class JiraAuthError(JiraApiError):
    """Raised when Jira Cloud rejects credentials with HTTP 401."""


class JiraForbiddenError(JiraApiError):
    """Raised when Jira Cloud denies access with HTTP 403."""


def _validate_cloud_id(cloud_id: str) -> str:
    cleaned = (cloud_id or "").strip()
    if not _CLOUD_ID_RE.match(cleaned):
        raise ValueError(
            "Invalid cloud_id. Expected 8-128 ASCII letters, digits, or hyphens."
        )
    return cleaned


def _validate_site_url(site_url: str) -> str:
    raw = (site_url or "").strip()
    if not raw:
        raise ValueError("Jira site_url must not be empty.")
    parsed = urlparse(raw)
    if parsed.scheme.lower() != "https":
        raise ValueError("Jira site_url must use https:// scheme.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Jira site_url must not contain embedded userinfo credentials.")
    if parsed.query or parsed.fragment or parsed.params:
        raise ValueError("Jira site_url must not contain query parameters or fragments.")
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError("Jira site_url must include a valid hostname.")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        raise ValueError(f"Jira site_url host '{host}' is not permitted.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
    ):
        raise ValueError(f"Jira site_url IP address '{host}' is not permitted.")
    port = parsed.port
    if port is not None and port != 443:
        return f"https://{host}:{port}"
    return f"https://{host}"


def _enforce_same_host(
    url_str: str,
    expected_host: str,
    expected_port: int | None = None,
) -> None:
    if not url_str or url_str.startswith("//"):
        raise JiraApiError(f"Refusing unexpected URL target: {url_str!r}")
    parsed = urlparse(url_str)
    if parsed.scheme.lower() != "https":
        raise JiraApiError(f"Refusing non-HTTPS URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise JiraApiError("Refusing URL with embedded userinfo.")
    if parsed.fragment:
        raise JiraApiError("Refusing URL with fragment component.")
    host = (parsed.hostname or "").rstrip(".").lower()
    norm_expected = expected_host.rstrip(".").lower()
    if not host or host != norm_expected:
        raise JiraApiError(
            f"Refusing cross-host request to '{host}' (expected '{norm_expected}')."
        )
    actual_port = parsed.port or 443
    exp_port = expected_port or 443
    if actual_port != exp_port:
        raise JiraApiError(
            f"Refusing unexpected port {actual_port} (expected {exp_port})."
        )


def _validate_api_path(path: str) -> str:
    if (
        not path
        or not path.startswith("/")
        or path.startswith("//")
        or "://" in path
        or "@" in path
        or "#" in path
    ):
        raise JiraApiError(f"Refusing unsafe API path: {path!r}")
    return path


def _parse_int(val: Any, default: int) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _parse_json(resp: httpx.Response, label: str) -> Any:
    try:
        return resp.json()
    except ValueError as exc:
        raise JiraApiError(
            f"{label} returned invalid JSON (HTTP {resp.status_code}): {resp.text[:200]}"
        ) from exc


def _raise_for_error(resp: httpx.Response, label: str) -> None:
    if resp.status_code == 401:
        raise JiraAuthError(f"{label} failed (401 Unauthorized): {resp.text[:200]}")
    if resp.status_code == 403:
        raise JiraForbiddenError(f"{label} failed (403 Forbidden): {resp.text[:200]}")
    if resp.status_code >= 400:
        raise JiraApiError(f"{label} failed ({resp.status_code}): {resp.text[:300]}")


class JiraClient:
    """Jira Cloud REST API v3 client supporting Basic Auth, Bearer tokens, and Scoped Cloud IDs."""

    def __init__(
        self,
        site_url: str,
        email: str,
        api_token: str,
        timeout: float = 30.0,
        max_retries: int = 5,
        sleep_fn: Callable[[float], None] = time.sleep,
        transport: httpx.BaseTransport | None = None,
        cloud_id: str | None = None,
        scoped_token: bool = False,
        auth_mode: str = "basic",
    ) -> None:
        self.site_url = _validate_site_url(site_url)
        self.max_retries = max_retries
        self._sleep = sleep_fn
        self._timeout = timeout
        self._transport = transport
        self._hosts_lock = threading.Lock()
        self.contacted_hosts: set[str] = set()

        resolved_cloud_id = _validate_cloud_id(cloud_id) if (cloud_id and cloud_id.strip()) else None
        if scoped_token and not resolved_cloud_id:
            resolved_cloud_id = self._discover_cloud_id(
                self.site_url, timeout=timeout, transport=transport
            )

        self.cloud_id = resolved_cloud_id
        self.api_base_url = (
            f"https://api.atlassian.com/ex/jira/{resolved_cloud_id}"
            if resolved_cloud_id
            else self.site_url
        )
        parsed_api = urlparse(self.api_base_url)
        self._expected_host = (parsed_api.hostname or "").rstrip(".").lower()
        self._expected_port = parsed_api.port

        mode = (auth_mode or "basic").strip().lower()
        if mode not in {"basic", "bearer"}:
            raise ValueError(f"Unsupported auth_mode '{auth_mode}'. Expected 'basic' or 'bearer'.")

        headers: dict[str, str] = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": f"OakLabs-JiraPipe/{__version__}",
        }
        client_auth: tuple[str, str] | None = (email, api_token)
        if mode == "bearer":
            client_auth = None
            headers["Authorization"] = f"Bearer {api_token}"

        self._client = httpx.Client(
            base_url=self.api_base_url,
            auth=client_auth,
            timeout=timeout,
            headers=headers,
            transport=transport,
            follow_redirects=False,
        )

    def _record_host(self, url_str: str | None) -> None:
        if not url_str:
            return
        host = (urlparse(str(url_str)).hostname or "").rstrip(".").lower()
        if host:
            with self._hosts_lock:
                self.contacted_hosts.add(host)

    def _discover_cloud_id(
        self,
        site_url: str,
        timeout: float,
        transport: httpx.BaseTransport | None,
    ) -> str:
        parsed_site = urlparse(site_url)
        expected_host = (parsed_site.hostname or "").rstrip(".").lower()
        expected_port = parsed_site.port
        with httpx.Client(
            base_url=site_url,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        ) as probe:
            resp = probe.get("/_edge/tenant_info")
            self._record_host(str(resp.url))
        if 300 <= resp.status_code < 400:
            raise JiraApiError(
                f"Unexpected redirect ({resp.status_code}) from {site_url}/_edge/tenant_info."
            )
        _enforce_same_host(str(resp.url), expected_host, expected_port)
        if resp.status_code >= 400:
            _raise_for_error(resp, f"GET {site_url}/_edge/tenant_info")
        data = _parse_json(resp, f"GET {site_url}/_edge/tenant_info")
        cid_raw = str((data if isinstance(data, dict) else {}).get("cloudId") or "").strip()
        if not cid_raw:
            raise JiraApiError(f"Missing cloudId in {site_url}/_edge/tenant_info response.")
        try:
            return _validate_cloud_id(cid_raw)
        except ValueError as exc:
            raise JiraApiError(f"Invalid cloudId returned by {site_url}/_edge/tenant_info.") from exc

    def verify_cloud_id_binding(self) -> None:
        """Verify that an explicit cloud_id belongs to self.site_url."""
        if not self.cloud_id:
            return
        discovered = self._discover_cloud_id(
            self.site_url, timeout=self._timeout, transport=self._transport
        )
        if discovered != self.cloud_id:
            raise JiraApiError(
                f"Provided --cloud-id '{self.cloud_id}' does not match tenant cloudId "
                f"'{discovered}' for site '{self.site_url}'."
            )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "JiraClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        safe_path = _validate_api_path(path)
        target_url = urljoin(f"{self.api_base_url.rstrip('/')}/", safe_path.lstrip("/"))
        _enforce_same_host(target_url, self._expected_host, self._expected_port)

        for attempt in range(self.max_retries + 1):
            try:
                resp = self._client.request(method, safe_path, **kwargs)
                self._record_host(str(resp.url))
            except (httpx.UnsupportedProtocol, httpx.InvalidURL, httpx.TooManyRedirects) as exc:
                raise JiraApiError(
                    f"Jira API {method} {safe_path} failed ({type(exc).__name__}: {exc})"
                ) from exc
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                self._record_host(self.api_base_url)
                if attempt >= self.max_retries:
                    raise JiraApiError(
                        f"Jira API {method} {safe_path} failed after {self.max_retries + 1} attempts "
                        f"({type(exc).__name__}: {exc})"
                    ) from exc
                delay = self._compute_backoff(None, attempt)
                self._sleep(delay)
                continue
            if 300 <= resp.status_code < 400:
                raise JiraApiError(
                    f"Jira API {method} {safe_path} returned unexpected redirect (HTTP {resp.status_code})."
                )
            if resp.status_code == 429 or 500 <= resp.status_code < 600:
                if attempt >= self.max_retries:
                    raise JiraApiError(
                        f"Jira API {method} {safe_path} failed after {self.max_retries + 1} attempts "
                        f"(HTTP {resp.status_code}): {resp.text[:300]}"
                    )
                delay = self._compute_backoff(resp, attempt)
                self._sleep(delay)
                continue
            return resp
        raise JiraApiError(f"Jira API {method} {safe_path} exhausted retries.")

    @staticmethod
    def _compute_backoff(resp: httpx.Response | None, attempt: int) -> float:
        if resp is not None:
            retry_after = resp.headers.get("Retry-After")
            if retry_after:
                ra_clean = retry_after.strip()
                parsed_sec: float | None = None
                try:
                    val = float(ra_clean)
                    if math.isfinite(val) and val > 0:
                        parsed_sec = val
                except ValueError:
                    try:
                        dt = email.utils.parsedate_to_datetime(ra_clean)
                        if dt is not None:
                            if dt.tzinfo is None:
                                dt = dt.replace(tzinfo=timezone.utc)
                            delta = (dt - datetime.now(timezone.utc)).total_seconds()
                            if math.isfinite(delta) and delta > 0:
                                parsed_sec = delta
                    except (TypeError, ValueError, OverflowError):
                        parsed_sec = None
                if parsed_sec is not None:
                    return max(0.5, min(300.0, parsed_sec))

            reset_hdr = resp.headers.get("X-RateLimit-Reset")
            if reset_hdr:
                try:
                    reset_val = float(reset_hdr.strip())
                    if math.isfinite(reset_val):
                        delta = reset_val - time.time()
                        if math.isfinite(delta) and delta > 0:
                            return max(0.5, min(300.0, delta))
                except ValueError:
                    pass

        base = min(60.0, 2.0**attempt)
        jitter = random.uniform(0.0, 0.5)
        return base + jitter

    def get_myself_timezone(self) -> str:
        resp = self._request("GET", "/rest/api/3/myself")
        _raise_for_error(resp, "GET /rest/api/3/myself")
        data = _parse_json(resp, "GET /rest/api/3/myself")
        return str((data if isinstance(data, dict) else {}).get("timeZone") or "UTC")

    def get_fields(self) -> list[dict[str, Any]]:
        resp = self._request("GET", "/rest/api/3/field")
        _raise_for_error(resp, "GET /rest/api/3/field")
        data = _parse_json(resp, "GET /rest/api/3/field")
        return list(data) if isinstance(data, list) else []

    def iter_issues_jql(
        self,
        jql: str,
        expand_changelog: bool = True,
        page_size: int = 100,
    ) -> Iterator[dict[str, Any]]:
        """Iterate issues from POST /rest/api/3/search/jql using nextPageToken pagination."""
        next_token: str | None = None
        seen_tokens: set[str] = set()
        while True:
            payload: dict[str, Any] = {
                "jql": jql,
                "maxResults": max(1, min(100, page_size)),
                "fields": ["*all"],
            }
            if expand_changelog:
                payload["expand"] = "changelog"
            if next_token:
                payload["nextPageToken"] = next_token

            resp = self._request("POST", "/rest/api/3/search/jql", json=payload)
            _raise_for_error(resp, "POST /rest/api/3/search/jql")
            data = _parse_json(resp, "POST /rest/api/3/search/jql")
            if not isinstance(data, dict):
                raise JiraApiError("POST /rest/api/3/search/jql returned non-object JSON.")
            issues = data.get("issues") or []
            for issue in issues:
                yield issue

            raw_next = data.get("nextPageToken")
            next_token = str(raw_next) if raw_next else None
            is_last = bool(data.get("isLast", False))
            if is_last or not next_token:
                break
            if next_token in seen_tokens:
                raise JiraApiError(
                    "Jira search pagination returned a repeated nextPageToken; aborting to avoid infinite loop."
                )
            seen_tokens.add(next_token)

    def get_full_changelog(
        self,
        issue_key: str,
        inline_changelog: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Return full changelog histories, sub-paginating when inline histories are truncated."""
        if inline_changelog is not None:
            histories = list(inline_changelog.get("histories") or [])
            total = _parse_int(inline_changelog.get("total"), len(histories))
            if total <= len(histories):
                return histories

        safe_ref = quote(str(issue_key), safe="")
        all_histories: list[dict[str, Any]] = []
        start_at = 0
        max_results = 100
        for _ in range(_MAX_SUBPAGES):
            resp = self._request(
                "GET",
                f"/rest/api/3/issue/{safe_ref}/changelog",
                params={"startAt": start_at, "maxResults": max_results},
            )
            if resp.status_code == 401:
                _raise_for_error(resp, f"GET /rest/api/3/issue/{issue_key}/changelog")
            if resp.status_code in (403, 404):
                print(
                    f"[JiraPipe] WARNING: Skipping changelog for inaccessible issue '{issue_key}' (HTTP {resp.status_code}).",
                    file=sys.stderr,
                )
                return []
            _raise_for_error(resp, f"GET /rest/api/3/issue/{issue_key}/changelog")
            data = _parse_json(resp, f"GET /rest/api/3/issue/{issue_key}/changelog")
            if not isinstance(data, dict):
                break
            values = list(data.get("values") or [])
            all_histories.extend(values)
            total = _parse_int(data.get("total"), len(all_histories))
            if data.get("isLast", False) or len(all_histories) >= total or not values:
                break
            next_start = start_at + len(values)
            if next_start <= start_at:
                break
            start_at = next_start
        return all_histories

    def get_full_worklogs(
        self,
        issue_key: str,
        inline_worklog: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Return full issue worklogs, paginating if > inline maxResults."""
        if inline_worklog is not None:
            worklogs = list(inline_worklog.get("worklogs") or [])
            total = _parse_int(inline_worklog.get("total"), len(worklogs))
            if total <= len(worklogs):
                return worklogs

        safe_ref = quote(str(issue_key), safe="")
        all_worklogs: list[dict[str, Any]] = []
        start_at = 0
        max_results = 100
        for _ in range(_MAX_SUBPAGES):
            resp = self._request(
                "GET",
                f"/rest/api/3/issue/{safe_ref}/worklog",
                params={"startAt": start_at, "maxResults": max_results},
            )
            if resp.status_code == 401:
                _raise_for_error(resp, f"GET /rest/api/3/issue/{issue_key}/worklog")
            if resp.status_code in (403, 404):
                print(
                    f"[JiraPipe] WARNING: Skipping worklogs for inaccessible issue '{issue_key}' (HTTP {resp.status_code}).",
                    file=sys.stderr,
                )
                return []
            _raise_for_error(resp, f"GET /rest/api/3/issue/{issue_key}/worklog")
            data = _parse_json(resp, f"GET /rest/api/3/issue/{issue_key}/worklog")
            if not isinstance(data, dict):
                break
            values = list(data.get("worklogs") or [])
            all_worklogs.extend(values)
            total = _parse_int(data.get("total"), len(all_worklogs))
            if len(all_worklogs) >= total or not values:
                break
            next_start = start_at + len(values)
            if next_start <= start_at:
                break
            start_at = next_start
        return all_worklogs

    def get_jsm_slas(self, issue_key: str) -> list[dict[str, Any]]:
        """Fetch JSM SLA metrics for a service request; returns [] cleanly for non-JSM issues."""
        safe_ref = quote(str(issue_key), safe="")
        all_slas: list[dict[str, Any]] = []
        start = 0
        limit = 50
        for _ in range(_MAX_SUBPAGES):
            resp = self._request(
                "GET",
                f"/rest/servicedeskapi/request/{safe_ref}/sla",
                params={"start": start, "limit": limit},
            )
            if resp.status_code == 401:
                _raise_for_error(resp, f"GET /rest/servicedeskapi/request/{issue_key}/sla")
            if resp.status_code in (400, 403, 404):
                return []
            _raise_for_error(resp, f"GET /rest/servicedeskapi/request/{issue_key}/sla")
            data = _parse_json(resp, f"GET /rest/servicedeskapi/request/{issue_key}/sla")
            if not isinstance(data, dict):
                break
            values = list(data.get("values") or [])
            all_slas.extend(values)
            if data.get("isLastPage", True) or not values:
                break
            next_start = start + len(values)
            if next_start <= start:
                break
            start = next_start
        return all_slas

    def get_jsm_project_keys(self) -> set[str]:
        """Fetch Jira Service Management project keys upfront to skip Software projects during SLA lookup."""
        keys: set[str] = set()
        start = 0
        limit = 50
        for _ in range(_MAX_SUBPAGES):
            resp = self._request(
                "GET",
                "/rest/servicedeskapi/servicedesk",
                params={"start": start, "limit": limit},
            )
            if resp.status_code == 401:
                _raise_for_error(resp, "GET /rest/servicedeskapi/servicedesk")
            if resp.status_code in (400, 403, 404) or resp.status_code >= 400:
                return set()
            data = _parse_json(resp, "GET /rest/servicedeskapi/servicedesk")
            if not isinstance(data, dict):
                break
            values = list(data.get("values") or [])
            for sd in values:
                pkey = str(sd.get("projectKey") or "").strip().upper()
                if pkey:
                    keys.add(pkey)
            if data.get("isLastPage", True) or not values:
                break
            next_start = start + len(values)
            if next_start <= start:
                break
            start = next_start
        return keys

    def get_jsm_slas_batch(
        self,
        issue_keys: list[str],
        max_workers: int = 4,
    ) -> dict[str, list[dict[str, Any]]]:
        """Fetch JSM SLA metrics concurrently for a list of JSM issue keys."""
        if not issue_keys:
            return {}
        if len(issue_keys) == 1 or max_workers <= 1:
            return {k: self.get_jsm_slas(k) for k in issue_keys}
        out: dict[str, list[dict[str, Any]]] = {}
        with ThreadPoolExecutor(max_workers=min(max_workers, len(issue_keys))) as pool:
            futures = {pool.submit(self.get_jsm_slas, k): k for k in issue_keys}
            for fut, key in futures.items():
                out[key] = fut.result()
        return out

    def get_active_user_count_estimate(self, max_users: int = 2000) -> int | None:
        """Estimate active licensed Jira user count via paginated /users/search.

        Raises JiraAuthError on 401. Returns None on 403 (missing Browse Users permission).
        """
        active_count = 0
        start_at = 0
        page_size = 100
        max_pages = 50

        for _ in range(max_pages):
            resp = self._request(
                "GET",
                "/rest/api/3/users/search",
                params={"startAt": start_at, "maxResults": page_size},
            )
            if resp.status_code == 401:
                _raise_for_error(resp, "GET /rest/api/3/users/search")
            if resp.status_code == 403:
                return None
            if resp.status_code >= 400:
                return None if start_at == 0 else active_count
            users = _parse_json(resp, "GET /rest/api/3/users/search")
            if not isinstance(users, list) or not users:
                break
            active_count += sum(
                1 for u in users if u.get("accountType") == "atlassian" and u.get("active", True)
            )
            if active_count >= max_users:
                return max_users
            if len(users) < page_size:
                break
            start_at += len(users)

        return active_count

    def probe_endpoints(
        self,
        projects: list[str] | None = None,
        include_jsm_slas: bool = False,
    ) -> dict[str, Any]:
        """Run read-only connectivity and permission checks for `jirapipe doctor`."""
        checks: dict[str, dict[str, Any]] = {}
        ok = True

        # 1. Auth & timezone
        try:
            tz = self.get_myself_timezone()
            checks["myself"] = {"ok": True, "timeZone": tz}
        except Exception as exc:
            checks["myself"] = {"ok": False, "error": str(exc)}
            ok = False

        # 2. Fields catalog
        try:
            fields = self.get_fields()
            custom_count = sum(1 for f in fields if str(f.get("id") or "").startswith("customfield_"))
            checks["fields"] = {"ok": True, "total_fields": len(fields), "custom_fields": custom_count}
        except Exception as exc:
            checks["fields"] = {"ok": False, "error": str(exc)}
            ok = False

        # 3. Search JQL probe
        try:
            proj_clauses = ""
            if projects:
                quoted = ", ".join(f'"{p.strip().upper()}"' for p in projects if p.strip())
                if quoted:
                    proj_clauses = f"project in ({quoted}) AND "
            jql = f'{proj_clauses}updated >= "1970-01-01 00:00" ORDER BY updated ASC'
            resp = self._request(
                "POST",
                "/rest/api/3/search/jql",
                json={"jql": jql, "maxResults": 1, "fields": ["summary"]},
            )
            _raise_for_error(resp, "POST /rest/api/3/search/jql")
            data = _parse_json(resp, "POST /rest/api/3/search/jql")
            issues = data.get("issues") if isinstance(data, dict) else []
            checks["search_jql"] = {"ok": True, "sample_count": len(issues or [])}
        except Exception as exc:
            checks["search_jql"] = {"ok": False, "error": str(exc)}
            ok = False

        # 4. Browse Users permission (optional warning, not fatal)
        try:
            resp = self._request("GET", "/rest/api/3/users/search", params={"startAt": 0, "maxResults": 1})
            if resp.status_code == 401:
                _raise_for_error(resp, "GET /rest/api/3/users/search")
            if resp.status_code == 403:
                checks["users_search"] = {
                    "ok": True,
                    "browse_users": False,
                    "note": "Browse Users permission not granted (audit will report Alpha Serve cost as unavailable).",
                }
            elif resp.status_code >= 400:
                checks["users_search"] = {"ok": True, "browse_users": False, "status": resp.status_code}
            else:
                checks["users_search"] = {"ok": True, "browse_users": True}
        except Exception as exc:
            checks["users_search"] = {"ok": False, "error": str(exc)}
            ok = False

        # 5. Optional JSM Service Desk check
        if include_jsm_slas:
            try:
                jsm_keys = sorted(self.get_jsm_project_keys())
                checks["jsm_servicedesk"] = {"ok": True, "jsm_projects": jsm_keys}
            except Exception as exc:
                checks["jsm_servicedesk"] = {"ok": False, "error": str(exc)}
                ok = False

        return {
            "ok": ok,
            "site_url": self.site_url,
            "api_base_url": self.api_base_url,
            "cloud_id": self.cloud_id,
            "checks": checks,
            "contacted_hosts": sorted(self.contacted_hosts),
        }
