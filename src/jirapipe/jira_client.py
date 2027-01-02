"""Jira Cloud REST API v3 client with bounded JQL pagination, 429 backoff, and sub-pagination."""

from __future__ import annotations

import email.utils
import importlib.util
import ipaddress
import json
import math
import os
import random
import re
import socket
import sys
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterator
from urllib.parse import quote, unquote, urljoin, urlparse

import httpcore
import httpx

from jirapipe import __version__
from jirapipe.transform import _MAX_SAFE_STR_INT_BITS, _clean_json_str, _safe_json_dumps, _safe_str

_CLOUD_ID_RE = re.compile(r"\A[a-zA-Z0-9-]{8,128}\Z")
_NUMERIC_LABEL_RE = re.compile(r"\A(?:0[xX][0-9a-fA-F]+|0[0-7]+|[0-9]+)\Z")
_PROJECT_KEY_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\Z")
_MAX_SUBPAGES = 10_000
_MAX_EMPTY_JQL_PAGES = 50

_BLOCKED_IPV6_NETS = (
    ipaddress.IPv6Network("64:ff9b::/96"),       # NAT64
    ipaddress.IPv6Network("64:ff9b:1::/48"),     # Local NAT64
    ipaddress.IPv6Network("::/96"),              # IPv4-compatible IPv6
    ipaddress.IPv6Network("::ffff:0:0:0/96"),    # IPv4-translated
    ipaddress.IPv6Network("2001::/32"),          # Teredo
    ipaddress.IPv6Network("2001:3::/32"),        # AMT
    ipaddress.IPv6Network("2001:20::/28"),       # ORCHIDv2
    ipaddress.IPv6Network("fec0::/10"),          # Deprecated site-local
)
_SIXTOFOUR_NET = ipaddress.IPv6Network("2002::/16")


class JiraApiError(RuntimeError):
    """Raised when Jira Cloud returns a non-retryable HTTP error."""


class JiraAuthError(JiraApiError):
    """Raised when Jira Cloud rejects credentials with HTTP 401."""


class JiraForbiddenError(JiraApiError):
    """Raised when Jira Cloud denies access with HTTP 403."""


def _is_true_flag(val: Any) -> bool:
    return val is True or (isinstance(val, str) and val.strip().lower() == "true")


def _validate_cloud_id(cloud_id: str) -> str:
    cleaned = (cloud_id or "").strip()
    if not _CLOUD_ID_RE.match(cleaned):
        raise ValueError(
            "Invalid cloud_id. Expected 8-128 ASCII letters, digits, or hyphens."
        )
    return cleaned


_DEPRECATED_6TO4_RELAY_NET = ipaddress.IPv4Network("192.88.99.0/24")


def _has_disallowed_unicode_ctrl(s: str) -> bool:
    return any(
        ord(ch) < 32
        or (0x7F <= ord(ch) <= 0x9F)
        or unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"}
        or ch in ("\u034f", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u1806", "\u180b", "\u180c", "\u180d", "\u180f", "\u2024", "\u2065", "\u2800", "\u3164", "\uffa0")
        or "\ufe00" <= ch <= "\ufe0f"
        or "\ufff0" <= ch <= "\ufff8"
        or "\U000e0000" <= ch <= "\U000e0fff"
        or (not ch.isascii() and (not (nf := unicodedata.normalize("NFKC", ch)) or any(c in "./\\:@?#0123456789" for c in nf)))
        for ch in s
    )


def _check_global_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, label: str) -> None:
    target: ipaddress.IPv4Address | ipaddress.IPv6Address = getattr(ip, "ipv4_mapped", None) or ip
    if isinstance(target, ipaddress.IPv6Address):
        for net in _BLOCKED_IPV6_NETS:
            if target in net:
                raise ValueError(f"Jira site_url IPv6 address '{label}' is not permitted.")
        if target in _SIXTOFOUR_NET and target.sixtofour is not None:
            _check_global_ip(target.sixtofour, label)
            return
    if isinstance(target, ipaddress.IPv4Address) and target in _DEPRECATED_6TO4_RELAY_NET:
        raise ValueError(f"Jira site_url IP address '{label}' is not permitted.")
    if (
        not target.is_global
        or target.is_private
        or target.is_loopback
        or target.is_link_local
        or target.is_multicast
        or target.is_reserved
        or target.is_unspecified
    ):
        raise ValueError(f"Jira site_url IP address '{label}' is not permitted.")


def _assert_host_resolves_public(host: str) -> list[str]:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        _check_global_ip(ip, host)
        return [str(ip)]
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for host '{host}': {exc}") from exc
    if not infos:
        raise ValueError(f"DNS resolution returned no addresses for host '{host}'.")
    validated: list[str] = []
    seen: set[str] = set()
    for info in infos:
        addr_str = str(info[4][0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(addr_str)
        except ValueError:
            continue
        _check_global_ip(resolved_ip, f"{host} -> {addr_str}")
        if addr_str not in seen:
            seen.add(addr_str)
            validated.append(addr_str)
    if not validated:
        raise ValueError(f"DNS resolution returned no valid IP addresses for host '{host}'.")
    return validated


class _PublicIPSyncBackend(httpcore.SyncBackend):
    """Fail-closed httpcore network backend that resolves DNS, validates public IPs, and pins the connection."""

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        raw_host = host.strip("[]")
        try:
            ip = ipaddress.ip_address(raw_host)
        except ValueError:
            ip = None
        if ip is not None:
            try:
                _check_global_ip(ip, raw_host)
            except ValueError as exc:
                raise httpcore.ConnectError(str(exc)) from exc
            return super().connect_tcp(
                raw_host,
                port,
                timeout=timeout,
                local_address=local_address,
                socket_options=socket_options,
            )
        try:
            infos = socket.getaddrinfo(raw_host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise httpcore.ConnectError(f"DNS resolution failed for '{raw_host}': {exc}") from exc
        if not infos:
            raise httpcore.ConnectError(f"DNS resolution returned no addresses for '{raw_host}'.")
        validated_ips: list[str] = []
        seen: set[str] = set()
        for info in infos:
            addr_str = str(info[4][0]).split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(addr_str)
            except ValueError:
                continue
            try:
                _check_global_ip(resolved_ip, f"{raw_host} -> {addr_str}")
            except ValueError as exc:
                raise httpcore.ConnectError(str(exc)) from exc
            if addr_str not in seen:
                seen.add(addr_str)
                validated_ips.append(addr_str)
        if not validated_ips:
            raise httpcore.ConnectError(f"DNS resolution returned no valid IPs for '{raw_host}'.")
        last_exc: Exception | None = None
        for ip_str in validated_ips:
            try:
                return super().connect_tcp(
                    ip_str,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except httpcore.ConnectError as exc:
                last_exc = exc
        raise last_exc if last_exc is not None else httpcore.ConnectError(f"Failed connecting to '{raw_host}'.")


def _make_pinned_transport() -> httpx.HTTPTransport:
    transport = httpx.HTTPTransport()
    transport._pool._network_backend = _PublicIPSyncBackend()  # type: ignore[attr-defined]
    return transport


_VALID_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h", "socks4", "socks4a"})


@dataclass(frozen=True)
class _NoProxyRule:
    wildcard_all: bool = False
    host: str = ""
    port: int | None = None
    is_ip: bool = False
    wildcard_only: bool = False
    cidr: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None


class _NoProxyDispatchTransport(httpx.BaseTransport):
    """Routes requests directly or via proxy using the single unified NO_PROXY rule parser."""

    def __init__(
        self,
        proxy_transport: httpx.BaseTransport,
        direct_transport: httpx.BaseTransport,
        rules: list[_NoProxyRule],
    ) -> None:
        self._proxy = proxy_transport
        self._direct = direct_transport
        self._rules = rules

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if _url_matches_no_proxy_rules(str(request.url), self._rules):
            return self._direct.handle_request(request)
        return self._proxy.handle_request(request)

    def close(self) -> None:
        self._proxy.close()


def _parse_env_proxies() -> tuple[dict[str, str], list[str]]:
    proxies: dict[str, str] = {}
    for key, scheme in (
        ("ALL_PROXY", "all"),
        ("all_proxy", "all"),
        ("HTTP_PROXY", "http"),
        ("http_proxy", "http"),
        ("HTTPS_PROXY", "https"),
        ("https_proxy", "https"),
    ):
        raw = os.environ.get(key)
        if not raw:
            continue
        if _has_disallowed_unicode_ctrl(raw) or any(ch.isspace() and ch not in " \t\r\n" for ch in raw):
            raise ValueError(f"Invalid proxy URL configured in {key}: contains control characters.")
        if not raw.strip():
            continue
        url = raw.strip()
        if any(ch.isspace() or ord(ch) < 32 or (0x7F <= ord(ch) <= 0x9F) for ch in url):
            raise ValueError(f"Invalid proxy URL configured in {key}: contains whitespace or control characters.")
        if scheme not in proxies:
            try:
                parsed = urlparse(url)
            except ValueError as exc:
                raise ValueError(f"Invalid proxy URL configured in {key}.") from exc
            pscheme = parsed.scheme.lower()
            if pscheme not in _VALID_PROXY_SCHEMES or not parsed.hostname:
                raise ValueError(f"Invalid proxy URL configured in {key}.")
            try:
                pport = parsed.port
            except ValueError as exc:
                raise ValueError(f"Invalid proxy port configured in {key}.") from exc
            if pport is not None and not (1 <= pport <= 65535):
                raise ValueError(f"Invalid proxy port {pport} configured in {key}.")
            if pscheme.startswith("socks") and importlib.util.find_spec("socksio") is None:
                raise ValueError(
                    "SOCKS proxy configured but 'socksio' is not installed. "
                    "Install socksio or use an http/https proxy."
                )
            proxies[scheme] = url
    np_upper = os.environ.get("NO_PROXY") or ""
    np_lower = os.environ.get("no_proxy") or ""
    np_upper_has_bad_ws = bool(np_upper) and (
        _has_disallowed_unicode_ctrl(np_upper)
        or any(ch.isspace() and ch not in " \t\r\n" for ch in np_upper)
    )
    raw_no_proxy = np_upper if (np_upper.strip() or np_upper_has_bad_ws) else np_lower
    no_proxy = [item.lower() for item in raw_no_proxy.split(",") if item.strip()]
    return proxies, no_proxy


_STRICT_ASCII_HOST_RE = re.compile(
    r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z",
    re.ASCII,
)


def _is_valid_port(s: str) -> bool:
    return (
        1 <= len(s) <= 5
        and s.isascii()
        and s.isdigit()
        and not s.startswith("0")
        and 1 <= int(s) <= 65535
    )


def _parse_no_proxy_rules(raw_entries: list[str]) -> list[_NoProxyRule]:
    rules: list[_NoProxyRule] = []
    for raw in raw_entries:
        if _has_disallowed_unicode_ctrl(raw) or any(ch.isspace() and ch not in " \t\r\n" for ch in raw):
            continue
        entry = raw.strip().lower()
        if not entry:
            continue
        if any(ch.isspace() or ord(ch) < 32 or (0x7F <= ord(ch) <= 0x9F) for ch in entry):
            continue
        if any(ch in entry for ch in ("@", "?", "#", "\\", "%", ";")):
            continue
        if entry == "*":
            rules.append(_NoProxyRule(wildcard_all=True))
            continue
        if "/" in entry:
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                continue
            if net.num_addresses == 1:
                rules.append(_NoProxyRule(host=str(net.network_address), is_ip=True))
            else:
                rules.append(_NoProxyRule(cidr=net))
            continue

        wildcard_only = False
        had_prefix = False
        if entry.startswith("*."):
            wildcard_only = True
            had_prefix = True
            entry = entry[2:]
        elif entry.startswith("."):
            had_prefix = True
            entry = entry[1:]
        if not entry:
            continue

        port: int | None = None
        host_part = entry
        if entry.startswith("["):
            if had_prefix:
                continue
            end_b = entry.find("]")
            if end_b == -1:
                continue
            host_part = entry[1:end_b]
            tail = entry[end_b + 1 :]
            if tail:
                if not tail.startswith(":") or not _is_valid_port(tail[1:]):
                    continue
                port = int(tail[1:])
            try:
                ip = ipaddress.ip_address(host_part)
            except ValueError:
                continue
            rules.append(_NoProxyRule(host=str(ip), port=port, is_ip=True))
            continue

        if entry.count(":") >= 2:
            if had_prefix:
                continue
            try:
                ip = ipaddress.ip_address(entry)
            except ValueError:
                continue
            rules.append(_NoProxyRule(host=str(ip), is_ip=True))
            continue

        if entry.count(":") == 1:
            h_cand, p_cand = entry.rsplit(":", 1)
            if not _is_valid_port(p_cand):
                continue
            port = int(p_cand)
            host_part = h_cand

        host_part = host_part.strip().lower()
        if ".." in host_part:
            continue
        if host_part.endswith("."):
            host_part = host_part[:-1]
        if (
            not host_part
            or "*" in host_part
            or ".." in host_part
            or host_part.startswith(".")
            or any(ch.isspace() for ch in host_part)
        ):
            continue
        if not host_part.isascii():
            try:
                host_part = host_part.encode("idna").decode("ascii").lower()
            except UnicodeError:
                continue
            if ".." in host_part:
                continue
            if host_part.endswith("."):
                host_part = host_part[:-1]
            if not host_part or "*" in host_part or ".." in host_part or host_part.startswith("."):
                continue
        try:
            ip = ipaddress.ip_address(host_part)
            if had_prefix:
                continue
            rules.append(_NoProxyRule(host=str(ip), port=port, is_ip=True))
        except ValueError:
            if not _STRICT_ASCII_HOST_RE.match(host_part):
                continue
            rules.append(
                _NoProxyRule(
                    host=host_part,
                    port=port,
                    is_ip=False,
                    wildcard_only=wildcard_only,
                )
            )
    return rules


def _url_matches_no_proxy_rules(target_url: str, rules: list[_NoProxyRule]) -> bool:
    if not rules:
        return False
    try:
        parsed = urlparse(target_url)
    except ValueError:
        return False
    raw_host = (parsed.hostname or "").rstrip(".").lower()
    if not raw_host:
        return False
    if not raw_host.isascii():
        try:
            raw_host = raw_host.encode("idna").decode("ascii").rstrip(".").lower()
        except UnicodeError:
            return False
    try:
        target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(raw_host)
        norm_host = str(target_ip)
    except ValueError:
        if not _STRICT_ASCII_HOST_RE.match(raw_host):
            return False
        target_ip = None
        norm_host = raw_host
    scheme = parsed.scheme.lower()
    try:
        raw_port = parsed.port
    except ValueError:
        raw_port = None
    eff_port = raw_port if raw_port is not None else (443 if scheme == "https" else (80 if scheme == "http" else None))

    for rule in rules:
        if rule.wildcard_all:
            return True
        if rule.port is not None and rule.port != eff_port:
            continue
        if rule.cidr is not None:
            if target_ip is not None and target_ip in rule.cidr:
                return True
            continue
        if rule.is_ip:
            if target_ip is not None and norm_host == rule.host:
                return True
            continue
        if rule.wildcard_only:
            if norm_host.endswith("." + rule.host):
                return True
        elif norm_host == rule.host or norm_host.endswith("." + rule.host):
            return True
    return False


def _host_matches_no_proxy(host: str, port: int | None, no_proxy: list[str]) -> bool:
    rules = _parse_no_proxy_rules(no_proxy)
    if not host or not rules:
        return False
    eff_host = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    eff_port = port if port is not None else 443
    return _url_matches_no_proxy_rules(f"https://{eff_host}:{eff_port}/", rules)


def _proxy_url_for_target(target_url: str) -> str | None:
    proxies, no_proxy = _parse_env_proxies()
    if not proxies:
        return None
    rules = _parse_no_proxy_rules(no_proxy)
    if _url_matches_no_proxy_rules(target_url, rules):
        return None
    try:
        parsed = urlparse(target_url)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme == "https" and "https" in proxies:
        return proxies["https"]
    if scheme == "http" and "http" in proxies:
        return proxies["http"]
    return proxies.get("all")


def _build_client_transport_kwargs(transport: httpx.BaseTransport | None) -> dict[str, Any]:
    if transport is not None:
        return {"transport": transport}
    pinned = _make_pinned_transport()
    proxies, no_proxy = _parse_env_proxies()
    rules = _parse_no_proxy_rules(no_proxy)
    if not proxies or any(r.wildcard_all for r in rules):
        return {"transport": pinned}

    def _wrap(proxy_url: str) -> httpx.BaseTransport:
        pt = httpx.HTTPTransport(proxy=proxy_url)
        return _NoProxyDispatchTransport(pt, pinned, rules) if rules else pt

    mounts: dict[str, httpx.BaseTransport] = {}
    if "all" in proxies:
        mounts["all://"] = _wrap(proxies["all"])
    if "http" in proxies:
        mounts["http://"] = _wrap(proxies["http"])
    if "https" in proxies:
        mounts["https://"] = _wrap(proxies["https"])
    for rule in rules:
        if rule.cidr is not None or rule.port in (80, 443):
            continue
        url_host = f"[{rule.host}]" if (rule.is_ip and ":" in rule.host) else rule.host
        port_sfx = f":{rule.port}" if rule.port is not None else ""
        if rule.is_ip:
            mounts[f"all://{url_host}{port_sfx}"] = pinned
        elif rule.wildcard_only:
            mounts[f"all://*.{url_host}{port_sfx}"] = pinned
        else:
            mounts[f"all://{url_host}{port_sfx}"] = pinned
            mounts[f"all://*.{url_host}{port_sfx}"] = pinned
    return {"transport": pinned, "mounts": mounts}


def _validate_site_url(site_url: str, *, resolve_dns: bool = False) -> str:
    raw_in = site_url or ""
    if _has_disallowed_unicode_ctrl(raw_in) or any(ch.isspace() and ch not in " \t\r\n" for ch in raw_in):
        raise ValueError("Jira site_url must not contain control characters.")
    raw = raw_in.strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 or (0x7F <= ord(ch) <= 0x9F) for ch in raw):
        raise ValueError("Jira site_url must not be empty or contain whitespace.")
    if any(ch in raw for ch in ("\\", "%", ";", "?", "#")):
        raise ValueError("Jira site_url must not contain backslash, percent-encoding, semicolon, query, or fragment.")
    try:
        parsed = urlparse(raw)
    except ValueError as exc:
        raise ValueError("Jira site_url is not a valid URL.") from exc
    if parsed.scheme.lower() != "https":
        raise ValueError("Jira site_url must use https:// scheme.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Jira site_url must not contain embedded userinfo credentials.")
    if parsed.query or parsed.fragment or parsed.params:
        raise ValueError("Jira site_url must not contain query parameters or fragments.")
    if parsed.path not in ("", "/"):
        raise ValueError("Jira site_url must not include a URL path.")
    if parsed.netloc.endswith(":"):
        raise ValueError("Jira site_url has an empty port.")
    if re.search(r":0\d+$", parsed.netloc):
        raise ValueError("Jira site_url must not use a leading-zero port.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Jira site_url has an invalid port.") from exc
    if port is not None and port != 443:
        raise ValueError(f"Jira site_url port {port} is not permitted; only HTTPS port 443 is allowed.")

    raw_host = (parsed.hostname or "").lower()
    if raw_host.endswith(".."):
        raise ValueError("Jira site_url must include a valid hostname.")
    is_ipv6 = ":" in raw_host
    if is_ipv6:
        host = raw_host[:-1] if raw_host.endswith(".") else raw_host
        if not host or any(ch in host for ch in ("\\", "%", ";")):
            raise ValueError("Jira site_url must include a valid hostname.")
    else:
        if not raw_host or any(ch in raw_host for ch in ("\\", "%", ";")):
            raise ValueError("Jira site_url must include a valid hostname.")
        # Normalize IDNA/fullwidth dots (e.g. U+3002, U+FF0E) BEFORE stripping any single trailing dot.
        try:
            idna_host = raw_host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError(f"Jira site_url host '{raw_host}' is not a valid hostname.") from exc
        if idna_host.endswith(".."):
            raise ValueError(f"Jira site_url host '{raw_host}' is not a valid hostname.")
        host = idna_host[:-1] if idna_host.endswith(".") else idna_host
        if len(host) > 253:
            raise ValueError(f"Jira site_url host '{host}' exceeds maximum hostname length.")
        if any(ord(ch) < 32 or ch.isspace() for ch in host):
            raise ValueError(f"Jira site_url host '{host}' contains invalid characters.")

    if (
        host == "localhost"
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
        or host.endswith(".arpa")
    ):
        raise ValueError(f"Jira site_url host '{host}' is not permitted.")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        _check_global_ip(ip, host)
    else:
        if not _STRICT_ASCII_HOST_RE.match(host):
            raise ValueError(f"Jira site_url host '{host}' contains invalid characters.")
        if "." not in host:
            raise ValueError(f"Jira site_url host '{host}' is not permitted.")
        labels = host.split(".")
        if all(_NUMERIC_LABEL_RE.match(lbl) for lbl in labels if lbl):
            raise ValueError(f"Jira site_url host '{host}' is not a valid public hostname.")
        if resolve_dns:
            _assert_host_resolves_public(host)

    if is_ipv6:
        return f"https://[{ip}]" if ip is not None else f"https://[{host}]"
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
    actual_port = parsed.port if parsed.port is not None else 443
    exp_port = expected_port if expected_port is not None else 443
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
        or "\\" in path
        or _has_disallowed_unicode_ctrl(path)
        or any(ch.isspace() or 0xD800 <= ord(ch) <= 0xDFFF for ch in path)
    ):
        raise JiraApiError(f"Refusing unsafe API path: {path!r}")
    path_only = path.split("?", 1)[0]
    low_path = path_only.lower()
    if "%2f" in low_path or "%5c" in low_path:
        raise JiraApiError(f"Refusing encoded path separator in API path: {path!r}")
    candidate = path_only
    for _ in range(10):
        if "\\" in candidate or _has_disallowed_unicode_ctrl(candidate) or any(ch.isspace() or 0xD800 <= ord(ch) <= 0xDFFF for ch in candidate):
            raise JiraApiError(f"Refusing unsafe decoded API path: {path!r}")
        for seg in candidate.split("/"):
            base_seg = seg.split(";", 1)[0]
            if seg in (".", "..") or base_seg in (".", "..") or seg.startswith("..;"):
                raise JiraApiError(f"Refusing traversal segment in API path: {path!r}")
        decoded = unquote(candidate)
        if decoded == candidate:
            break
        if "%2f" in decoded.lower() or "%5c" in decoded.lower():
            raise JiraApiError(f"Refusing double-encoded path separator in API path: {path!r}")
        candidate = decoded
    else:
        if unquote(candidate) != candidate:
            raise JiraApiError(f"Refusing excessively percent-encoded API path: {path!r}")
    if "\\" in candidate or _has_disallowed_unicode_ctrl(candidate) or any(ch.isspace() or 0xD800 <= ord(ch) <= 0xDFFF for ch in candidate):
        raise JiraApiError(f"Refusing unsafe decoded API path: {path!r}")
    for seg in candidate.split("/"):
        base_seg = seg.split(";", 1)[0]
        if seg in (".", "..") or base_seg in (".", "..") or seg.startswith("..;"):
            raise JiraApiError(f"Refusing traversal segment in API path: {path!r}")
    return path


def _validate_issue_ref(issue_key: Any) -> str:
    raw_full = "" if issue_key is None else _safe_str(issue_key)
    if _has_disallowed_unicode_ctrl(raw_full) or any(0xD800 <= ord(ch) <= 0xDFFF for ch in raw_full):
        raise JiraApiError(f"Invalid issue reference: {raw_full!r}")
    raw = raw_full.strip()
    if (
        not raw
        or raw in (".", "..")
        or "/" in raw
        or "\\" in raw
        or any(ord(ch) < 32 or (0x7F <= ord(ch) <= 0x9F) or (0xD800 <= ord(ch) <= 0xDFFF) for ch in raw)
    ):
        raise JiraApiError(f"Invalid issue reference: {raw_full!r}")
    return quote(raw, safe="")


def _parse_int(val: Any, default: int) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        if isinstance(val, float) and not math.isfinite(val):
            return default
        res = int(val)
        return res if res.bit_length() <= _MAX_SAFE_STR_INT_BITS else default
    except (TypeError, ValueError, OverflowError):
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


def _validate_projects_local(projects: list[str] | None) -> list[str]:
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
        self._transport = transport
        uses_proxy = (transport is None) and bool(_proxy_url_for_target((site_url or "").strip()))
        self.site_url = _validate_site_url(site_url, resolve_dns=(transport is None and not uses_proxy))
        self.max_retries = max_retries
        self._sleep = sleep_fn
        self._timeout = timeout
        self._hosts_lock = threading.Lock()
        self.contacted_hosts: set[str] = set()
        self._cloud_id_verified = False

        if cloud_id is not None and not cloud_id.strip():
            raise ValueError("cloud_id must not be blank or whitespace.")
        resolved_cloud_id = _validate_cloud_id(cloud_id) if cloud_id is not None else None
        if scoped_token and not resolved_cloud_id:
            resolved_cloud_id = self._discover_cloud_id(
                self.site_url, timeout=timeout, transport=transport
            )
            self._cloud_id_verified = True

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
            follow_redirects=False,
            **_build_client_transport_kwargs(transport),
        )

    def _record_host(self, url_str: str | None) -> None:
        if not url_str:
            return
        host = (urlparse(str(url_str)).hostname or "").rstrip(".").lower()
        if host:
            with self._hosts_lock:
                self.contacted_hosts.add(host)

    def _record_proxy_host(self, target_url: str | None) -> None:
        if self._transport is not None or not target_url:
            return
        proxy_url = _proxy_url_for_target(target_url)
        if proxy_url:
            self._record_host(proxy_url)

    def _discover_cloud_id(
        self,
        site_url: str,
        timeout: float,
        transport: httpx.BaseTransport | None,
    ) -> str:
        parsed_site = urlparse(site_url)
        expected_host = (parsed_site.hostname or "").rstrip(".").lower()
        expected_port = parsed_site.port
        resp: httpx.Response | None = None
        with httpx.Client(
            base_url=site_url,
            timeout=timeout,
            follow_redirects=False,
            **_build_client_transport_kwargs(transport),
        ) as probe:
            for attempt in range(self.max_retries + 1):
                try:
                    resp = probe.get("/_edge/tenant_info")
                    self._record_host(str(resp.url))
                    self._record_proxy_host(str(resp.url))
                except (httpx.UnsupportedProtocol, httpx.InvalidURL, httpx.TooManyRedirects) as exc:
                    raise JiraApiError(
                        f"GET {site_url}/_edge/tenant_info failed ({type(exc).__name__}: {exc})"
                    ) from exc
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    self._record_host(site_url)
                    self._record_proxy_host(site_url)
                    if attempt >= self.max_retries:
                        raise JiraApiError(
                            f"GET {site_url}/_edge/tenant_info failed after {self.max_retries + 1} attempts "
                            f"({type(exc).__name__}: {exc})"
                        ) from exc
                    self._sleep(self._compute_backoff(None, attempt))
                    continue
                if resp.status_code == 429 or 500 <= resp.status_code < 600:
                    if attempt >= self.max_retries:
                        raise JiraApiError(
                            f"GET {site_url}/_edge/tenant_info failed after {self.max_retries + 1} attempts "
                            f"(HTTP {resp.status_code}): {resp.text[:200]}"
                        )
                    self._sleep(self._compute_backoff(resp, attempt))
                    continue
                break
        if resp is None:
            raise JiraApiError(f"GET {site_url}/_edge/tenant_info exhausted retries.")
        if 300 <= resp.status_code < 400:
            raise JiraApiError(
                f"Unexpected redirect ({resp.status_code}) from {site_url}/_edge/tenant_info."
            )
        _enforce_same_host(str(resp.url), expected_host, expected_port)
        if resp.status_code >= 400:
            _raise_for_error(resp, f"GET {site_url}/_edge/tenant_info")
        data = _parse_json(resp, f"GET {site_url}/_edge/tenant_info")
        cid_raw = _safe_str((data if isinstance(data, dict) else {}).get("cloudId") or "").strip()
        if not cid_raw:
            raise JiraApiError(f"Missing cloudId in {site_url}/_edge/tenant_info response.")
        try:
            return _validate_cloud_id(cid_raw)
        except ValueError as exc:
            raise JiraApiError(f"Invalid cloudId returned by {site_url}/_edge/tenant_info.") from exc

    def verify_cloud_id_binding(self) -> None:
        """Verify that an explicit cloud_id belongs to self.site_url (cached per client)."""
        if not self.cloud_id or self._cloud_id_verified:
            return
        discovered = self._discover_cloud_id(
            self.site_url, timeout=self._timeout, transport=self._transport
        )
        if discovered.lower() != self.cloud_id.lower():
            raise JiraApiError(
                f"Provided --cloud-id '{self.cloud_id}' does not match tenant cloudId "
                f"'{discovered}' for site '{self.site_url}'."
            )
        self._cloud_id_verified = True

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
                self._record_proxy_host(str(resp.url))
            except (httpx.UnsupportedProtocol, httpx.InvalidURL, httpx.TooManyRedirects) as exc:
                raise JiraApiError(
                    f"Jira API {method} {safe_path} failed ({type(exc).__name__}: {exc})"
                ) from exc
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                self._record_host(self.api_base_url)
                self._record_proxy_host(target_url)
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
                rs_clean = reset_hdr.strip()
                parsed_reset: float | None = None
                try:
                    reset_val = float(rs_clean)
                    if math.isfinite(reset_val):
                        if reset_val > 1e12:
                            reset_val = reset_val / 1000.0
                        delta = reset_val - time.time()
                        if math.isfinite(delta) and delta > 0:
                            parsed_reset = delta
                except ValueError:
                    iso_cand = rs_clean[:-1] + "+00:00" if rs_clean[-1:] in ("Z", "z") else rs_clean
                    try:
                        dt = datetime.fromisoformat(iso_cand)
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        delta = (dt - datetime.now(timezone.utc)).total_seconds()
                        if math.isfinite(delta) and delta > 0:
                            parsed_reset = delta
                    except (ValueError, OverflowError):
                        parsed_reset = None
                if parsed_reset is not None:
                    return max(0.5, min(300.0, parsed_reset))

        base = min(60.0, 2.0**attempt)
        jitter = random.uniform(0.0, 0.5)
        return base + jitter

    def get_myself_timezone(self) -> str:
        resp = self._request("GET", "/rest/api/3/myself")
        _raise_for_error(resp, "GET /rest/api/3/myself")
        data = _parse_json(resp, "GET /rest/api/3/myself")
        return _safe_str((data if isinstance(data, dict) else {}).get("timeZone") or "UTC")

    def get_fields(self) -> list[dict[str, Any]]:
        resp = self._request("GET", "/rest/api/3/field")
        _raise_for_error(resp, "GET /rest/api/3/field")
        data = _parse_json(resp, "GET /rest/api/3/field")
        if not isinstance(data, list):
            return []
        return [f for f in data if isinstance(f, dict)]

    def iter_issues_jql(
        self,
        jql: str,
        expand_changelog: bool = True,
        page_size: int = 100,
    ) -> Iterator[dict[str, Any]]:
        """Iterate issues from POST /rest/api/3/search/jql using nextPageToken pagination."""
        next_token: str | None = None
        seen_tokens: set[str] = set()
        empty_pages = 0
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
            raw_issues = data.get("issues")
            if raw_issues is None:
                issues: list[Any] = []
            elif isinstance(raw_issues, list):
                issues = [i for i in raw_issues if isinstance(i, dict)]
            else:
                raise JiraApiError("POST /rest/api/3/search/jql returned non-list 'issues' field.")

            if issues:
                empty_pages = 0
                for issue in issues:
                    yield issue
            else:
                empty_pages += 1

            raw_next = data.get("nextPageToken")
            next_token = _safe_str(raw_next) if raw_next else None
            is_last = _is_true_flag(data.get("isLast"))
            if is_last or not next_token:
                break
            if empty_pages >= _MAX_EMPTY_JQL_PAGES:
                raise JiraApiError(
                    f"Jira search pagination returned {_MAX_EMPTY_JQL_PAGES} consecutive empty pages; aborting."
                )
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
        inline_histories: list[dict[str, Any]] = []
        expected_total = 0
        if isinstance(inline_changelog, dict):
            raw_h = inline_changelog.get("histories")
            if isinstance(raw_h, list):
                inline_histories = [h for h in raw_h if isinstance(h, dict)]
            expected_total = _parse_int(inline_changelog.get("total"), len(inline_histories))
            if expected_total <= len(inline_histories):
                return inline_histories

        safe_ref = _validate_issue_ref(issue_key)
        all_histories: list[dict[str, Any]] = []
        seen_hist_ids: set[str] = set()
        seen_hist_sigs: set[str] = set()
        start_at = 0
        max_results = 100
        for page_idx in range(_MAX_SUBPAGES):
            resp = self._request(
                "GET",
                f"/rest/api/3/issue/{safe_ref}/changelog",
                params={"startAt": start_at, "maxResults": max_results},
            )
            if resp.status_code == 401:
                _raise_for_error(resp, f"GET /rest/api/3/issue/{issue_key}/changelog")
            if resp.status_code in (403, 404):
                print(
                    f"[JiraPipe] WARNING: Returning partial/inline changelog for issue '{issue_key}' (HTTP {resp.status_code}).",
                    file=sys.stderr,
                )
                return all_histories if all_histories else inline_histories
            _raise_for_error(resp, f"GET /rest/api/3/issue/{issue_key}/changelog")
            data = _parse_json(resp, f"GET /rest/api/3/issue/{issue_key}/changelog")
            if not isinstance(data, dict):
                print(
                    f"[JiraPipe] WARNING: Non-object changelog page for issue '{issue_key}'; stopping sub-pagination.",
                    file=sys.stderr,
                )
                break
            raw_vals = data.get("values")
            values = [v for v in raw_vals if isinstance(v, dict)] if isinstance(raw_vals, list) else []
            page_ids: list[str] = []
            idless_entries: list[tuple[str, dict[str, Any]]] = []
            item_occ: dict[str, int] = {}
            tagged_values: list[tuple[str, str, dict[str, Any]]] = []
            for v in values:
                pid = _clean_json_str(_safe_str(v["id"])).strip() if v.get("id") is not None else ""
                if pid:
                    page_ids.append(pid)
                    tagged_values.append(("id", pid, v))
                else:
                    s_item = _safe_json_dumps(v, sort_keys=True)
                    occ = item_occ.get(s_item, 0)
                    item_occ[s_item] = occ + 1
                    sig_key = f"{occ}:{s_item}"
                    idless_entries.append((sig_key, v))
                    tagged_values.append(("sig", sig_key, v))
            if tagged_values:
                all_ids_seen = all(pid in seen_hist_ids for pid in page_ids)
                all_sigs_seen = all(sk in seen_hist_sigs for sk, _ in idless_entries)
                if all_ids_seen and all_sigs_seen:
                    label = "Repeated changelog page" if page_ids else "Repeated id-less changelog page"
                    print(
                        f"[JiraPipe] WARNING: {label} detected for issue '{issue_key}'; stopping sub-pagination.",
                        file=sys.stderr,
                    )
                    break
                fresh_vals: list[dict[str, Any]] = []
                for kind, key, v in tagged_values:
                    if kind == "id":
                        if key in seen_hist_ids:
                            continue
                        seen_hist_ids.add(key)
                        fresh_vals.append(v)
                    else:
                        if key in seen_hist_sigs:
                            continue
                        seen_hist_sigs.add(key)
                        fresh_vals.append(v)
                all_histories.extend(fresh_vals)
            if "total" in data and data.get("total") is not None:
                total = _parse_int(data.get("total"), expected_total or len(all_histories))
            elif expected_total > len(all_histories):
                total = expected_total
            else:
                total = len(all_histories) + 1 if len(values) >= max_results else len(all_histories)
            if _is_true_flag(data.get("isLast")) or len(all_histories) >= total or not values:
                break
            next_start = start_at + len(values)
            if next_start <= start_at:
                break
            start_at = next_start
            if page_idx == _MAX_SUBPAGES - 1:
                print(
                    f"[JiraPipe] WARNING: Reached max changelog sub-pages ({_MAX_SUBPAGES}) for '{issue_key}'.",
                    file=sys.stderr,
                )
        return all_histories

    def get_full_worklogs(
        self,
        issue_key: str,
        inline_worklog: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Return full issue worklogs, paginating if > inline maxResults."""
        inline_wls: list[dict[str, Any]] = []
        expected_total = 0
        if isinstance(inline_worklog, dict):
            raw_w = inline_worklog.get("worklogs")
            if isinstance(raw_w, list):
                inline_wls = [w for w in raw_w if isinstance(w, dict)]
            expected_total = _parse_int(inline_worklog.get("total"), len(inline_wls))
            if expected_total <= len(inline_wls):
                return inline_wls

        safe_ref = _validate_issue_ref(issue_key)
        all_worklogs: list[dict[str, Any]] = []
        seen_wl_ids: set[str] = set()
        seen_wl_sigs: set[str] = set()
        start_at = 0
        max_results = 100
        for page_idx in range(_MAX_SUBPAGES):
            resp = self._request(
                "GET",
                f"/rest/api/3/issue/{safe_ref}/worklog",
                params={"startAt": start_at, "maxResults": max_results},
            )
            if resp.status_code == 401:
                _raise_for_error(resp, f"GET /rest/api/3/issue/{issue_key}/worklog")
            if resp.status_code in (403, 404):
                print(
                    f"[JiraPipe] WARNING: Returning partial/inline worklogs for issue '{issue_key}' (HTTP {resp.status_code}).",
                    file=sys.stderr,
                )
                return all_worklogs if all_worklogs else inline_wls
            _raise_for_error(resp, f"GET /rest/api/3/issue/{issue_key}/worklog")
            data = _parse_json(resp, f"GET /rest/api/3/issue/{issue_key}/worklog")
            if not isinstance(data, dict):
                print(
                    f"[JiraPipe] WARNING: Non-object worklog page for issue '{issue_key}'; stopping sub-pagination.",
                    file=sys.stderr,
                )
                break
            raw_vals = data.get("worklogs")
            values = [v for v in raw_vals if isinstance(v, dict)] if isinstance(raw_vals, list) else []
            page_ids: list[str] = []
            idless_entries: list[tuple[str, dict[str, Any]]] = []
            item_occ: dict[str, int] = {}
            tagged_values: list[tuple[str, str, dict[str, Any]]] = []
            for v in values:
                pid = _clean_json_str(_safe_str(v["id"])).strip() if v.get("id") is not None else ""
                if pid:
                    page_ids.append(pid)
                    tagged_values.append(("id", pid, v))
                else:
                    s_item = _safe_json_dumps(v, sort_keys=True)
                    occ = item_occ.get(s_item, 0)
                    item_occ[s_item] = occ + 1
                    sig_key = f"{occ}:{s_item}"
                    idless_entries.append((sig_key, v))
                    tagged_values.append(("sig", sig_key, v))
            if tagged_values:
                all_ids_seen = all(pid in seen_wl_ids for pid in page_ids)
                all_sigs_seen = all(sk in seen_wl_sigs for sk, _ in idless_entries)
                if all_ids_seen and all_sigs_seen:
                    label = "Repeated worklog page" if page_ids else "Repeated id-less worklog page"
                    print(
                        f"[JiraPipe] WARNING: {label} detected for issue '{issue_key}'; stopping sub-pagination.",
                        file=sys.stderr,
                    )
                    break
                fresh_vals: list[dict[str, Any]] = []
                for kind, key, v in tagged_values:
                    if kind == "id":
                        if key in seen_wl_ids:
                            continue
                        seen_wl_ids.add(key)
                        fresh_vals.append(v)
                    else:
                        if key in seen_wl_sigs:
                            continue
                        seen_wl_sigs.add(key)
                        fresh_vals.append(v)
                all_worklogs.extend(fresh_vals)
            if "total" in data and data.get("total") is not None:
                total = _parse_int(data.get("total"), expected_total or len(all_worklogs))
            elif expected_total > len(all_worklogs):
                total = expected_total
            else:
                total = len(all_worklogs) + 1 if len(values) >= max_results else len(all_worklogs)
            if len(all_worklogs) >= total or not values:
                break
            next_start = start_at + len(values)
            if next_start <= start_at:
                break
            start_at = next_start
            if page_idx == _MAX_SUBPAGES - 1:
                print(
                    f"[JiraPipe] WARNING: Reached max worklog sub-pages ({_MAX_SUBPAGES}) for '{issue_key}'.",
                    file=sys.stderr,
                )
        return all_worklogs

    def get_jsm_slas(self, issue_key: str) -> list[dict[str, Any]]:
        """Fetch JSM SLA metrics for a service request; returns [] cleanly for non-JSM issues."""
        safe_ref = _validate_issue_ref(issue_key)
        all_slas: list[dict[str, Any]] = []
        seen_sla_sigs: set[tuple[Any, ...]] = set()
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
                if all_slas:
                    print(
                        f"[JiraPipe] WARNING: Returning partial SLA rows for issue '{issue_key}' (HTTP {resp.status_code}).",
                        file=sys.stderr,
                    )
                    return all_slas
                return []
            _raise_for_error(resp, f"GET /rest/servicedeskapi/request/{issue_key}/sla")
            data = _parse_json(resp, f"GET /rest/servicedeskapi/request/{issue_key}/sla")
            if not isinstance(data, dict):
                break
            raw_vals = data.get("values")
            values = [v for v in raw_vals if isinstance(v, dict)] if isinstance(raw_vals, list) else []
            page_sig = tuple(
                _clean_json_str(_safe_str(v.get("id") if v.get("id") is not None else v.get("name") or ""))
                for v in values
            )
            if page_sig and page_sig in seen_sla_sigs:
                print(
                    f"[JiraPipe] WARNING: Repeated SLA page detected for issue '{issue_key}'; stopping sub-pagination.",
                    file=sys.stderr,
                )
                break
            if page_sig:
                seen_sla_sigs.add(page_sig)
            all_slas.extend(values)
            is_last = _is_true_flag(data.get("isLastPage")) if "isLastPage" in data else True
            if is_last or not values:
                break
            next_start = start + len(values)
            if next_start <= start:
                break
            start = next_start
        return all_slas

    def get_jsm_project_keys(self) -> set[str] | None:
        """Fetch Jira Service Management project keys upfront to skip Software projects during SLA lookup.

        Returns empty set() on 404 (JSM not installed). Returns None on 403 (cannot enumerate desks).
        """
        keys: set[str] = set()
        seen_sd_sigs: set[tuple[str, ...]] = set()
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
            if resp.status_code == 404:
                if start == 0:
                    return set()
                print(
                    "[JiraPipe] WARNING: JSM service desk page returned HTTP 404; falling back to per-issue SLA probes.",
                    file=sys.stderr,
                )
                return None
            if resp.status_code == 403:
                print(
                    "[JiraPipe] WARNING: Cannot list JSM service desks (HTTP 403); falling back to per-issue SLA probes.",
                    file=sys.stderr,
                )
                return None
            if resp.status_code >= 400:
                print(
                    f"[JiraPipe] WARNING: JSM service desk lookup returned HTTP {resp.status_code}; falling back to per-issue SLA probes.",
                    file=sys.stderr,
                )
                return None
            data = _parse_json(resp, "GET /rest/servicedeskapi/servicedesk")
            if not isinstance(data, dict):
                print(
                    "[JiraPipe] WARNING: Non-object JSM service desk page; falling back to per-issue SLA probes.",
                    file=sys.stderr,
                )
                return None
            raw_vals = data.get("values")
            if raw_vals is not None and not isinstance(raw_vals, list):
                print(
                    "[JiraPipe] WARNING: Non-list JSM service desk 'values'; falling back to per-issue SLA probes.",
                    file=sys.stderr,
                )
                return None
            values = [v for v in raw_vals if isinstance(v, dict)] if isinstance(raw_vals, list) else []
            page_sig = tuple(
                _clean_json_str(_safe_str(sd.get("id") if sd.get("id") is not None else sd.get("projectKey") or ""))
                for sd in values
            )
            if page_sig and page_sig in seen_sd_sigs:
                print(
                    "[JiraPipe] WARNING: Repeated JSM service desk page detected; stopping sub-pagination.",
                    file=sys.stderr,
                )
                break
            if page_sig:
                seen_sd_sigs.add(page_sig)
            for sd in values:
                pkey = _clean_json_str(_safe_str(sd.get("projectKey") or "")).strip().upper()
                if pkey:
                    keys.add(pkey)
            is_last = _is_true_flag(data.get("isLastPage")) if "isLastPage" in data else True
            if is_last or not values:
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
        seen_account_ids: set[str] = set()
        seen_page_sigs: set[str] = set()
        start_at = 0
        page_size = 100
        max_pages = 200
        prev_page_len: int | None = None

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
            page_ids = [
                aid
                for aid in (
                    _safe_str(u.get("accountId") or "").strip()
                    for u in users
                    if isinstance(u, dict)
                )
                if aid
            ]
            if page_ids:
                if all(aid in seen_account_ids for aid in page_ids):
                    break
            else:
                sig = _safe_json_dumps(users, sort_keys=True)
                if sig in seen_page_sigs:
                    break
                seen_page_sigs.add(sig)
            for u in users:
                if not isinstance(u, dict):
                    continue
                aid = _safe_str(u.get("accountId") or "").strip()
                if aid:
                    if aid in seen_account_ids:
                        continue
                    seen_account_ids.add(aid)
                if u.get("accountType") == "atlassian" and u.get("active", True):
                    active_count += 1
            if active_count >= max_users:
                return max_users
            start_at += len(users)
            # Jira Cloud caps /users/search at 50 even when maxResults=100 is requested.
            if len(users) < 50:
                break
            if prev_page_len is not None and len(users) < prev_page_len:
                break
            prev_page_len = len(users)

        return active_count

    def probe_endpoints(
        self,
        projects: list[str] | None = None,
        include_jsm_slas: bool = False,
    ) -> dict[str, Any]:
        """Run read-only connectivity and permission checks for `jirapipe doctor`."""
        if self.cloud_id:
            self.verify_cloud_id_binding()
        checks: dict[str, dict[str, Any]] = {}
        ok = True

        try:
            tz = self.get_myself_timezone()
            checks["myself"] = {"ok": True, "timeZone": tz}
        except Exception as exc:
            checks["myself"] = {"ok": False, "error": str(exc)}
            ok = False

        try:
            fields = self.get_fields()
            custom_count = sum(1 for f in fields if _safe_str(f.get("id") or "").startswith("customfield_"))
            checks["fields"] = {"ok": True, "total_fields": len(fields), "custom_fields": custom_count}
        except Exception as exc:
            checks["fields"] = {"ok": False, "error": str(exc)}
            ok = False

        try:
            proj_list = _validate_projects_local(projects)
            proj_clauses = ""
            if proj_list:
                quoted = ", ".join(f'"{p}"' for p in proj_list)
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

        if include_jsm_slas:
            try:
                jsm_keys = self.get_jsm_project_keys()
                if jsm_keys is None:
                    checks["jsm_servicedesk"] = {
                        "ok": True,
                        "jsm_projects": None,
                        "note": "Service Desk listing returned HTTP 403; sync will probe SLAs per issue.",
                    }
                else:
                    checks["jsm_servicedesk"] = {"ok": True, "jsm_projects": sorted(jsm_keys)}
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
