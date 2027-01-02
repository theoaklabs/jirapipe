"""Zero-network offline Ed25519 license verification for JiraPipe."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DEFAULT_PUBLIC_KEY_B64 = "ydyNCF2o6VMcxg3bX1bh_9gq8g-5ka9hiwoUfP5NMIg"
_B64URL_STRICT_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")


class LicenseError(ValueError):
    """Raised when a supplied JiraPipe license key is malformed, invalid, or expired."""


@dataclass(frozen=True)
class LicenseEntitlements:
    tier: str
    org: str
    max_issues: int | None
    audit: bool
    changelog_history: bool
    customfield_ddl: bool
    jsm_slas: bool
    expires_at: str | None = None
    site: str | None = None
    allowed_destinations: tuple[str, ...] = ("parquet", "s3", "postgres", "bigquery", "snowflake")
    days_until_expiry: int | None = None
    sites: tuple[str, ...] = ()
    max_sites: int | None = 1
    license_fingerprint: str | None = None


ALL_DESTINATIONS: tuple[str, ...] = ("parquet", "s3", "postgres", "bigquery", "snowflake")
STARTER_DESTINATIONS: tuple[str, ...] = ("parquet", "s3", "postgres")


TIER_MATRIX: dict[str, dict[str, object]] = {
    "free": {
        "max_issues": 1500,
        "max_sites": 1,
        "audit": True,
        "changelog_history": True,
        "customfield_ddl": True,
        "jsm_slas": True,
        "allowed_destinations": ALL_DESTINATIONS,
    },
    "starter": {
        "max_issues": 25_000,
        "max_sites": 1,
        "audit": True,
        "changelog_history": True,
        "customfield_ddl": True,
        "jsm_slas": True,
        "allowed_destinations": STARTER_DESTINATIONS,
    },
    "team": {
        "max_issues": 250_000,
        "max_sites": 3,
        "audit": True,
        "changelog_history": True,
        "customfield_ddl": True,
        "jsm_slas": True,
        "allowed_destinations": ALL_DESTINATIONS,
    },
    "scale": {
        "max_issues": None,
        "max_sites": None,
        "audit": True,
        "changelog_history": True,
        "customfield_ddl": True,
        "jsm_slas": True,
        "allowed_destinations": ALL_DESTINATIONS,
    },
}


def _b64_decode_pubkey(segment: str) -> bytes:
    """Permissive standard or URL-safe base64 decoder for Ed25519 public keys."""
    if not isinstance(segment, str) or not segment.strip():
        raise LicenseError("Invalid base64 encoding in Ed25519 public key.")
    cleaned = segment.strip()
    if not re.match(r"\A[A-Za-z0-9+/_-]+={0,2}\Z", cleaned):
        raise LicenseError("Invalid base64 encoding in Ed25519 public key.")
    padding = "=" * (-len(cleaned) % 4)
    try:
        return base64.urlsafe_b64decode(cleaned + padding)
    except Exception as exc:
        raise LicenseError("Invalid base64 encoding in Ed25519 public key.") from exc


def _b64url_decode(segment: str) -> bytes:
    """Strict unpadded canonical base64url decoder for license payloads and signatures."""
    if not isinstance(segment, str) or not _B64URL_STRICT_RE.match(segment):
        raise LicenseError("Invalid base64url encoding in license key.")
    padding = "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(segment + padding)
    except Exception as exc:
        raise LicenseError("Invalid base64url encoding in license key.") from exc
    canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if canonical != segment:
        raise LicenseError("Non-canonical base64url encoding in license key.")
    return raw


def _extract_host(site_url: str | None) -> str:
    if not isinstance(site_url, str):
        return ""
    if any(
        ord(ch) < 32
        or (0x7F <= ord(ch) <= 0x9F)
        or unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"}
        or (ch.isspace() and ch not in " \t\r\n")
        or ch in ("\u034f", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u1806", "\u180b", "\u180c", "\u180d", "\u180f", "\u2024", "\u2065", "\u2800", "\u3164", "\uffa0")
        or "\ufe00" <= ch <= "\ufe0f"
        or "\ufff0" <= ch <= "\ufff8"
        or "\U000e0000" <= ch <= "\U000e0fff"
        or (not ch.isascii() and (not (nf := unicodedata.normalize("NFKC", ch)) or any(c in "./\\:@?#0123456789" for c in nf)))
        for ch in site_url
    ):
        return ""
    raw = site_url.strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 or (0x7F <= ord(ch) <= 0x9F) for ch in raw):
        return ""
    if any(ch in raw for ch in ("\\", "%", ";", "@", "?", "#")):
        return ""
    has_scheme = "://" in raw
    try:
        parsed = urlparse(raw if has_scheme else f"https://{raw}")
    except ValueError:
        return ""
    if has_scheme and parsed.scheme.lower() != "https":
        return ""
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return ""
    if parsed.query or parsed.fragment or parsed.params:
        return ""
    if parsed.path not in ("", "/"):
        return ""
    if parsed.netloc.endswith(":"):
        return ""
    if re.search(r":0\d+$", parsed.netloc):
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port not in (None, 443):
        return ""
    raw_host = (parsed.hostname or "").lower()
    if not raw_host or raw_host.endswith("..") or any(ch in raw_host for ch in ("\\", "%", ";")):
        return ""
    if ":" not in raw_host:
        try:
            idna_host = raw_host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return ""
        if idna_host.endswith(".."):
            return ""
        host = idna_host[:-1] if idna_host.endswith(".") else idna_host
        if len(host) > 253:
            return ""
        if not re.match(
            r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z",
            host,
            re.ASCII,
        ):
            return ""
    else:
        host = raw_host[:-1] if raw_host.endswith(".") else raw_host
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            return ""
    return host


def verify_license_key(
    license_key: str | None,
    public_key_b64: str = DEFAULT_PUBLIC_KEY_B64,
    now: datetime | None = None,
    site_url: str | None = None,
) -> LicenseEntitlements:
    """Verify an offline JP1.<payload>.<sig> Ed25519 license key or return free-tier limits."""
    if not license_key:
        free_cfg = TIER_MATRIX["free"]
        return LicenseEntitlements(
            tier="free",
            org="Free / Community",
            max_issues=free_cfg["max_issues"],  # type: ignore[arg-type]
            audit=True,
            changelog_history=True,
            customfield_ddl=True,
            jsm_slas=True,
            allowed_destinations=ALL_DESTINATIONS,
            days_until_expiry=None,
            sites=(),
            max_sites=1,
            license_fingerprint=None,
        )
    if not license_key.strip():
        if any(
            ord(ch) < 32
            or (0x7F <= ord(ch) <= 0x9F)
            or unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"}
            or (ch.isspace() and ch not in " \t\r\n")
            for ch in license_key
        ):
            raise LicenseError("Invalid license key.")
        free_cfg = TIER_MATRIX["free"]
        return LicenseEntitlements(
            tier="free",
            org="Free / Community",
            max_issues=free_cfg["max_issues"],  # type: ignore[arg-type]
            audit=True,
            changelog_history=True,
            customfield_ddl=True,
            jsm_slas=True,
            allowed_destinations=ALL_DESTINATIONS,
            days_until_expiry=None,
            sites=(),
            max_sites=1,
            license_fingerprint=None,
        )

    cleaned_key = license_key.strip()
    try:
        cleaned_key_ascii = cleaned_key.encode("ascii")
    except UnicodeEncodeError as exc:
        raise LicenseError("License key must contain ASCII characters only.") from exc

    parts = cleaned_key.split(".")
    if len(parts) != 3 or parts[0] != "JP1":
        raise LicenseError("Invalid license key format. Expected JP1.<payload>.<signature>.")

    _, payload_b64, sig_b64 = parts
    pub_raw = _b64_decode_pubkey(public_key_b64)
    if len(pub_raw) != 32:
        raise LicenseError("Invalid Ed25519 public key length.")
    public_key = Ed25519PublicKey.from_public_bytes(pub_raw)

    signature = _b64url_decode(sig_b64)
    payload_bytes = _b64url_decode(payload_b64)
    try:
        public_key.verify(signature, payload_b64.encode("ascii"))
    except InvalidSignature as exc:
        raise LicenseError("License signature verification failed.") from exc

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        raise LicenseError("License payload is not valid UTF-8 JSON.") from exc

    if not isinstance(payload, dict):
        raise LicenseError("License payload must be a JSON object.")

    tier = str(payload.get("tier") or "").lower()
    if tier not in {"starter", "team", "scale"}:
        raise LicenseError(f"Unsupported license tier '{tier}'.")

    expires_raw = payload.get("expires_at")
    if not expires_raw:
        raise LicenseError("License payload is missing expires_at.")
    try:
        exp_str = str(expires_raw)
        if exp_str[-1:] in ("Z", "z"):
            exp_str = exp_str[:-1] + "+00:00"
        expires_dt = datetime.fromisoformat(exp_str)
        if expires_dt.tzinfo is None:
            expires_dt = expires_dt.replace(tzinfo=timezone.utc)
        else:
            expires_dt = expires_dt.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise LicenseError(f"Invalid expires_at timestamp '{expires_raw}'.") from exc

    if now is None:
        check_now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        check_now = now.replace(tzinfo=timezone.utc)
    else:
        try:
            check_now = now.astimezone(timezone.utc)
        except OverflowError:
            check_now = (
                datetime.min.replace(tzinfo=timezone.utc)
                if now.year == 1
                else datetime.max.replace(tzinfo=timezone.utc)
            )

    if check_now > expires_dt:
        raise LicenseError(f"License key expired on {expires_dt.isoformat()}.")

    sites_list: list[str] = []
    seen_sites: set[str] = set()
    if "sites" in payload:
        raw_sites = payload.get("sites")
        if not isinstance(raw_sites, list) or not raw_sites:
            raise LicenseError("License payload field 'sites' must be a non-empty list of hostnames.")
        for entry in raw_sites:
            if not isinstance(entry, str) or not entry.strip():
                raise LicenseError("License payload field 'sites' contains an empty or invalid entry.")
            host = _extract_host(entry)
            if not host:
                raise LicenseError(f"License payload field 'sites' contains invalid host '{entry}'.")
            if host not in seen_sites:
                seen_sites.add(host)
                sites_list.append(host)
    if "site" in payload:
        raw_site = payload.get("site")
        if not isinstance(raw_site, str) or not raw_site.strip():
            raise LicenseError("License payload field 'site' must be a non-empty hostname string.")
        host = _extract_host(raw_site)
        if not host:
            raise LicenseError(f"License payload field 'site' contains invalid host '{raw_site}'.")
        if host not in seen_sites:
            seen_sites.add(host)
            sites_list.append(host)

    cfg = TIER_MATRIX[tier]
    max_sites = cfg["max_sites"]  # type: ignore[assignment]
    if max_sites is not None and len(sites_list) > int(max_sites):
        raise LicenseError(
            f"License key lists {len(sites_list)} sites, exceeding '{tier}' tier limit of {max_sites}."
        )

    licensed_sites = tuple(sites_list)
    licensed_site = licensed_sites[0] if licensed_sites else None

    if licensed_sites and site_url is not None:
        if not isinstance(site_url, str) or not site_url.strip():
            raise LicenseError(
                f"License key is scoped to site(s) {', '.join(licensed_sites)}; a valid site_url is required."
            )
        actual_host = _extract_host(site_url)
        if not actual_host or actual_host not in licensed_sites:
            raise LicenseError(
                f"License key is scoped to site(s) {', '.join(licensed_sites)}, not '{actual_host or site_url}'."
            )

    days_left = max(0, int((expires_dt - check_now).total_seconds() // 86400))
    fingerprint = hashlib.sha256(cleaned_key_ascii).hexdigest()[:16]
    raw_org = str(payload.get("org") or "Licensed Organization")
    clean_org = "".join(ch for ch in raw_org if ord(ch) >= 32 and not (0x7F <= ord(ch) <= 0x9F)).strip()
    return LicenseEntitlements(
        tier=tier,
        org=clean_org or "Licensed Organization",
        max_issues=cfg["max_issues"],  # type: ignore[arg-type]
        audit=bool(cfg["audit"]),
        changelog_history=bool(cfg["changelog_history"]),
        customfield_ddl=bool(cfg["customfield_ddl"]),
        jsm_slas=bool(cfg["jsm_slas"]),
        expires_at=expires_dt.isoformat(),
        site=licensed_site,
        allowed_destinations=cfg["allowed_destinations"],  # type: ignore[arg-type]
        days_until_expiry=days_left,
        sites=licensed_sites,
        max_sites=max_sites,  # type: ignore[arg-type]
        license_fingerprint=fingerprint,
    )
