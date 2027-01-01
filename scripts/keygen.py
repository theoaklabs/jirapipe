#!/usr/bin/env python3
"""Internal Oak Labs LLC Ed25519 keypair and offline license generator for JiraPipe."""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_NUMERIC_LABEL_RE = re.compile(r"\A(?:0[xX][0-9a-fA-F]+|0[0-7]+|[0-9]+)\Z")
_BLOCKED_IPV6_NETS = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("::/96"),
    ipaddress.IPv6Network("::ffff:0:0:0/96"),
    ipaddress.IPv6Network("2001::/32"),
    ipaddress.IPv6Network("2001:20::/28"),
)
_SIXTOFOUR_NET = ipaddress.IPv6Network("2002::/16")


def _check_global_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, raw: str) -> None:
    target: ipaddress.IPv4Address | ipaddress.IPv6Address = getattr(ip, "ipv4_mapped", None) or ip
    if isinstance(target, ipaddress.IPv6Address):
        for net in _BLOCKED_IPV6_NETS:
            if target in net:
                raise ValueError(f"Non-public IPv6 address is not permitted as site hostname: '{raw}'.")
        if target in _SIXTOFOUR_NET and target.sixtofour is not None:
            _check_global_ip(target.sixtofour, raw)
            return
    if (
        not target.is_global
        or target.is_private
        or target.is_loopback
        or target.is_link_local
        or target.is_multicast
        or target.is_reserved
        or target.is_unspecified
    ):
        raise ValueError(f"Non-public IP literal is not permitted as site hostname: '{raw}'.")

_TIER_MAX_SITES: dict[str, int | None] = {
    "starter": 1,
    "team": 3,
    "scale": None,
}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _normalize_site_host(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 or (0x7F <= ord(ch) <= 0x9F) for ch in cleaned):
        raise ValueError(f"Invalid site hostname '{raw}'.")
    if any(ch in cleaned for ch in ("\\", "%", ";", "@", "?", "#")):
        raise ValueError(f"Invalid characters in site hostname '{raw}'.")
    has_scheme = "://" in cleaned
    parsed = urlparse(cleaned if has_scheme else f"https://{cleaned}")
    if has_scheme and parsed.scheme.lower() != "https":
        raise ValueError(f"Site hostname must use https:// scheme: '{raw}'.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"Site hostname must not include userinfo: '{raw}'.")
    if parsed.query or parsed.fragment or parsed.params:
        raise ValueError(f"Site hostname must not include query or fragment: '{raw}'.")
    if parsed.path not in ("", "/"):
        raise ValueError(f"Site hostname must not include a path: '{raw}'.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in site hostname '{raw}'.") from exc
    if port not in (None, 443):
        raise ValueError(f"Site hostname must not include non-443 port: '{raw}'.")
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host or any(ch in host for ch in ("\\", "%", ";")):
        raise ValueError(f"Invalid site hostname '{raw}'.")
    if ":" not in host:
        try:
            host = host.encode("idna").decode("ascii").rstrip(".").lower()
        except UnicodeError as exc:
            raise ValueError(f"Invalid IDNA site hostname '{raw}'.") from exc
    if (
        host == "localhost"
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
        or host.endswith(".arpa")
    ):
        raise ValueError(f"Non-public site hostname is not permitted: '{raw}'.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        _check_global_ip(ip, raw)
        host = str(ip)
    else:
        if "." not in host:
            raise ValueError(f"Dotless site hostname is not permitted: '{raw}'.")
        labels = host.split(".")
        if all(_NUMERIC_LABEL_RE.match(lbl) for lbl in labels if lbl):
            raise ValueError(f"Numeric IP-like site hostname is not permitted: '{raw}'.")
    return host


def init_keys(private_out: Path, *, force: bool = False) -> str:
    """Generate an Ed25519 keypair, save the private PEM atomically with mode 0o600, and return base64url public key."""
    if private_out.exists() and not force:
        raise FileExistsError(
            f"Private key file '{private_out}' already exists. Pass --force to overwrite."
        )
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    private_out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=private_out.parent,
        prefix=f".{private_out.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        fh = os.fdopen(fd, "wb")
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    try:
        with fh:
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), 0o600)
            fh.write(private_pem)
            fh.flush()
            os.fsync(fh.fileno())
        if force:
            os.replace(tmp_path, private_out)
        else:
            try:
                os.link(tmp_path, private_out)
            except FileExistsError as exc:
                raise FileExistsError(
                    f"Private key file '{private_out}' already exists. Pass --force to overwrite."
                ) from exc
    finally:
        tmp_path.unlink(missing_ok=True)

    pub_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64url_encode(pub_raw)


def sign_license(
    private_key_path: Path,
    tier: str,
    org: str,
    days: int,
    site: str | None = None,
    sites: list[str] | None = None,
) -> str:
    """Sign an offline JP1.<payload>.<signature> license key."""
    tier_norm = tier.strip().lower()
    if tier_norm not in _TIER_MAX_SITES:
        raise ValueError(f"Unsupported tier '{tier}'. Expected starter, team, or scale.")
    clean_org = (org or "").strip()
    if not clean_org:
        raise ValueError("org must not be empty or whitespace.")
    if not isinstance(days, int) or isinstance(days, bool) or days < 1 or days > 3650:
        raise ValueError("days must be an integer between 1 and 3650.")
    if site is not None and sites is not None:
        raise ValueError("Provide either site or sites, not both.")

    private_key = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Private key is not an Ed25519 key.")

    now = datetime.now(timezone.utc).replace(microsecond=0)
    expires = now + timedelta(days=days)
    payload: dict[str, object] = {
        "v": "1",
        "tier": tier_norm,
        "org": clean_org,
        "issued_at": now.isoformat(),
        "expires_at": expires.isoformat(),
    }

    max_sites = _TIER_MAX_SITES[tier_norm]
    if sites is not None:
        if not sites:
            raise ValueError("sites list must not be empty.")
        norm_sites = sorted({_normalize_site_host(s) for s in sites})
        if max_sites is not None and len(norm_sites) > max_sites:
            raise ValueError(
                f"Tier '{tier_norm}' allows at most {max_sites} site(s); got {len(norm_sites)}."
            )
        payload["sites"] = norm_sites
    elif site is not None:
        payload["site"] = _normalize_site_host(site)

    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    signature = private_key.sign(payload_b64.encode("ascii"))
    return f"JP1.{payload_b64}.{_b64url_encode(signature)}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Oak Labs JiraPipe Ed25519 license keygen")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-keys", help="Generate Ed25519 signing keypair")
    p_init.add_argument("--private-out", required=True, type=Path, help="Output PEM file path")
    p_init.add_argument("--force", action="store_true", help="Overwrite an existing private key file")

    p_sign = sub.add_parser("sign", help="Sign an offline JP1 license key")
    p_sign.add_argument("--private-key", required=True, type=Path, help="Path to Ed25519 PEM")
    p_sign.add_argument("--tier", required=True, choices=["starter", "team", "scale"])
    p_sign.add_argument("--org", required=True, help="Customer organization name")
    p_sign.add_argument("--days", type=int, default=365, help="Validity duration in days")
    p_sign.add_argument("--site", default=None, help="Optional Jira Cloud site domain constraint")
    p_sign.add_argument("--sites", default=None, help="Optional comma-separated Jira Cloud site domains")

    args = parser.parse_args()
    if args.command == "init-keys":
        pub_b64 = init_keys(args.private_out, force=args.force)
        print(f"PRIVATE_KEY_SAVED={args.private_out}")
        print(f"PUBLIC_KEY_B64={pub_b64}")
    elif args.command == "sign":
        sites_list = [s for s in args.sites.split(",")] if args.sites is not None else None
        token = sign_license(args.private_key, args.tier, args.org, args.days, args.site, sites=sites_list)
        print(token)


if __name__ == "__main__":
    main()
