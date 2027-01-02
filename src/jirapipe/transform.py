"""Normalize Jira Cloud v3 issues, changelogs, sprints, worklogs, custom fields, and JSM SLAs."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any
from urllib.parse import unquote

CUSTOMFIELD_COL_RE = re.compile(r"\Acustomfield_[0-9]+\Z")
_STRICT_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)
CORE_TRACKED_FIELDS = ("status", "priority", "assignee", "issuetype")
_FREE_TEXT_HISTORY_FIELDS = frozenset({"description", "summary", "comment", "environment"})
_PII_HISTORY_FIELDS = frozenset({"assignee", "reporter", "creator"})
_SYSTEM_HISTORY_FIELDS = frozenset({
    "status", "priority", "assignee", "issuetype", "issue type", "resolution",
    "fixversions", "versions", "components", "labels", "sprint", "project",
    "parent", "epic link", "rank", "story points", "duedate", "created",
    "updated", "reporter", "creator", "summary", "description", "environment",
    "comment", "security", "timespent", "timeoriginalestimate", "timeestimate",
})
_NESTED_PII_KEYS = frozenset({
    "accountid", "emailaddress", "email", "displayname", "name", "username",
    "key", "author", "approver", "assignee", "reporter", "creator", "user", "owner",
    "approvers", "emails", "displaynames", "accountids", "usernames",
    "watcher", "watchers", "users", "owners", "authors", "assignees", "reporters", "creators",
})
_GENERIC_USER_OBJECT_KEYS = frozenset({"name", "key"})
_USER_INDICATOR_KEYS = frozenset({
    "accountid", "emailaddress", "email", "displayname", "username",
    "avatarurls", "accounttype",
})
_USER_LIKE_DICT_KEYS = _USER_INDICATOR_KEYS | (_NESTED_PII_KEYS - _GENERIC_USER_OBJECT_KEYS)


_USER_CONTAINER_KEYS = frozenset({
    "owner", "owners", "author", "authors", "approver", "approvers",
    "assignee", "assignees", "reporter", "reporters", "creator", "creators",
    "user", "users", "watcher", "watchers", "mention", "mentions",
})


def _bounded_unquote(s: str, rounds: int = 16) -> str:
    cur = s
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _has_account_id_param(s: str) -> bool:
    low = s.lower()
    if any(
        tok in low
        for tok in (
            "accountid=",
            "accountid%3d",
            "accountid%253d",
            "[~accountid:",
            "account%49d",
            "account%69d",
        )
    ):
        return True
    if "account" in low and _ACCOUNT_ID_QS_RE.search(s) is not None:
        return True
    if "%" in s:
        dec_low = _bounded_unquote(s).lower()
        return (
            "accountid=" in dec_low
            or "[~accountid:" in dec_low
            or ("account" in dec_low and _ACCOUNT_ID_QS_RE.search(dec_low) is not None)
        )
    return False


def _bytes_to_clean_pii_str(raw_b: bytes, salt: str | None) -> str:
    if salt:
        loose = _clean_json_str(raw_b.decode("utf-8", errors="ignore"))
        if _has_account_id_param(loose):
            return _redact_url_account_id(loose, salt)
    return _clean_json_str(_encode_bytes_for_json(raw_b))


def _key_to_clean_str(k: Any) -> str:
    if isinstance(k, str):
        return _clean_json_str(k)
    if isinstance(k, (bytes, bytearray)):
        return _clean_json_str(bytes(k).decode("utf-8", errors="ignore"))
    return _clean_json_str(_safe_str(k))


def _has_user_self_url(d: dict[str, Any]) -> bool:
    for k, v in d.items():
        if _key_to_clean_str(k).lower() != "self":
            continue
        if isinstance(v, str) and _has_account_id_param(_clean_json_str(v)):
            return True
        if isinstance(v, (bytes, bytearray)):
            v_s = _clean_json_str(bytes(v).decode("utf-8", errors="ignore"))
            if _has_account_id_param(v_s):
                return True
    return False


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _clean_json_str(s: str) -> str:
    if "\x00" not in s and s.isascii():
        return s
    cleaned = s.replace("\x00", "")
    return _SURROGATE_RE.sub("\ufffd", cleaned)
_ACCOUNT_ID_QS_RE = re.compile(
    r"(account(?:id|%49d|%69d)[ \t\u00a0]*(?:=|%3d|%253d)\s*)((?:(?!(?:%26|%2526))[^&\s])+)",
    re.IGNORECASE,
)
_WIKI_OPEN_RE = re.compile(r"\[~accountid:", re.IGNORECASE | re.ASCII)
_WIKI_ACCOUNT_ID_RE = re.compile(r"(\[~accountid:)([^\[\]]+)(\])", re.IGNORECASE)
_PII_HASH_RE = re.compile(r"\Apii_[0-9a-f]{16}\Z")
_MAX_SAFE_INT_FOR_FLOAT64 = 1 << 53
_MAX_SAFE_INT_DIGITS = 100
_MAX_SAFE_STR_INT_BITS = 14280


def _str_or_bytes_clean(v: Any) -> str | None:
    if isinstance(v, str):
        return _clean_json_str(v)
    if isinstance(v, (bytes, bytearray)):
        return _clean_json_str(bytes(v).decode("utf-8", errors="ignore"))
    return None


def _safe_str(val: Any, _depth: int = 0) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, int) and not isinstance(val, bool) and val.bit_length() > _MAX_SAFE_STR_INT_BITS:
        bl = val.bit_length()
        digest = hashlib.sha256(val.to_bytes((bl + 8) // 8, "big", signed=True)).hexdigest()[:16]
        return f"<int:{digest}:{bl}bits>"
    if _depth < 16:
        if isinstance(val, tuple):
            return "(" + ", ".join(_safe_str(x, _depth + 1) for x in val) + ("," if len(val) == 1 else "") + ")"
        if isinstance(val, list):
            return "[" + ", ".join(_safe_str(x, _depth + 1) for x in val) + "]"
        if isinstance(val, dict):
            return "{" + ", ".join(
                f"{_safe_str(k, _depth + 1)}: {_safe_str(v, _depth + 1)}" for k, v in val.items()
            ) + "}"
    elif isinstance(val, (tuple, list, dict)):
        return "<nested>"
    return str(val)


def _encode_bytes_for_json(raw_b: bytes) -> str:
    try:
        decoded = raw_b.decode("utf-8")
        if "\x00" in decoded or _SURROGATE_RE.search(decoded) or decoded.startswith("base64:"):
            return f"base64:{base64.b64encode(raw_b).decode('ascii')}"
        return decoded
    except UnicodeDecodeError:
        return f"base64:{base64.b64encode(raw_b).decode('ascii')}"


def _strip_nul(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, str):
        return _clean_json_str(val)
    return val


def _safe_int(val: Any, default: int | None = None) -> int | None:
    if val is None or isinstance(val, bool):
        return default
    try:
        if isinstance(val, float) and not math.isfinite(val):
            return default
        res = int(val)
        return res if res.bit_length() <= _MAX_SAFE_STR_INT_BITS else default
    except (TypeError, ValueError, OverflowError):
        return default


def _sanitize_json_value(val: Any, _depth: int = 0, _max_depth: int = 64) -> Any:
    if _depth > _max_depth:
        return None
    if val is None or isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val if val.bit_length() <= _MAX_SAFE_STR_INT_BITS else None
    if isinstance(val, Decimal):
        return str(val) if val.is_finite() else None
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, (bytes, bytearray)):
        return _encode_bytes_for_json(bytes(val))
    if isinstance(val, str):
        return _clean_json_str(val)
    if isinstance(val, dict):
        exact_clean = {k for k in val.keys() if isinstance(k, str) and _clean_json_str(k) == k}
        out: dict[str, Any] = {}
        for k, v in val.items():
            ck = _clean_json_str(_safe_str(k))
            if ck in exact_clean and k != ck:
                continue
            out[ck] = _sanitize_json_value(v, _depth=_depth + 1, _max_depth=_max_depth)
        return out
    if isinstance(val, (list, tuple)):
        return [_sanitize_json_value(item, _depth=_depth + 1, _max_depth=_max_depth) for item in val]
    return _clean_json_str(_safe_str(val))


def _safe_json_dumps(val: Any, **kwargs: Any) -> str:
    return json.dumps(_sanitize_json_value(val), allow_nan=False, **kwargs)


def _hash_pii(val: str | None, salt: str) -> str | None:
    if val is None or val == "":
        return val
    clean_salt = _clean_json_str(salt)
    clean_val = _clean_json_str(val)
    digest = hashlib.sha256(f"{clean_salt}:{clean_val}".encode("utf-8", "replace")).hexdigest()[:16]
    return f"pii_{digest}"


def _redact_wiki_account_ids(text: str, salt: str) -> str:
    """Strictly O(n) single-pass scanner for [~accountid:...] using ASCII-CI regex (immune to U+0130 shift)."""
    first_m = _WIKI_OPEN_RE.search(text)
    if first_m is None:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    cached_close = -2
    pending_open: int | None = first_m.start()
    mlen = len("[~accountid:")
    while pos < n:
        if pending_open is not None:
            idx = pending_open
            pending_open = None
        else:
            om = _WIKI_OPEN_RE.search(text, pos)
            if om is None:
                out.append(text[pos:])
                break
            idx = om.start()
        body_start = idx + mlen
        if cached_close == -2 or (cached_close != -1 and cached_close < body_start):
            cached_close = text.find("]", body_start)
        if cached_close == -1:
            tok_start = body_start
            while tok_start < n and text[tok_start] in " \t":
                tok_start += 1
            tok_end = tok_start
            while tok_end < n and not text[tok_end].isspace() and text[tok_end] not in "[]":
                tok_end += 1
            if tok_end > tok_start:
                core = text[tok_start:tok_end]
                out.append(text[pos:tok_start])
                out.append(core if _PII_HASH_RE.match(core) else str(_hash_pii(core, salt)))
                pos = tok_end
                continue
            if tok_start < n and text[tok_start] == "[":
                out.append(text[pos:tok_start])
                pos = tok_start
                continue
            out.append(text[pos:])
            break
        next_m = _WIKI_OPEN_RE.search(text, body_start)
        next_open = next_m.start() if next_m is not None else -1
        if next_open != -1 and next_open < cached_close:
            body_end = next_open
            is_nested = True
        else:
            body_end = cached_close
            is_nested = False
        raw_body = text[body_start:body_end]
        l_stripped = raw_body.lstrip(" \t")
        lead_ws = raw_body[: len(raw_body) - len(l_stripped)]
        core = l_stripped.rstrip(" \t")
        trail_ws = l_stripped[len(core) :]
        out.append(text[pos:body_start])
        if not core or _PII_HASH_RE.match(core):
            out.append(raw_body)
        else:
            out.append(f"{lead_ws}{_hash_pii(core, salt)}{trail_ws}")
        if is_nested:
            pos = next_open
            pending_open = next_open
        else:
            out.append("]")
            pos = cached_close + 1
    return "".join(out)


def _redact_url_account_id(url: str, salt: str) -> str:
    def _sub_qs(m: re.Match[str]) -> str:
        val = m.group(2)
        if _PII_HASH_RE.match(val):
            return m.group(0)
        return f"{m.group(1)}{_hash_pii(val, salt)}"

    scrubbed = _ACCOUNT_ID_QS_RE.sub(_sub_qs, url)
    scrubbed = _redact_wiki_account_ids(scrubbed, salt)
    if "%" in scrubbed:
        decoded = _bounded_unquote(scrubbed)
        if decoded != scrubbed and (
            _ACCOUNT_ID_QS_RE.search(decoded) or _WIKI_OPEN_RE.search(decoded)
        ):
            scrubbed = _ACCOUNT_ID_QS_RE.sub(_sub_qs, decoded)
            scrubbed = _redact_wiki_account_ids(scrubbed, salt)
    return scrubbed


def _dict_get_clean(d: dict[str, Any], key: str) -> Any:
    found: Any = None
    for k, v in d.items():
        if _key_to_clean_str(k) == key:
            found = v
    return found


def _dict_has_clean(d: dict[str, Any], key: str) -> bool:
    if key in d:
        return True
    return any(_key_to_clean_str(k) == key for k in d.keys())


def _is_adf_doc_dict(d: dict[str, Any]) -> bool:
    return _str_or_bytes_clean(_dict_get_clean(d, "type")) == "doc" and _dict_has_clean(d, "content")


def _contains_adf_doc(val: Any, _depth: int = 0, _max_depth: int = 64) -> bool:
    if _depth > _max_depth:
        return True
    if isinstance(val, dict):
        if _is_adf_doc_dict(val):
            return True
        return any(_contains_adf_doc(v, _depth=_depth + 1, _max_depth=_max_depth) for v in val.values())
    if isinstance(val, (list, tuple)):
        return any(_contains_adf_doc(item, _depth=_depth + 1, _max_depth=_max_depth) for item in val)
    return False


def _redact_nested_pii(
    val: Any,
    salt: str,
    _depth: int = 0,
    _max_depth: int = 64,
    _in_user_context: bool = False,
) -> Any:
    """Recursively hash user-identifying fields, URL accountId params, and ADF mentions inside nested structures."""
    if _depth > _max_depth:
        return "[redacted-depth-limit]"
    if isinstance(val, dict):
        is_mention = (
            any(_key_to_clean_str(k) == "type" and _str_or_bytes_clean(v) == "mention" for k, v in val.items())
            and any(_key_to_clean_str(k) == "attrs" and isinstance(v, dict) for k, v in val.items())
        )
        exact_clean_keys = {k for k in val.keys() if isinstance(k, str) and _clean_json_str(k) == k}
        clean_dict: dict[Any, Any] = {}
        for k, v in val.items():
            ck = _clean_json_str(k) if isinstance(k, str) else k
            if isinstance(k, str) and ck in exact_clean_keys and k != ck:
                continue
            clean_dict[ck] = v
        low_keys = {_key_to_clean_str(k).lower() for k in clean_dict.keys()}
        dict_is_user_like = (
            _in_user_context
            or bool(low_keys & _USER_LIKE_DICT_KEYS)
            or _has_user_self_url(clean_dict)
        )
        out: dict[str, Any] = {}
        for k, v in clean_dict.items():
            low_k = _key_to_clean_str(k).lower()
            child_user_ctx = _in_user_context or (low_k in _USER_CONTAINER_KEYS)
            if is_mention and low_k == "attrs" and isinstance(v, dict):
                out_attrs: dict[str, Any] = {}
                for ak, av in v.items():
                    ak_clean = _key_to_clean_str(ak)
                    ak_low = ak_clean.lower()
                    av_clean = (
                        _clean_json_str(av)
                        if isinstance(av, str)
                        else (
                            _clean_json_str(_encode_bytes_for_json(bytes(av)))
                            if isinstance(av, (bytes, bytearray))
                            else av
                        )
                    )
                    if ak_low in {"text", "id", "localid"} and isinstance(av_clean, str) and av_clean:
                        out_attrs[ak_clean] = _hash_pii(av_clean, salt)
                    elif ak_low in {"text", "id", "localid"} and isinstance(av, (int, float, Decimal)) and not isinstance(av, bool):
                        out_attrs[ak_clean] = _hash_pii(_safe_str(av), salt)
                    elif ak_low in _NESTED_PII_KEYS and isinstance(av_clean, str) and av_clean:
                        out_attrs[ak_clean] = _hash_pii(av_clean, salt)
                    elif (ak_low in _NESTED_PII_KEYS or ak_low in {"text", "id", "localid"}) and isinstance(av, (list, tuple)):
                        red_items = [
                            _hash_pii(_clean_json_str(item), salt)
                            if isinstance(item, str) and _clean_json_str(item)
                            else (
                                _hash_pii(_encode_bytes_for_json(bytes(item)), salt)
                                if isinstance(item, (bytes, bytearray)) and item
                                else (
                                    _hash_pii(_safe_str(item), salt)
                                    if ak_low in {"text", "id", "localid"}
                                    and isinstance(item, (int, float, Decimal))
                                    and not isinstance(item, bool)
                                    else _redact_nested_pii(
                                        item,
                                        salt,
                                        _depth=_depth + 1,
                                        _max_depth=_max_depth,
                                        _in_user_context=True,
                                    )
                                )
                            )
                            for item in av
                        ]
                        out_attrs[ak_clean] = tuple(red_items) if isinstance(av, tuple) else red_items
                    elif ak_low == "self" and isinstance(av_clean, str) and _has_account_id_param(av_clean):
                        out_attrs[ak_clean] = _redact_url_account_id(av_clean, salt)
                    elif ak_low == "avatarurls" and isinstance(av, dict):
                        out_attrs[ak_clean] = {
                            uk: (
                                _redact_url_account_id(_clean_json_str(uv), salt)
                                if isinstance(uv, str)
                                else (
                                    _bytes_to_clean_pii_str(bytes(uv), salt)
                                    if isinstance(uv, (bytes, bytearray))
                                    else _redact_nested_pii(
                                        uv,
                                        salt,
                                        _depth=_depth + 1,
                                        _max_depth=_max_depth,
                                        _in_user_context=True,
                                    )
                                )
                            )
                            for uk, uv in av.items()
                        }
                    else:
                        out_attrs[ak_clean] = _redact_nested_pii(
                            av,
                            salt,
                            _depth=_depth + 1,
                            _max_depth=_max_depth,
                            _in_user_context=True,
                        )
                out[k] = out_attrs
            elif (
                low_k in _NESTED_PII_KEYS
                and (low_k not in _GENERIC_USER_OBJECT_KEYS or dict_is_user_like)
                and isinstance(v, (str, bytes, bytearray))
                and (
                    v_str := (
                        _clean_json_str(v)
                        if isinstance(v, str)
                        else _clean_json_str(_encode_bytes_for_json(bytes(v)))
                    )
                )
            ):
                out[k] = _hash_pii(v_str, salt)
            elif (
                low_k in _NESTED_PII_KEYS
                and (low_k not in _GENERIC_USER_OBJECT_KEYS or dict_is_user_like)
                and isinstance(v, (list, tuple))
            ):
                out[k] = [
                    _hash_pii(_clean_json_str(item), salt)
                    if isinstance(item, str) and _clean_json_str(item)
                    else (
                        _hash_pii(_encode_bytes_for_json(bytes(item)), salt)
                        if isinstance(item, (bytes, bytearray)) and item
                        else _redact_nested_pii(
                            item,
                            salt,
                            _depth=_depth + 1,
                            _max_depth=_max_depth,
                            _in_user_context=child_user_ctx,
                        )
                    )
                    for item in v
                ]
            elif (
                low_k == "self"
                and isinstance(v, (bytes, bytearray))
            ):
                out[k] = _bytes_to_clean_pii_str(bytes(v), salt)
            elif (
                low_k == "self"
                and isinstance(v, str)
                and _has_account_id_param(self_str := _clean_json_str(v))
            ):
                out[k] = _redact_url_account_id(self_str, salt)
            elif low_k == "avatarurls" and isinstance(v, dict):
                out[k] = {
                    ak: (
                        _redact_url_account_id(_clean_json_str(av), salt)
                        if isinstance(av, str)
                        else (
                            _bytes_to_clean_pii_str(bytes(av), salt)
                            if isinstance(av, (bytes, bytearray))
                            else _redact_nested_pii(
                                av,
                                salt,
                                _depth=_depth + 1,
                                _max_depth=_max_depth,
                                _in_user_context=True,
                            )
                        )
                    )
                    for ak, av in v.items()
                }
            else:
                out[k] = _redact_nested_pii(
                    v,
                    salt,
                    _depth=_depth + 1,
                    _max_depth=_max_depth,
                    _in_user_context=child_user_ctx,
                )
        return out
    if isinstance(val, (list, tuple)):
        return [
            _redact_nested_pii(
                item,
                salt,
                _depth=_depth + 1,
                _max_depth=_max_depth,
                _in_user_context=_in_user_context,
            )
            for item in val
        ]
    if isinstance(val, (bytes, bytearray)):
        return _bytes_to_clean_pii_str(bytes(val), salt)
    if isinstance(val, str):
        clean_val = _clean_json_str(val)
        if _has_account_id_param(clean_val):
            return _redact_url_account_id(clean_val, salt)
        return clean_val
    return val


def _require_pii_salt(hash_user_pii: bool, pii_salt: str | None) -> str | None:
    if hash_user_pii:
        cleaned = _clean_json_str(pii_salt) if isinstance(pii_salt, str) else ""
        if not cleaned.strip():
            raise ValueError("--hash-user-pii requires a non-empty pii_salt.")
        return cleaned
    return None


def _canonical_core_field(field_id: str) -> str:
    low = field_id.strip().lower()
    if low == "issue type":
        return "issuetype"
    return low


def _classify_custom_fields(
    fields_meta: list[dict[str, Any]],
) -> tuple[set[str], set[str], set[str], set[str]]:
    """Return (free_text_fids, user_fids, free_text_names, user_names) from /rest/api/3/field metadata."""
    free_text_fids: set[str] = set()
    user_fids: set[str] = set()
    free_text_names: set[str] = set()
    user_names: set[str] = set()
    for meta in fields_meta:
        if not isinstance(meta, dict):
            continue
        fid = _clean_json_str(_safe_str(meta.get("id") or ""))
        if not CUSTOMFIELD_COL_RE.match(fid):
            continue
        name_low = _clean_json_str(_safe_str(meta.get("name") or "")).strip().lower()
        schema = meta.get("schema") if isinstance(meta.get("schema"), dict) else {}
        stype = _clean_json_str(_safe_str(schema.get("type") or "")).strip().lower()
        items = _clean_json_str(_safe_str(schema.get("items") or "")).strip().lower()
        scustom = _clean_json_str(_safe_str(schema.get("custom") or "")).strip().lower()
        if (
            any(tok in scustom for tok in ("textarea", "textfield", "readonlyfield", "richtext"))
            or ("comment" in scustom and stype in ("string", ""))
            or (
                stype == "string"
                and not any(
                    tok in scustom
                    for tok in (
                        "select", "radiobuttons", "cascadingselect", "url", "version",
                        "project", "labels", "sprint", "gh-epic", "gh-lexo-rank",
                        "sd-", "request-type", "priority", "status",
                    )
                )
            )
        ):
            free_text_fids.add(fid.lower())
            if name_low and name_low not in _SYSTEM_HISTORY_FIELDS:
                free_text_names.add(name_low)
        if stype == "user" or (stype == "array" and items == "user"):
            user_fids.add(fid.lower())
            if name_low and name_low not in _SYSTEM_HISTORY_FIELDS:
                user_names.add(name_low)
    return free_text_fids, user_fids, free_text_names, user_names


def select_promoted_custom_fields(
    fields_meta: list[dict[str, Any]],
    max_custom_field_columns: int,
    extra_fids: set[str] | None = None,
) -> set[str]:
    """Deterministically select up to max_custom_field_columns ordered numerically by field ID."""
    if max_custom_field_columns <= 0:
        return set()
    candidates: set[str] = set()
    for meta in fields_meta:
        if not isinstance(meta, dict):
            continue
        raw_fid = meta.get("id")
        fid = _clean_json_str(raw_fid) if isinstance(raw_fid, str) else _safe_str(raw_fid or "")
        if CUSTOMFIELD_COL_RE.match(fid):
            candidates.add(fid)
    if extra_fids:
        for fid in extra_fids:
            if CUSTOMFIELD_COL_RE.match(fid):
                candidates.add(fid)

    def _cf_sort_key(fid: str) -> tuple[int, str]:
        digits = fid.split("_", 1)[1].lstrip("0") or "0"
        return (len(digits), digits)

    ordered = sorted(candidates, key=_cf_sort_key)
    return set(ordered[:max_custom_field_columns])


def parse_jira_timestamp(raw: Any) -> datetime | None:
    """Parse ISO-8601 Jira timestamps (including -0500 / +0000 / Z) into UTC datetime."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s[-1:] in ("Z", "z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    try:
        return dt.astimezone(timezone.utc)
    except OverflowError:
        return (
            datetime.min.replace(tzinfo=timezone.utc)
            if dt.year == 1
            else datetime.max.replace(tzinfo=timezone.utc)
        )


def extract_adf_text(
    node: Any,
    _max_depth: int = 64,
    pii_salt: str | None = None,
) -> str | None:
    """Flatten Atlassian Document Format (ADF) or plain text into clean readable text."""
    if node is None:
        return None
    if isinstance(node, str):
        cleaned = _clean_json_str(node)
        if pii_salt and _has_account_id_param(cleaned):
            return _redact_url_account_id(cleaned, pii_salt)
        return cleaned
    if isinstance(node, (bytes, bytearray)):
        return _bytes_to_clean_pii_str(bytes(node), pii_salt)
    if not isinstance(node, (dict, list, tuple)):
        cleaned_fb = _clean_json_str(_safe_str(node))
        if pii_salt and _has_account_id_param(cleaned_fb):
            return _redact_url_account_id(cleaned_fb, pii_salt)
        return cleaned_fb

    parts: list[str] = []

    def walk(cur: Any, depth: int) -> None:
        if depth > _max_depth:
            return
        if isinstance(cur, dict):
            raw_ntype = _dict_get_clean(cur, "type")
            ntype = _str_or_bytes_clean(raw_ntype) or raw_ntype
            raw_attrs = _dict_get_clean(cur, "attrs")
            attrs = raw_attrs if isinstance(raw_attrs, dict) else {}
            raw_text = _dict_get_clean(cur, "text")
            if ntype == "text" and raw_text is not None:
                if isinstance(raw_text, (bytes, bytearray)):
                    cleaned_txt = _bytes_to_clean_pii_str(bytes(raw_text), pii_salt)
                elif pii_salt and isinstance(raw_text, (dict, list, tuple)):
                    cleaned_txt = _clean_json_str(_safe_str(_redact_nested_pii(raw_text, pii_salt)))
                else:
                    cleaned_txt = _clean_json_str(_safe_str(raw_text))
                    if pii_salt and _has_account_id_param(cleaned_txt):
                        cleaned_txt = _redact_url_account_id(cleaned_txt, pii_salt)
                parts.append(cleaned_txt)
            elif ntype == "hardBreak":
                parts.append("\n")
            elif ntype == "mention":
                mention_txt = _dict_get_clean(attrs, "text")
                if mention_txt:
                    cleaned = (
                        _clean_json_str(_encode_bytes_for_json(bytes(mention_txt)))
                        if isinstance(mention_txt, (bytes, bytearray))
                        else _clean_json_str(_safe_str(mention_txt))
                    )
                    parts.append(str(_hash_pii(cleaned, pii_salt)) if pii_salt else cleaned)
            elif ntype == "inlineCard":
                card_url = _dict_get_clean(attrs, "url")
                if card_url:
                    if isinstance(card_url, (bytes, bytearray)):
                        cleaned_url = _bytes_to_clean_pii_str(bytes(card_url), pii_salt)
                    elif pii_salt and isinstance(card_url, (dict, list, tuple)):
                        cleaned_url = _clean_json_str(_safe_str(_redact_nested_pii(card_url, pii_salt)))
                    else:
                        cleaned_url = _clean_json_str(_safe_str(card_url))
                        if pii_salt and _has_account_id_param(cleaned_url):
                            cleaned_url = _redact_url_account_id(cleaned_url, pii_salt)
                    parts.append(cleaned_url)
            elif ntype == "status":
                status_txt = _dict_get_clean(attrs, "text")
                if status_txt:
                    if isinstance(status_txt, (bytes, bytearray)):
                        parts.append(_bytes_to_clean_pii_str(bytes(status_txt), pii_salt))
                    elif pii_salt and isinstance(status_txt, (dict, list, tuple)):
                        parts.append(_clean_json_str(_safe_str(_redact_nested_pii(status_txt, pii_salt))))
                    else:
                        parts.append(_clean_json_str(_safe_str(status_txt)))
            elif ntype == "emoji":
                emoji_txt = _dict_get_clean(attrs, "text") or _dict_get_clean(attrs, "shortName")
                if emoji_txt:
                    if isinstance(emoji_txt, (bytes, bytearray)):
                        parts.append(_bytes_to_clean_pii_str(bytes(emoji_txt), pii_salt))
                    elif pii_salt and isinstance(emoji_txt, (dict, list, tuple)):
                        parts.append(_clean_json_str(_safe_str(_redact_nested_pii(emoji_txt, pii_salt))))
                    else:
                        parts.append(_clean_json_str(_safe_str(emoji_txt)))
            elif ntype == "date":
                ts = _dict_get_clean(attrs, "timestamp")
                if ts is not None:
                    try:
                        ms = int(ts)
                        dt = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
                        parts.append(dt.date().isoformat())
                    except (TypeError, ValueError, OSError, OverflowError):
                        if pii_salt and isinstance(ts, (dict, list, tuple)):
                            parts.append(_clean_json_str(_safe_str(_redact_nested_pii(ts, pii_salt))))
                        else:
                            parts.append(_clean_json_str(_safe_str(ts)))
            raw_content = _dict_get_clean(cur, "content")
            if isinstance(raw_content, (list, tuple)):
                for child in raw_content:
                    walk(child, depth + 1)
            if ntype in {"paragraph", "heading", "listItem"}:
                parts.append("\n")
        elif isinstance(cur, (list, tuple)):
            for item in cur:
                walk(item, depth + 1)

    walk(node, 0)
    text = _clean_json_str("".join(parts)).strip()
    if pii_salt and _has_account_id_param(text):
        text = _redact_url_account_id(text, pii_salt)
    return text or None


def find_sprint_field_id(fields_meta: list[dict[str, Any]]) -> str:
    """Find the active Jira Software sprint custom field id from /rest/api/3/field metadata."""
    for meta in fields_meta:
        if not isinstance(meta, dict):
            continue
        schema = meta.get("schema") if isinstance(meta.get("schema"), dict) else {}
        raw_custom = schema.get("custom")
        clean_custom = _clean_json_str(raw_custom) if isinstance(raw_custom, str) else raw_custom
        if clean_custom == "com.pyxis.greenhopper.jira:gh-sprint":
            raw_fid = meta.get("id")
            fid = _clean_json_str(raw_fid) if isinstance(raw_fid, str) else _safe_str(raw_fid or "")
            if fid:
                return fid
    return "customfield_10020"


def extract_custom_fields_catalog(
    fields_meta: list[dict[str, Any]],
    synced_at: datetime,
) -> list[dict[str, Any]]:
    """Build normalized rows for the `custom_fields` catalog table."""
    rows: list[dict[str, Any]] = []
    for meta in fields_meta:
        if not isinstance(meta, dict):
            continue
        raw_field_id = meta.get("id")
        field_id = _clean_json_str(raw_field_id) if isinstance(raw_field_id, str) else _safe_str(raw_field_id or "")
        if not field_id:
            continue
        is_custom = bool(meta.get("custom")) or field_id.startswith("customfield_")
        if not is_custom:
            continue
        schema = meta.get("schema") if isinstance(meta.get("schema"), dict) else {}
        rows.append(
            {
                "field_id": _strip_nul(field_id),
                "name": _strip_nul(_safe_str(meta.get("name") or field_id)),
                "schema_type": _strip_nul(_safe_str(schema.get("type") or "string")),
                "schema_custom": _strip_nul(_safe_str(schema.get("custom") or "") or None),
                "is_array": schema.get("type") == "array",
                "synced_at": synced_at,
            }
        )
    return rows


def _normalize_customfield_raw(
    value: Any,
    *,
    pii_salt: str | None = None,
    is_user_field: bool = False,
    _depth: int = 0,
    _max_depth: int = 64,
) -> Any:
    if _depth > _max_depth:
        return "[redacted-depth-limit]" if pii_salt else None
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, Decimal):
        return str(value) if value.is_finite() else None
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, (bytes, bytearray)):
        value = _bytes_to_clean_pii_str(bytes(value), pii_salt)
    if isinstance(value, str):
        cleaned = _clean_json_str(value)
        if is_user_field and pii_salt and cleaned:
            return _hash_pii(cleaned, pii_salt)
        if pii_salt and _has_account_id_param(cleaned):
            return _redact_url_account_id(cleaned, pii_salt)
        return cleaned
    if isinstance(value, dict):
        if _is_adf_doc_dict(value):
            return extract_adf_text(value, _max_depth=_max_depth, pii_salt=pii_salt)
        low_keys = {_key_to_clean_str(k).lower() for k in value.keys()}
        is_user_like = (
            is_user_field
            or bool(low_keys & _USER_LIKE_DICT_KEYS)
            or _has_user_self_url(value)
        )
        if (
            "value" in value
            and value["value"] is not None
            and not isinstance(value["value"], (dict, list, tuple))
            and isinstance(value.get("child"), dict)
            and value["child"].get("value") is not None
            and not isinstance(value["child"]["value"], (dict, list, tuple))
        ):
            child_obj = value["child"]
            child_low_keys = {_key_to_clean_str(k).lower() for k in child_obj.keys()}
            child_is_user_like = (
                bool(child_low_keys & _USER_LIKE_DICT_KEYS)
                or _has_user_self_url(child_obj)
            )
            parent_raw = value["value"]
            child_raw = child_obj["value"]
            use_user_hash = (is_user_like or child_is_user_like) and bool(pii_salt)
            if isinstance(parent_raw, (bytes, bytearray)):
                parent_str = (
                    _clean_json_str(_encode_bytes_for_json(bytes(parent_raw)))
                    if use_user_hash
                    else _bytes_to_clean_pii_str(bytes(parent_raw), pii_salt)
                )
            else:
                parent_str = str(_strip_nul(_safe_str(parent_raw)))
            if isinstance(child_raw, (bytes, bytearray)):
                child_str = (
                    _clean_json_str(_encode_bytes_for_json(bytes(child_raw)))
                    if use_user_hash
                    else _bytes_to_clean_pii_str(bytes(child_raw), pii_salt)
                )
            else:
                child_str = str(_strip_nul(_safe_str(child_raw)))
            if use_user_hash and pii_salt:
                p_out = str(_hash_pii(parent_str, pii_salt)) if parent_str else parent_str
                c_out = str(_hash_pii(child_str, pii_salt)) if child_str else child_str
                return f"{p_out} - {c_out}"
            if pii_salt:
                if not isinstance(parent_raw, (bytes, bytearray)) and _has_account_id_param(parent_str):
                    parent_str = _redact_url_account_id(parent_str, pii_salt)
                if not isinstance(child_raw, (bytes, bytearray)) and _has_account_id_param(child_str):
                    child_str = _redact_url_account_id(child_str, pii_salt)
            return f"{parent_str} - {child_str}"
        for key in ("value", "name", "displayName", "key", "id"):
            if key in value and value[key] is not None and not isinstance(value[key], (dict, list, tuple)):
                raw_kv = value[key]
                if isinstance(raw_kv, (bytes, bytearray)):
                    if is_user_like and pii_salt:
                        cleaned_b = _clean_json_str(_encode_bytes_for_json(bytes(raw_kv)))
                        return _hash_pii(cleaned_b, pii_salt) if cleaned_b else cleaned_b
                    return _bytes_to_clean_pii_str(bytes(raw_kv), pii_salt)
                cleaned = _strip_nul(_safe_str(raw_kv))
                if is_user_like and pii_salt and cleaned:
                    return _hash_pii(_safe_str(cleaned), pii_salt)
                if pii_salt and cleaned and _has_account_id_param(_safe_str(cleaned)):
                    return _redact_url_account_id(_safe_str(cleaned), pii_salt)
                return cleaned
        if is_user_like and pii_salt:
            for k, v in value.items():
                if _key_to_clean_str(k).lower() == "accountid" and isinstance(v, str) and _clean_json_str(v):
                    return _hash_pii(_clean_json_str(v), pii_salt)
        return (
            _redact_nested_pii(
                value,
                pii_salt,
                _depth=_depth + 1,
                _max_depth=_max_depth,
                _in_user_context=is_user_like,
            )
            if pii_salt
            else value
        )
    if isinstance(value, (list, tuple)):
        if not value:
            return None
        return [
            _normalize_customfield_raw(
                item,
                pii_salt=pii_salt,
                is_user_field=is_user_field,
                _depth=_depth + 1,
                _max_depth=_max_depth,
            )
            for item in value
        ]
    return _strip_nul(_safe_str(value))


def normalize_customfield_value(value: Any, *, pii_salt: str | None = None, is_user_field: bool = False) -> Any:
    """Normalize arbitrary Jira customfield_* values into scalar primitives or JSON strings."""
    raw = _normalize_customfield_raw(value, pii_salt=pii_salt, is_user_field=is_user_field, _max_depth=63)
    if isinstance(raw, list):
        return _safe_json_dumps(raw, separators=(",", ":"))
    if isinstance(raw, dict):
        return _safe_json_dumps(raw, separators=(",", ":"), sort_keys=True)
    return raw


def infer_sql_type(schema_type: str | None, value: Any = None) -> str:
    """Infer deterministic Postgres/SQL column type from Jira /rest/api/3/field schema metadata."""
    st = (schema_type or "").strip().lower()
    if st in {"number", "float"}:
        return "DOUBLE PRECISION"
    if st == "date":
        return "DATE"
    if st == "datetime":
        return "TIMESTAMPTZ"
    return "TEXT"


def _current_core_field_pair(fields: dict[str, Any], field_id: str) -> tuple[str | None, str | None]:
    if field_id == "status":
        obj = fields.get("status") if isinstance(fields.get("status"), dict) else {}
        return (_safe_str(obj.get("id")) if obj.get("id") is not None else None, obj.get("name"))
    if field_id == "priority":
        obj = fields.get("priority") if isinstance(fields.get("priority"), dict) else {}
        return (_safe_str(obj.get("id")) if obj.get("id") is not None else None, obj.get("name"))
    if field_id == "assignee":
        obj = fields.get("assignee") if isinstance(fields.get("assignee"), dict) else {}
        return (obj.get("accountId"), obj.get("displayName"))
    if field_id == "issuetype":
        obj = fields.get("issuetype") if isinstance(fields.get("issuetype"), dict) else {}
        return (_safe_str(obj.get("id")) if obj.get("id") is not None else None, obj.get("name"))
    return (None, None)


def _format_history_id_part(raw_hist_id: str) -> str:
    if raw_hist_id.isascii() and raw_hist_id.isdigit() and len(raw_hist_id) <= _MAX_SAFE_INT_DIGITS:
        return f"{int(raw_hist_id):012d}"
    return raw_hist_id


def reconstruct_field_history(
    issue: dict[str, Any],
    histories: list[dict[str, Any]],
    synced_at: datetime,
    exclude_free_text: bool = False,
    hash_user_pii: bool = False,
    pii_salt: str | None = None,
    free_text_fields: set[str] | None = None,
    user_fields: set[str] | None = None,
    free_text_field_names: set[str] | None = None,
    user_field_names: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Emit full field-history rows including synthesized initial `issue_created` state."""
    active_salt = _require_pii_salt(hash_user_pii, pii_salt)
    issue_id = str(_strip_nul(_safe_str(issue.get("id") if issue.get("id") is not None else ""))).strip()
    issue_key = str(_strip_nul(_safe_str(issue.get("key") if issue.get("key") is not None else ""))).strip()
    stable_ref = issue_id or issue_key
    fields = issue.get("fields") if isinstance(issue.get("fields"), dict) else {}
    created_at = parse_jira_timestamp(fields.get("created")) or synced_at
    creator = fields.get("creator") if isinstance(fields.get("creator"), dict) else None
    if creator is None:
        creator = fields.get("reporter") if isinstance(fields.get("reporter"), dict) else {}
    creator_id = _strip_nul(creator.get("accountId"))
    creator_name = _strip_nul(creator.get("displayName"))
    if active_salt:
        if creator_id is not None:
            creator_id = _hash_pii(_safe_str(creator_id), active_salt)
        if creator_name is not None:
            creator_name = _hash_pii(_safe_str(creator_name), active_salt)

    all_free_text = _FREE_TEXT_HISTORY_FIELDS | ({f.lower() for f in free_text_fields} if free_text_fields else set())
    all_pii_fields = _PII_HISTORY_FIELDS | ({f.lower() for f in user_fields} if user_fields else set())
    safe_ft_names = (
        {f.lower() for f in free_text_field_names if f.lower() not in _SYSTEM_HISTORY_FIELDS}
        if free_text_field_names
        else set()
    )
    safe_u_names = (
        {f.lower() for f in user_field_names if f.lower() not in _SYSTEM_HISTORY_FIELDS}
        if user_field_names
        else set()
    )

    # Deduplicate histories by CANONICAL formatted ID so "1" and "01" collapse cleanly and id=0 is kept.
    dict_histories = (
        [h for h in histories if isinstance(h, dict)]
        if isinstance(histories, (list, tuple))
        else []
    )
    deduped_by_canon: dict[str, dict[str, Any]] = {}
    anon_histories: list[dict[str, Any]] = []
    for hist in dict_histories:
        raw_id_obj = hist.get("id")
        raw_id = _strip_nul(_safe_str(raw_id_obj)).strip() if raw_id_obj is not None else ""
        if raw_id:
            canon_id = _format_history_id_part(raw_id)
            deduped_by_canon[canon_id] = hist
        else:
            anon_histories.append(hist)

    real_formatted_ids = set(deduped_by_canon.keys())

    def sort_key(pair: tuple[str | None, dict[str, Any]]) -> tuple[datetime, int, str]:
        canon_id, h = pair
        dt = parse_jira_timestamp(h.get("created")) or created_at
        cid = canon_id or ""
        hid = int(cid) if (cid.isascii() and cid.isdigit() and len(cid) <= _MAX_SAFE_INT_DIGITS) else 0
        return (dt, hid, cid)

    tagged_histories: list[tuple[str | None, dict[str, Any]]] = [
        (cid, h) for cid, h in deduped_by_canon.items()
    ] + [(None, h) for h in anon_histories]
    sorted_histories = sorted(tagged_histories, key=sort_key)

    earliest_by_canon: dict[str, dict[str, Any]] = {}
    events: list[dict[str, Any]] = []
    anon_seq = 0

    for canon_id, hist in sorted_histories:
        if canon_id is not None:
            hist_part = canon_id
        else:
            while True:
                anon_seq += 1
                cand = f"__anon_{anon_seq:06d}"
                if cand not in real_formatted_ids:
                    hist_part = cand
                    break

        changed_at = parse_jira_timestamp(hist.get("created")) or created_at
        author = hist.get("author") if isinstance(hist.get("author"), dict) else {}
        author_id = _strip_nul(author.get("accountId"))
        author_name = _strip_nul(author.get("displayName"))
        if active_salt:
            if author_id is not None:
                author_id = _hash_pii(_safe_str(author_id), active_salt)
            if author_name is not None:
                author_name = _hash_pii(_safe_str(author_name), active_salt)

        raw_items = hist.get("items")
        items = [it for it in raw_items if isinstance(it, dict)] if isinstance(raw_items, list) else []
        for idx, item in enumerate(items):
            raw_fid = str(_strip_nul(_safe_str(item.get("fieldId")))).strip() if item.get("fieldId") is not None else ""
            raw_fname = str(_strip_nul(_safe_str(item.get("field")))).strip() if item.get("field") is not None else ""
            has_field_id = bool(raw_fid)
            field_id = raw_fid or raw_fname or f"unknown_{idx}"
            field_name = raw_fname or field_id
            from_val = _strip_nul(_safe_str(item.get("from"))) if item.get("from") is not None else None
            from_str = _strip_nul(_safe_str(item.get("fromString"))) if item.get("fromString") is not None else None
            to_val = _strip_nul(_safe_str(item.get("to"))) if item.get("to") is not None else None
            to_str = _strip_nul(_safe_str(item.get("toString"))) if item.get("toString") is not None else None

            canon_fid = _canonical_core_field(field_id)
            if canon_fid not in earliest_by_canon:
                earliest_by_canon[canon_fid] = {
                    "field_id": field_id,
                    "field_name": field_name,
                    "from_value": from_val,
                    "from_string": from_str,
                    "has_field_id": has_field_id,
                }

            lower_fid = field_id.lower()
            lower_fname = field_name.lower()
            is_ft = (
                lower_fid in all_free_text
                or (not has_field_id and lower_fname not in _SYSTEM_HISTORY_FIELDS and lower_fname in safe_ft_names)
            )
            is_pii = (
                lower_fid in all_pii_fields
                or (not has_field_id and lower_fname not in _SYSTEM_HISTORY_FIELDS and lower_fname in safe_u_names)
            )
            if exclude_free_text and is_ft:
                from_val = None
                from_str = None
                to_val = None
                to_str = None
            elif active_salt and is_pii:
                if from_val is not None:
                    from_val = _hash_pii(from_val, active_salt)
                if from_str is not None:
                    from_str = _hash_pii(from_str, active_salt)
                if to_val is not None:
                    to_val = _hash_pii(to_val, active_salt)
                if to_str is not None:
                    to_str = _hash_pii(to_str, active_salt)
            elif active_salt:
                if isinstance(from_val, str) and _has_account_id_param(from_val):
                    from_val = _redact_url_account_id(from_val, active_salt)
                if isinstance(from_str, str) and _has_account_id_param(from_str):
                    from_str = _redact_url_account_id(from_str, active_salt)
                if isinstance(to_val, str) and _has_account_id_param(to_val):
                    to_val = _redact_url_account_id(to_val, active_salt)
                if isinstance(to_str, str) and _has_account_id_param(to_str):
                    to_str = _redact_url_account_id(to_str, active_salt)

            events.append(
                {
                    "history_id": f"{stable_ref}:{hist_part}:{idx:04d}",
                    "issue_id": issue_id,
                    "issue_key": issue_key,
                    "field_id": field_id,
                    "field_name": field_name,
                    "from_value": from_val,
                    "from_string": from_str,
                    "to_value": to_val,
                    "to_string": to_str,
                    "author_account_id": author_id,
                    "author_display_name": author_name,
                    "changed_at": changed_at,
                    "is_initial_state": False,
                    "synced_at": synced_at,
                }
            )

    synthesized: list[dict[str, Any]] = []
    # 1. Reconstruct initial values for every canonical field touched in changelog.
    for canon_fid, first in earliest_by_canon.items():
        field_id = first["field_id"]
        field_name = first["field_name"]
        from_val = first["from_value"]
        from_str = first["from_string"]
        if (from_val is None or from_val == "") and (from_str is None or from_str == ""):
            continue
        lower_fid = field_id.lower()
        lower_fname = field_name.lower()
        has_fid = bool(first.get("has_field_id"))
        is_ft = (
            lower_fid in all_free_text
            or (not has_fid and lower_fname not in _SYSTEM_HISTORY_FIELDS and lower_fname in safe_ft_names)
        )
        is_pii = (
            lower_fid in all_pii_fields
            or (not has_fid and lower_fname not in _SYSTEM_HISTORY_FIELDS and lower_fname in safe_u_names)
        )
        to_val_out = from_val
        to_str_out = from_str
        if exclude_free_text and is_ft:
            to_val_out = None
            to_str_out = None
        elif active_salt and is_pii:
            if to_val_out is not None:
                to_val_out = _hash_pii(to_val_out, active_salt)
            if to_str_out is not None:
                to_str_out = _hash_pii(to_str_out, active_salt)
        elif active_salt:
            if isinstance(to_val_out, str) and _has_account_id_param(to_val_out):
                to_val_out = _redact_url_account_id(to_val_out, active_salt)
            if isinstance(to_str_out, str) and _has_account_id_param(to_str_out):
                to_str_out = _redact_url_account_id(to_str_out, active_salt)
        synthesized.append(
            {
                "history_id": f"{stable_ref}:created:{canon_fid}",
                "issue_id": issue_id,
                "issue_key": issue_key,
                "field_id": field_id,
                "field_name": field_name,
                "from_value": None,
                "from_string": None,
                "to_value": to_val_out,
                "to_string": to_str_out,
                "author_account_id": creator_id,
                "author_display_name": creator_name,
                "changed_at": created_at,
                "is_initial_state": True,
                "synced_at": synced_at,
            }
        )

    # 2. For core tracked fields never changed after creation, snapshot current value as initial state.
    for core_field in CORE_TRACKED_FIELDS:
        if core_field in earliest_by_canon:
            continue
        cur_val, cur_str = _current_core_field_pair(fields, core_field)
        cur_val = _strip_nul(_safe_str(cur_val)) if cur_val is not None else None
        cur_str = _strip_nul(_safe_str(cur_str)) if cur_str is not None else None
        if (cur_val is None or cur_val == "") and (cur_str is None or cur_str == ""):
            continue
        if active_salt and core_field.lower() in all_pii_fields:
            if cur_val is not None:
                cur_val = _hash_pii(cur_val, active_salt)
            if cur_str is not None:
                cur_str = _hash_pii(cur_str, active_salt)
        elif active_salt:
            if cur_val and _has_account_id_param(cur_val):
                cur_val = _redact_url_account_id(cur_val, active_salt)
            if cur_str and _has_account_id_param(cur_str):
                cur_str = _redact_url_account_id(cur_str, active_salt)
        synthesized.append(
            {
                "history_id": f"{stable_ref}:created:{core_field}",
                "issue_id": issue_id,
                "issue_key": issue_key,
                "field_id": core_field,
                "field_name": core_field,
                "from_value": None,
                "from_string": None,
                "to_value": cur_val,
                "to_string": cur_str,
                "author_account_id": creator_id,
                "author_display_name": creator_name,
                "changed_at": created_at,
                "is_initial_state": True,
                "synced_at": synced_at,
            }
        )

    return synthesized + events


@dataclass
class SyncBatch:
    issues: list[dict[str, Any]] = field(default_factory=list)
    issue_field_history: list[dict[str, Any]] = field(default_factory=list)
    sprints: list[dict[str, Any]] = field(default_factory=list)
    worklogs: list[dict[str, Any]] = field(default_factory=list)
    custom_fields: list[dict[str, Any]] = field(default_factory=list)
    jsm_sla_cycles: list[dict[str, Any]] = field(default_factory=list)
    customfield_types: dict[str, str] = field(default_factory=dict)
    max_updated_utc: datetime | None = None


def transform_issue_batch(
    issues_with_details: list[dict[str, Any]],
    fields_meta: list[dict[str, Any]],
    synced_at: datetime | None = None,
    include_changelog_history: bool = True,
    include_customfield_ddl: bool = True,
    include_jsm_slas: bool = True,
    max_custom_field_columns: int = 150,
    exclude_free_text: bool = False,
    hash_user_pii: bool = False,
    pii_salt: str | None = None,
    allowed_custom_fields: set[str] | None = None,
) -> SyncBatch:
    """Transform raw Jira Cloud issues + sub-paginated details into normalized table batches."""
    active_salt = _require_pii_salt(hash_user_pii, pii_salt)
    now = synced_at or datetime.now(timezone.utc)
    clean_meta = [m for m in (fields_meta or []) if isinstance(m, dict)]
    sprint_field_id = find_sprint_field_id(clean_meta)
    meta_by_id = {
        (_clean_json_str(m.get("id")) if isinstance(m.get("id"), str) else _safe_str(m.get("id"))): m
        for m in clean_meta
        if m.get("id")
    }
    ft_fids, u_fids, ft_names, u_names = _classify_custom_fields(clean_meta)

    if not include_customfield_ddl:
        allowed_ddl_fields: set[str] = set()
    elif allowed_custom_fields is not None:
        allowed_ddl_fields = {f for f in allowed_custom_fields if CUSTOMFIELD_COL_RE.match(f)}
    else:
        extra_fids: set[str] = set()
        for entry in issues_with_details:
            issue_obj = entry.get("issue") if isinstance(entry, dict) else None
            if not isinstance(issue_obj, dict):
                continue
            fobj = issue_obj.get("fields")
            if isinstance(fobj, dict):
                for fid in fobj.keys():
                    if isinstance(fid, str) and CUSTOMFIELD_COL_RE.match(fid):
                        extra_fids.add(fid)
        allowed_ddl_fields = select_promoted_custom_fields(
            clean_meta, max_custom_field_columns, extra_fids=extra_fids
        )

    batch = SyncBatch(
        custom_fields=extract_custom_fields_catalog(clean_meta, now),
    )
    seen_sprints: dict[str, dict[str, Any]] = {}

    for entry in issues_with_details:
        if not isinstance(entry, dict):
            continue
        issue = entry.get("issue")
        if not isinstance(issue, dict):
            continue
        raw_histories = entry.get("histories")
        histories = raw_histories if isinstance(raw_histories, (list, tuple)) else []
        raw_worklogs = entry.get("worklogs")
        worklogs = raw_worklogs if isinstance(raw_worklogs, (list, tuple)) else []
        raw_slas = entry.get("slas")
        slas = raw_slas if isinstance(raw_slas, (list, tuple)) else []

        issue_id = str(_strip_nul(_safe_str(issue.get("id") if issue.get("id") is not None else ""))).strip()
        issue_key = str(_strip_nul(_safe_str(issue.get("key") if issue.get("key") is not None else ""))).strip()
        stable_ref = issue_id or issue_key
        fields = issue.get("fields") if isinstance(issue.get("fields"), dict) else {}

        created_at = parse_jira_timestamp(fields.get("created"))
        updated_at = parse_jira_timestamp(fields.get("updated"))
        resolved_at = parse_jira_timestamp(fields.get("resolutiondate"))
        if updated_at and (batch.max_updated_utc is None or updated_at > batch.max_updated_utc):
            batch.max_updated_utc = updated_at

        project = fields.get("project") if isinstance(fields.get("project"), dict) else {}
        issuetype = fields.get("issuetype") if isinstance(fields.get("issuetype"), dict) else {}
        status = fields.get("status") if isinstance(fields.get("status"), dict) else {}
        status_cat = status.get("statusCategory") if isinstance(status.get("statusCategory"), dict) else {}
        priority = fields.get("priority") if isinstance(fields.get("priority"), dict) else {}
        assignee = fields.get("assignee") if isinstance(fields.get("assignee"), dict) else {}
        reporter = fields.get("reporter") if isinstance(fields.get("reporter"), dict) else {}
        parent = fields.get("parent") if isinstance(fields.get("parent"), dict) else {}
        resolution = fields.get("resolution") if isinstance(fields.get("resolution"), dict) else {}

        # Extract sprints
        sprint_list = fields.get(sprint_field_id) or []
        sprint_ids: list[str] = []
        active_sprint_id: str | None = None
        if isinstance(sprint_list, (list, tuple)):
            for sp in sprint_list:
                if not isinstance(sp, dict) or sp.get("id") is None:
                    continue
                sp_id = str(_strip_nul(_safe_str(sp["id"]))).strip()
                if not sp_id:
                    continue
                sprint_ids.append(sp_id)
                if sp.get("state") == "active":
                    active_sprint_id = sp_id
                seen_sprints[sp_id] = {
                    "sprint_id": sp_id,
                    "name": _strip_nul(_safe_str(sp.get("name") or sp_id)),
                    "state": _strip_nul(_safe_str(sp.get("state") or "") or None),
                    "board_id": _strip_nul(_safe_str(sp.get("boardId"))) if sp.get("boardId") is not None else None,
                    "goal": None if exclude_free_text else extract_adf_text(sp.get("goal"), pii_salt=active_salt),
                    "start_date": parse_jira_timestamp(sp.get("startDate")),
                    "end_date": parse_jira_timestamp(sp.get("endDate")),
                    "complete_date": parse_jira_timestamp(sp.get("completeDate")),
                    "synced_at": now,
                }
        if active_sprint_id is None and sprint_ids:
            active_sprint_id = sprint_ids[-1]

        # Extract customfield_* values cleanly
        custom_map: dict[str, Any] = {}
        dynamic_cols: dict[str, Any] = {}
        for fid, raw_val in fields.items():
            if not isinstance(fid, str) or not CUSTOMFIELD_COL_RE.match(fid) or raw_val is None:
                continue
            low_fid = fid.lower()
            if exclude_free_text and (low_fid in ft_fids or _contains_adf_doc(raw_val)):
                continue
            is_user_cf = low_fid in u_fids
            norm_val = normalize_customfield_value(
                raw_val,
                pii_salt=active_salt,
                is_user_field=is_user_cf,
            )
            if norm_val is None:
                continue
            custom_map[fid] = norm_val
            if include_customfield_ddl and fid in allowed_ddl_fields:
                meta = meta_by_id.get(fid) or {}
                schema_type = (meta.get("schema") or {}).get("type") if isinstance(meta.get("schema"), dict) else None
                sql_type = infer_sql_type(schema_type, norm_val)
                if sql_type == "DOUBLE PRECISION":
                    if isinstance(norm_val, int) and not isinstance(norm_val, bool):
                        if abs(norm_val) > _MAX_SAFE_INT_FOR_FLOAT64:
                            sql_type = "TEXT"
                            dynamic_cols[fid] = _safe_str(norm_val)
                        else:
                            dynamic_cols[fid] = float(norm_val)
                    elif isinstance(norm_val, float) and math.isfinite(norm_val):
                        dynamic_cols[fid] = norm_val
                    else:
                        sql_type = "TEXT"
                        dynamic_cols[fid] = _safe_str(norm_val)
                elif sql_type == "TIMESTAMPTZ":
                    parsed_dt = parse_jira_timestamp(norm_val) if isinstance(norm_val, str) else None
                    if parsed_dt is not None:
                        dynamic_cols[fid] = parsed_dt
                    else:
                        sql_type = "TEXT"
                        dynamic_cols[fid] = _safe_str(norm_val)
                elif sql_type == "DATE":
                    valid_date = False
                    if isinstance(norm_val, str):
                        cand = norm_val.strip()
                        if _STRICT_DATE_RE.match(cand):
                            try:
                                date.fromisoformat(cand)
                                valid_date = True
                            except ValueError:
                                valid_date = False
                    if valid_date:
                        dynamic_cols[fid] = norm_val.strip()
                    else:
                        sql_type = "TEXT"
                        dynamic_cols[fid] = _safe_str(norm_val)
                else:
                    sql_type = "TEXT"
                    dynamic_cols[fid] = _safe_str(norm_val)
                prev_type = batch.customfield_types.get(fid)
                if prev_type is None or prev_type == sql_type:
                    batch.customfield_types[fid] = sql_type
                else:
                    batch.customfield_types[fid] = "TEXT"
                    val = dynamic_cols[fid]
                    dynamic_cols[fid] = val.isoformat() if isinstance(val, datetime) else _safe_str(val)

        assignee_id = _strip_nul(assignee.get("accountId"))
        assignee_name = _strip_nul(assignee.get("displayName"))
        reporter_id = _strip_nul(reporter.get("accountId"))
        reporter_name = _strip_nul(reporter.get("displayName"))
        if active_salt:
            if assignee_id is not None:
                assignee_id = _hash_pii(_safe_str(assignee_id), active_salt)
            if assignee_name is not None:
                assignee_name = _hash_pii(_safe_str(assignee_name), active_salt)
            if reporter_id is not None:
                reporter_id = _hash_pii(_safe_str(reporter_id), active_salt)
            if reporter_name is not None:
                reporter_name = _hash_pii(_safe_str(reporter_name), active_salt)

        due_date_raw = fields.get("duedate")
        due_date_out: str | None = None
        if isinstance(due_date_raw, str):
            cand = due_date_raw.strip()
            if _STRICT_DATE_RE.match(cand):
                try:
                    date.fromisoformat(cand)
                    due_date_out = cand
                except ValueError:
                    due_date_out = None

        raw_summary = fields.get("summary")
        if exclude_free_text or raw_summary is None:
            summary_out: Any = None
        elif isinstance(raw_summary, (bytes, bytearray)):
            summary_out = _bytes_to_clean_pii_str(bytes(raw_summary), active_salt)
        elif isinstance(raw_summary, (dict, list, tuple)):
            summary_out = _sanitize_json_value(
                _redact_nested_pii(raw_summary, active_salt) if active_salt else raw_summary
            )
        elif isinstance(raw_summary, str):
            s_clean = _strip_nul(raw_summary)
            summary_out = (
                _redact_url_account_id(s_clean, active_salt)
                if active_salt and isinstance(s_clean, str) and _has_account_id_param(s_clean)
                else s_clean
            )
        else:
            summary_out = _sanitize_json_value(raw_summary)

        issue_row: dict[str, Any] = {
            "issue_id": issue_id,
            "issue_key": issue_key,
            "project_key": _clean_json_str(_safe_str(project.get("key") or "")).strip(),
            "project_name": _strip_nul(project.get("name")),
            "issue_type": _strip_nul(issuetype.get("name")),
            "is_subtask": bool(issuetype.get("subtask", False)),
            "status_name": _strip_nul(status.get("name")),
            "status_category": _strip_nul(status_cat.get("name")),
            "priority_name": _strip_nul(priority.get("name")),
            "resolution_name": _strip_nul(resolution.get("name")),
            "summary": summary_out,
            "description_text": (
                None
                if exclude_free_text
                else extract_adf_text(fields.get("description"), pii_salt=active_salt)
            ),
            "assignee_account_id": assignee_id,
            "assignee_display_name": assignee_name,
            "reporter_account_id": reporter_id,
            "reporter_display_name": reporter_name,
            "parent_key": _strip_nul(parent.get("key")),
            "sprint_id": active_sprint_id,
            "due_date": due_date_out,
            "labels_json": _safe_json_dumps(
                _redact_nested_pii(fields.get("labels") or [], active_salt)
                if active_salt
                else (fields.get("labels") or [])
            ),
            "custom_fields_json": _safe_json_dumps(custom_map, separators=(",", ":"), sort_keys=True),
            "created_at": created_at,
            "updated_at": updated_at,
            "resolved_at": resolved_at,
            "synced_at": now,
        }
        issue_row.update(dynamic_cols)
        batch.issues.append(issue_row)

        if include_changelog_history:
            batch.issue_field_history.extend(
                reconstruct_field_history(
                    issue,
                    histories,
                    now,
                    exclude_free_text=exclude_free_text,
                    hash_user_pii=hash_user_pii,
                    pii_salt=active_salt,
                    free_text_fields=ft_fids,
                    user_fields=u_fids,
                    free_text_field_names=ft_names,
                    user_field_names=u_names,
                )
            )

        seen_wl_ids: dict[str, dict[str, Any]] = {}
        for wl in worklogs:
            if not isinstance(wl, dict):
                continue
            wl_id = str(_strip_nul(_safe_str(wl.get("id") if wl.get("id") is not None else ""))).strip()
            if not wl_id:
                continue
            wl_author = wl.get("author") if isinstance(wl.get("author"), dict) else {}
            wl_author_id = _strip_nul(wl_author.get("accountId"))
            wl_author_name = _strip_nul(wl_author.get("displayName"))
            if active_salt:
                if wl_author_id is not None:
                    wl_author_id = _hash_pii(_safe_str(wl_author_id), active_salt)
                if wl_author_name is not None:
                    wl_author_name = _hash_pii(_safe_str(wl_author_name), active_salt)
            canon_wl_key = f"{stable_ref}:{_format_history_id_part(wl_id)}"
            full_wl_id = f"{stable_ref}:{wl_id}"
            seen_wl_ids[canon_wl_key] = {
                "worklog_id": full_wl_id,
                "issue_id": issue_id,
                "issue_key": issue_key,
                "author_account_id": wl_author_id,
                "author_display_name": wl_author_name,
                "time_spent_seconds": _safe_int(wl.get("timeSpentSeconds"), 0) or 0,
                "comment_text": (
                    None
                    if exclude_free_text
                    else extract_adf_text(wl.get("comment"), pii_salt=active_salt)
                ),
                "started_at": parse_jira_timestamp(wl.get("started")),
                "updated_at": parse_jira_timestamp(wl.get("updated")),
                "synced_at": now,
            }
        batch.worklogs.extend(seen_wl_ids.values())

        if include_jsm_slas:
            seen_sla_cycles: dict[str, dict[str, Any]] = {}
            used_sla_ids: set[str] = set()
            # Pass 1: reserve all explicit real SLA IDs so synthetic name:/__sla_idx_ IDs never collide regardless of order.
            for sla in slas:
                if not isinstance(sla, dict):
                    continue
                raw_sla_id = sla.get("id")
                if raw_sla_id is not None:
                    real_id = str(_strip_nul(_safe_str(raw_sla_id))).strip()
                    if real_id:
                        used_sla_ids.add(real_id)
            for sla_idx, sla in enumerate(slas):
                if not isinstance(sla, dict):
                    continue
                raw_sla_id = sla.get("id")
                real_id = str(_strip_nul(_safe_str(raw_sla_id))).strip() if raw_sla_id is not None else ""
                raw_name = str(_strip_nul(_safe_str(sla.get("name")))).strip() if sla.get("name") is not None else ""
                if real_id:
                    sla_id = real_id
                elif raw_name:
                    cand_id = f"name:{raw_name}"
                    if cand_id in used_sla_ids:
                        suffix = sla_idx
                        while f"{cand_id}#{suffix}" in used_sla_ids:
                            suffix += 1
                        cand_id = f"{cand_id}#{suffix}"
                    used_sla_ids.add(cand_id)
                    sla_id = cand_id
                else:
                    cand_id = f"__sla_idx_{sla_idx}"
                    if cand_id in used_sla_ids:
                        suffix = sla_idx
                        while f"__sla_idx_{suffix}" in used_sla_ids:
                            suffix += 1
                        cand_id = f"__sla_idx_{suffix}"
                    used_sla_ids.add(cand_id)
                    sla_id = cand_id
                sla_name = raw_name or sla_id
                ongoing = sla.get("ongoingCycle")
                raw_completed = sla.get("completedCycles")
                completed = [c for c in raw_completed if isinstance(c, dict)] if isinstance(raw_completed, list) else []
                cycles: list[tuple[int, bool, dict[str, Any]]] = [
                    (idx, True, cyc) for idx, cyc in enumerate(completed)
                ]
                if isinstance(ongoing, dict):
                    cycles.append((len(completed), False, ongoing))
                for cyc_idx, is_completed, cyc in cycles:
                    elapsed_obj = cyc.get("elapsedTime") if isinstance(cyc.get("elapsedTime"), dict) else {}
                    goal_obj = cyc.get("goalDuration") if isinstance(cyc.get("goalDuration"), dict) else {}
                    start_obj = cyc.get("startTime") if isinstance(cyc.get("startTime"), dict) else {}
                    stop_obj = cyc.get("stopTime") if isinstance(cyc.get("stopTime"), dict) else {}
                    full_sla_cid = f"{stable_ref}:{sla_id}:{cyc_idx}"
                    seen_sla_cycles[full_sla_cid] = {
                        "sla_cycle_id": full_sla_cid,
                        "issue_id": issue_id,
                        "issue_key": issue_key,
                        "sla_name": sla_name,
                        "is_completed": is_completed,
                        "breached": bool(cyc.get("breached", False)),
                        "paused": bool(cyc.get("paused", False)),
                        "elapsed_millis": _safe_int(elapsed_obj.get("millis")),
                        "goal_millis": _safe_int(goal_obj.get("millis")),
                        "start_time": parse_jira_timestamp(start_obj.get("iso8601")),
                        "stop_time": parse_jira_timestamp(stop_obj.get("iso8601")),
                        "synced_at": now,
                    }
            batch.jsm_sla_cycles.extend(seen_sla_cycles.values())

    text_customfields = [fid for fid, t in batch.customfield_types.items() if t == "TEXT"]
    if text_customfields:
        for row in batch.issues:
            for fid in text_customfields:
                if fid in row and row[fid] is not None and not isinstance(row[fid], str):
                    val = row[fid]
                    if isinstance(val, datetime):
                        row[fid] = val.isoformat()
                    elif isinstance(val, float) and math.isfinite(val) and val.is_integer():
                        row[fid] = _safe_str(int(val))
                    else:
                        row[fid] = _safe_str(val)

    batch.sprints = list(seen_sprints.values())
    return batch
