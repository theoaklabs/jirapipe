"""JiraPipe CLI entrypoint (audit, doctor, sync, license-info, check-license)."""

from __future__ import annotations

import base64
import errno
import json
import math
import os
import re
import sys
from urllib.parse import quote, unquote, urlparse

import click

from jirapipe import __version__
from jirapipe.audit import format_audit_report, run_audit
from jirapipe.destinations.parquet import ParquetDestination
from jirapipe.destinations.postgres import PostgresDestination
from jirapipe.jira_client import JiraClient
from jirapipe.license import LicenseError, verify_license_key
from jirapipe.pipeline import run_sync

_SECRET_KEY_RE = re.compile(r"(?i)\b(?:password|db[_-]?password|bearer|api[_-]?key|api[_-]?token|api[_-]?secret|oauth[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|x[-_]api[-_]key|token|secret)\s*=\s*")
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 -]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 -]*PRIVATE KEY-----|[\s\S]*)"
)
_COMMA_KV_RE = re.compile(r"[A-Za-z0-9_.-]+[ \t]*=")
_PARAM_ASSIGN_START_RE = re.compile(r"""(?:(?:"[A-Za-z0-9_.-]{1,64}")|(?:'[A-Za-z0-9_.-]{1,64}')|(?:\\+"[A-Za-z0-9_.-]{1,64}\\+")|(?:\\+'[A-Za-z0-9_.-]{1,64}\\+')|(?:[A-Za-z0-9_.-]{1,64}))[ \t]{0,8}=""")
_PARAM_AUTH_HEADER_RE = re.compile(
    r"""(?ix)(?<![A-Za-z0-9_])Authorization((?:\\*["'])?)[ \t]*:[ \t]*(?:\r?\n[ \t]*){0,4}((?:\\*["'])?)(?:Digest|AWS4-HMAC-SHA256)((?:[ \t]+(?:\r?\n[ \t]+){0,4}|(?:\r?\n[ \t]+){1,4}|:[ \t]*|(?:\\{0,4}\r?\n|\\{1,4}r\\{1,4}n|\\{1,4}n)(?:\\{1,4}t|[ \t])*|\\*["'](?:(?=[^\r\n,}\]\s])|[ \t]+(?=(?:"[A-Za-z0-9_.-]{1,64}"|'[A-Za-z0-9_.-]{1,64}'|\\+"[A-Za-z0-9_.-]{1,64}\\+"|\\+'[A-Za-z0-9_.-]{1,64}\\+'|["']?[A-Za-z0-9_.-]{1,64})[ \t]{0,8}=)|(?:\r?\n[ \t]*){1,4}(?=(?:"[A-Za-z0-9_.-]{1,64}"|'[A-Za-z0-9_.-]{1,64}'|\\+"[A-Za-z0-9_.-]{1,64}\\+"|\\+'[A-Za-z0-9_.-]{1,64}\\+'|["']?[A-Za-z0-9_.-]{1,64})[ \t]{0,8}=))))"""
)
_AUTH_HEADER_TOKEN_RE = re.compile(
    r"""(?ix)\b(?:
        ((?:\\*["'])?Authorization(?:\\*["'])?[ \t]*:[ \t]*(?:\r?\n[ \t]*){0,4}(?:\\*["'])?(?:Bearer|Basic|Token|ApiKey|NTLM|Negotiate)(?:[ \t]+(?:\r?\n[ \t]*){0,4}|(?:\r?\n[ \t]*){1,4}|:[ \t]*)(?:\\*["'])?)((?:\\\\|\\["' ](?=[A-Za-z0-9._~+/=%:;!*$@-])|\\(?!["'\\ ])|[A-Za-z0-9._~+/=%:;!*$@-]){2,})
      | (Bearer(?:[ \t]+(?:\r?\n[ \t]*){0,4}|(?:\r?\n[ \t]*){1,4}|:[ \t]*(?!!))(?:\\*["'])?)((?:\\\\|\\["' ](?=[A-Za-z0-9._~+/=%:;!*$@-])|\\(?!["'\\ ])|[A-Za-z0-9._~+/=%:;!*$@-]){2,})
      | (Basic(?:[ \t]+(?:\r?\n[ \t]*){0,2}|(?:\r?\n[ \t]*){1,2}|:[ \t]*)(?:\\*["'])?)([A-Za-z0-9._~+/=%:-]{4,})
      | ((?:Token|ApiKey)(?:[ \t]+(?:\r?\n[ \t]*){0,2}|(?:\r?\n[ \t]*){1,2}|:[ \t]*(?:\r?\n[ \t]*){0,2})(?:\\*["'])?)([A-Za-z0-9._~+/=%:;!*$@-]{8,})
    )"""
)
_JSON_PASSWORD_RE = re.compile(r'("(?:password|db[_-]?password|bearer|api[_-]?key|api[_-]?token|api[_-]?secret|oauth[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|x[-_]api[-_]key|token|secret)"\s*:\s*")((?:[^"\\]|\\.)*)(")', re.IGNORECASE)
_SINGLE_QUOTED_PASSWORD_RE = re.compile(
    r"('(?:password|db[_-]?password|bearer|api[_-]?key|api[_-]?token|api[_-]?secret|oauth[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|x[-_]api[-_]key|token|secret)'\s*:\s*')((?:''|\\.|[^'\\])*)(')",
    re.IGNORECASE,
)
_NUMERIC_PASSWORD_RE = re.compile(
    r"""((?:(?<!\\)\\+["']|(?<!\\)["'])(?:password|db[_-]?password|bearer|api[_-]?key|api[_-]?token|api[_-]?secret|oauth[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|x[-_]api[-_]key|token|secret)(?:(?<!\\)\\+["']|(?<!\\)["'])\s*:\s*)(-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)""",
    re.IGNORECASE,
)
_ESCAPED_JSON_KEY_RE = re.compile(r'(?<!\\)(\\+)"(password|db[_-]?password|bearer|api[_-]?key|api[_-]?token|api[_-]?secret|oauth[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|x[-_]api[-_]key|token|secret)\1"[ \t]*:[ \t]*((?<!\\)\\*)"', re.IGNORECASE)
_YAML_LINE_RE = re.compile(
    r"""(?i)^([ \t]*(?:(?:[0-9A-Za-z_.:T+\[\]()/=|-]+[ \t]+){1,48}|(?:-[ \t]+))?(?:["']?(?:password|db[_-]?password|bearer)["']?)[ \t]*:[ \t]*|[ \t]*(?:(?:[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T\S+|[ \t]+[0-9]{2}:[0-9]{2}:[0-9]{2}\S*)[ \t]+(?:\[?[A-Z]+\]?[ \t]+)?)|(?:-[ \t]+))?(?:["']?(?:api[_-]?key|api[_-]?token|api[_-]?secret|oauth[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|x[-_]api[-_]key|token|secret)["']?)[ \t]*:[ \t]*)"""
)
_YAML_FLOW_KEY_RE = re.compile(
    r"""(?i)([\{,][ \t]*(?:\r?\n[ \t]*)?["']?(?:password|db[_-]?password|bearer|api[_-]?key|api[_-]?token|api[_-]?secret|oauth[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|x[-_]api[-_]key|token|secret)["']?[ \t]*:[ \t]*(?:\r?\n[ \t]*)?)"""
)


def _find_yaml_inline_comment(val: str) -> int:
    """Strictly O(n) scan returning start index of whitespace run preceding '#', or -1."""
    idx = val.find("#")
    while idx != -1:
        if idx > 0 and val[idx - 1] in (" ", "\t"):
            start = idx - 1
            while start > 0 and val[start - 1] in (" ", "\t"):
                start -= 1
            return start
        idx = val.find("#", idx + 1)
    return -1


def _is_yaml_sq_bs_close(s: str, bs_idx: int, end: int, *, in_seq: bool = False) -> bool:
    """Return True when \\' at bs_idx closes a YAML 1.2 single-quoted scalar rather than escaping '."""
    nxt = bs_idx + 2
    if nxt >= end or s[nxt] in "\r\n":
        return True
    sp = nxt
    sp_limit = min(end, nxt + 64)
    while sp < sp_limit and s[sp] in " \t":
        sp += 1
    if sp >= end or s[sp] in "\r\n":
        return True
    ch = s[sp]
    if ch == "#" and sp > nxt:
        return True
    if ch in "}]":
        return (sp + 1 >= end) or (s[sp + 1] in ",}]\r\n \t")
    if ch == ",":
        k = sp + 1
        lim = min(end, k + 256)
        while k < lim and s[k] in " \t":
            k += 1
        if k >= end or s[k] in "}]\r\n":
            return True
        if in_seq and s[k] in "{[":
            return True
        if s[k] in ('"', "'"):
            q = s[k]
            k += 1
            while k < lim and s[k] not in "\r\n":
                if q == '"' and s[k] == "\\" and k + 1 < lim:
                    k += 2
                    continue
                if q == "'" and s[k] == "'" and k + 1 < lim and s[k + 1] == "'":
                    k += 2
                    continue
                if s[k] == q:
                    break
                k += 1
            if k < lim and s[k] == q:
                k += 1
                while k < lim and s[k] in " \t":
                    k += 1
                if in_seq:
                    return k >= end or s[k] in (":", ",", "]", "}", "\r", "\n")
                return k < lim and s[k] == ":" and (k + 1 >= end or s[k + 1] in " \t\r\n,}]")
            return False
        key_start = k
        while k < lim and (s[k].isalnum() or s[k] in "_.-"):
            k += 1
        if k > key_start:
            while k < lim and s[k] in " \t":
                k += 1
            if in_seq and (k >= end or s[k] in (",", "]", "}", "\r", "\n")):
                return True
            return k < lim and s[k] == ":" and (k + 1 >= end or s[k + 1] in " \t\r\n,}]")
        return False
    return False


def _redact_yaml_flow_passwords(text: str) -> str:
    """Strictly O(n) redactor for YAML/JSON flow mappings including tags/anchors and multiline {}/[] values."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _YAML_FLOW_KEY_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos : m.end()])
        i = m.end()
        tag_matched = False
        while i < n:
            tm = _YAML_TAG_ANCHOR_AT_POS_RE.match(text, i)
            if tm is not None:
                tag_matched = True
                i = tm.end()
                continue
            if text[i] == "#":
                nl = i
                while nl < n and text[nl] not in "\r\n":
                    nl += 1
                if nl < n:
                    if text[nl] == "\r" and nl + 1 < n and text[nl + 1] == "\n":
                        nl += 2
                    else:
                        nl += 1
                    while nl < n and text[nl] in " \t":
                        nl += 1
                out.append(text[i:nl])
                i = nl
                continue
            break
        if i >= n or text[i] in ",}]\r\n":
            if tag_matched:
                out.append("***")
            pos = i
            continue
        ch = text[i]
        if ch in "|>":
            start = i
            depth = 0
            in_q = ""
            while i < n:
                c = text[i]
                if in_q:
                    if in_q == '"' and c == "\\":
                        i += 2
                        continue
                    if in_q == "'" and c == "'":
                        if i + 1 < n and text[i + 1] == "'":
                            i += 2
                            continue
                        in_q = ""
                    elif c == in_q:
                        in_q = ""
                else:
                    if c in ('"', "'") and (i == start + 1 or text[i - 1] in " \t"):
                        in_q = c
                    elif c in "{[":
                        depth += 1
                    elif c in "}]":
                        if depth == 0:
                            break
                        depth -= 1
                    elif c == "," and depth == 0:
                        break
                i += 1
            if in_q:
                i = start
                depth = 0
                while i < n:
                    c = text[i]
                    if c in "{[":
                        depth += 1
                    elif c in "}]":
                        if depth == 0:
                            break
                        depth -= 1
                    elif c == "," and depth == 0:
                        break
                    i += 1
            out.append("***")
            pos = min(i, n)
            continue
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append('"***"')
            pos = min(i, n)
        elif ch == "'":
            i += 1
            while i < n:
                if (
                    text[i] == "\\"
                    and i + 1 < n
                    and text[i + 1] == "'"
                    and not _is_yaml_sq_bs_close(text, i, n)
                ):
                    i += 2
                elif text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    i += 1
            out.append("'***'")
            pos = min(i, n)
        elif ch in "{[":
            depth = 1
            bracket_stack = [ch]
            i += 1
            while i < n and depth > 0:
                c = text[i]
                if c == '"':
                    i += 1
                    while i < n:
                        if text[i] == "\\":
                            i += 2
                        elif text[i] == '"':
                            i += 1
                            break
                        else:
                            i += 1
                    continue
                if c == "'":
                    i += 1
                    in_seq_ctx = bool(bracket_stack) and bracket_stack[-1] == "["
                    while i < n:
                        if (
                            text[i] == "\\"
                            and i + 1 < n
                            and text[i + 1] == "'"
                            and not _is_yaml_sq_bs_close(text, i, n, in_seq=in_seq_ctx)
                        ):
                            i += 2
                        elif text[i] == "'":
                            if i + 1 < n and text[i + 1] == "'":
                                i += 2
                            else:
                                i += 1
                                break
                        else:
                            i += 1
                    continue
                if c in "{[":
                    depth += 1
                    bracket_stack.append(c)
                elif c in "}]":
                    if bracket_stack and bracket_stack[-1] == ("{" if c == "}" else "["):
                        bracket_stack.pop()
                        depth -= 1
                i += 1
            out.append("***")
            pos = min(i, n)
        else:
            start = i
            while i < n and text[i] not in ",}]\r\n":
                i += 1
            if i > start:
                out.append("***")
            pos = i
    return "".join(out)
_YAML_BLOCK_SCALAR_RE = re.compile(r"^(?:(?:!\S*|&\S*)\s+)*[|>](?:[+-]\d*|\d+[+-]?)?$")
_YAML_TAG_ANCHOR_PREFIX_RE = re.compile(r"^(?:(?:![^\s,}\]{\[\"']*|&[^\s,}\]{\[\"']+)(?:[ \t]+|(?=[,}\]{\[\"']|$))|&[ \t]*(?=[{\[\"'|>])|&[ \t]+(?=[&!]))+")
_YAML_TAG_ANCHOR_AT_POS_RE = re.compile(r"(?:(?:![^\s,}\]{\[\"']*|&[^\s,}\]{\[\"']+)(?:[ \t\r\n]+|(?=[,}\]{\[\"']|$))|&[ \t\r\n]*(?=[#{\[\"'|>])|&[ \t\r\n]+(?=[^\s,}\]]))+")
_PCT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")


def _strip_yaml_tag_anchor(s: str) -> str:
    return _YAML_TAG_ANCHOR_PREFIX_RE.sub("", s)


def _redact_param_auth_headers(text: str) -> str:
    """Strictly O(n) redactor for Authorization: Digest / AWS4-HMAC-SHA256 headers."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _PARAM_AUTH_HEADER_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        prefix = m.group(0)
        out.append(text[pos : m.end()])
        after_auth_q = m.group(1) or ""
        val_q = m.group(2) or ""
        sep = m.group(3) or ""
        lead_q = ""
        if m.start() > 0 and text[m.start() - 1] in ('"', "'"):
            q_end = m.start() - 1
            q_start = q_end
            while q_start > 0 and text[q_start - 1] == "\\":
                q_start -= 1
            lead_q = text[q_start : q_end + 1]
        if val_q and sep.startswith(val_q):
            open_q = ""
            open_bs = 0
        elif val_q:
            open_q = val_q[-1]
            open_bs = len(val_q) - 1
        elif lead_q and not after_auth_q:
            open_q = lead_q[-1]
            open_bs = len(lead_q) - 1
        else:
            open_q = ""
            open_bs = 0

        has_assign = (
            _PARAM_ASSIGN_START_RE.match(text, m.end()) is not None
            or (
                sep.endswith(('"', "'"))
                and m.end() > m.start()
                and _PARAM_ASSIGN_START_RE.match(text, m.end() - 1) is not None
            )
        )
        if not val_q and sep and sep.lstrip("\\")[:1] in ('"', "'") and not has_assign:
            pos = m.end()
            continue

        if (
            open_q == ""
            and not (val_q and sep.startswith(val_q))
            and sep
            and (
                (sep.startswith("\\") and sep.lstrip("\\").startswith(("n", "r", "\n", "\r")))
                or (sep[0] in "\r\n" and not sep.endswith((" ", "\t")))
            )
            and not has_assign
        ):
            pos = m.end()
            continue

        if open_q:
            i = m.end()
            bs = 0
            end = n
            while i < n:
                c = text[i]
                if c in "\r\n":
                    nl_end = i + 2 if (c == "\r" and i + 1 < n and text[i + 1] == "\n") else i + 1
                    j = nl_end
                    while j < n and text[j] in " \t":
                        j += 1
                    if j > nl_end and j < n and text[j] not in "\r\n":
                        i = j
                        bs = 0
                        continue
                    end = i
                    break
                if c == "\\":
                    bs += 1
                    i += 1
                    continue
                if c == open_q:
                    is_close = _is_closing_escaped_quote(bs, open_bs) if open_bs > 0 else (bs % 2 == 0)
                    if is_close:
                        end = i - open_bs
                        break
                bs = 0
                i += 1
        else:
            end = m.end()
            while end < n and text[end] not in "\r\n":
                end += 1
            while end < n:
                if text[end] == "\r" and end + 1 < n and text[end + 1] == "\n":
                    nl_end = end + 2
                elif text[end] == "\n":
                    nl_end = end + 1
                else:
                    break
                j = nl_end
                while j < n and text[j] in " \t":
                    j += 1
                if j > nl_end and j < n and text[j] not in "\r\n":
                    end = j
                    while end < n and text[end] not in "\r\n":
                        end += 1
                else:
                    break
            if end > m.end() and text[end - 1] == "}" and "{" not in text[m.end() : end]:
                end -= 1

        if end > m.end():
            out.append("***" if prefix.endswith((" ", "\t", "\n", "\r", '"', "'")) or sep.endswith(("\\n", "\\r", "\\t")) else " ***")
        pos = end
    return "".join(out)


def _redact_auth_match(m: re.Match[str]) -> str:
    if m.group(1) is not None:
        tok = m.group(2) or ""
        if len(tok) < 4 and "\\" not in tok:
            return m.group(0)
        prefix = m.group(1)
        return f"{prefix}***" if prefix.endswith((" ", "\t", "\n", "\r", '"', "'")) else f"{prefix} ***"
    if m.group(3) is not None:
        prefix = m.group(3)
        tok = m.group(4) or ""
        if len(tok) < 4 and "\\" not in tok:
            return m.group(0)
        if "\n" in prefix:
            tok_core = tok[:-1] if len(tok) > 1 and tok[-1] in ".:," else tok
            has_non_alpha = any(not c.isalpha() for c in tok_core)
            is_title_word = (
                len(tok_core) >= 2
                and tok_core[0].isupper()
                and tok_core[1:].islower()
                and tok_core.isalpha()
            )
            has_mixed_case = (
                any("a" <= c <= "z" for c in tok_core)
                and any("A" <= c <= "Z" for c in tok_core)
                and not is_title_word
            )
            is_long_lower = len(tok_core) >= 12 and tok_core.islower() and tok_core.isalpha()
            if not (has_non_alpha or has_mixed_case or is_long_lower):
                return m.group(0)
        return f"{prefix}***" if prefix.endswith((" ", "\t", "\n", "\r", '"', "'")) else f"{prefix} ***"
    if m.group(5) is not None:
        prefix = m.group(5)
        tok = m.group(6) or ""
        is_token_api = False
    else:
        prefix = m.group(7) or ""
        tok = m.group(8) or ""
        is_token_api = True
    tok_core = tok[:-1] if len(tok) > 1 and tok[-1] in ".:," else tok
    has_non_alpha = any(not c.isalpha() for c in tok_core)
    is_title_word = (
        len(tok_core) >= 2
        and tok_core[0].isupper()
        and tok_core[1:].islower()
        and tok_core.isalpha()
    )
    has_mixed_case = (
        any("a" <= c <= "z" for c in tok_core)
        and any("A" <= c <= "Z" for c in tok_core)
        and not is_title_word
    )
    is_colon_long_lower = (
        is_token_api
        and ":" in prefix
        and len(tok_core) >= 12
        and tok_core.islower()
        and tok_core.isalpha()
    )
    if has_non_alpha or has_mixed_case or is_colon_long_lower:
        return f"{prefix}***" if prefix.endswith((" ", "\t", "\n", "\r", '"', "'")) else f"{prefix} ***"
    return m.group(0)


def _is_closing_escaped_quote(bs_count: int, open_bs: int) -> bool:
    if bs_count < open_bs:
        return False
    if ((open_bs + 1) & open_bs) == 0:
        step = 2 * (open_bs + 1)
        return (bs_count - open_bs) % step == 0
    return bs_count == open_bs


def _is_valid_port(s: str) -> bool:
    return 1 <= len(s) <= 5 and s.isascii() and s.isdigit() and 1 <= int(s) <= 65535


def _looks_like_real_host(seg: str) -> bool:
    if not seg or any(ch.isspace() or ch in "'\"\\/" for ch in seg):
        return False
    if seg.startswith("["):
        end_b = seg.find("]")
        if end_b == -1:
            return False
        rest = seg[end_b + 1 :]
        if rest and not (rest.startswith(":") and _is_valid_port(rest[1:])):
            return False
        return ":" in seg[1:end_b]
    host = seg
    has_port = False
    if ":" in seg:
        if seg.count(":") != 1:
            return False
        h, p = seg.split(":", 1)
        if not _is_valid_port(p):
            return False
        host = h
        has_port = True
    low = host.rstrip(".").lower()
    if not low:
        return False
    if low == "localhost":
        return True
    if "." in low:
        return all(
            lbl
            and lbl[0] != "-"
            and lbl[-1] != "-"
            and all(c.isascii() and (c.isalnum() or c == "-") for c in lbl)
            for lbl in low.split(".")
        )
    if has_port:
        return (
            low[0] != "-"
            and low[-1] != "-"
            and all(c.isascii() and (c.isalnum() or c == "-") for c in low)
        )
    return False


def _find_uri_password_span(text: str, auth_start: int, end: int) -> tuple[int, int] | None:
    if auth_start >= end or text[auth_start] == "[":
        return None
    colon = text.find(":", auth_start, end)
    if colon == -1 or any(bad in text[auth_start:colon] for bad in ("/", "?", "#", "'", '"', "@", "[")):
        return None
    # Single O(n) reverse scan computing earliest delimiter (/, ?, #) after each '@'
    ats_rev: list[int] = []
    delims_rev: list[int] = []
    nearest_delim = end
    for i in range(end - 1, colon, -1):
        ch = text[i]
        if ch in "/?#,;":
            nearest_delim = i
        elif ch == "@":
            ats_rev.append(i)
            delims_rev.append(nearest_delim)
    if not ats_rev:
        return None
    ats = ats_rev[::-1]
    at_delims = delims_rev[::-1]
    if len(ats) == 1:
        scheme_end = auth_start - 3
        scheme_start = scheme_end
        while scheme_start > 0 and (text[scheme_start - 1].isalnum() or text[scheme_start - 1] in "+.-"):
            scheme_start -= 1
        scheme_low = text[scheme_start:scheme_end].lower() if scheme_end > scheme_start else ""
        if scheme_low in {"http", "https", "ws", "wss", "ftp"}:
            delim_pos = -1
            for j in range(colon + 1, ats[0]):
                if text[j] in "/?#":
                    delim_pos = j
                    break
            if delim_pos != -1:
                host_part = text[auth_start:colon]
                explicit_host = (
                    "." in host_part
                    or host_part.lower() == "localhost"
                    or (host_part.startswith("[") and host_part.endswith("]"))
                )
                if explicit_host and _looks_like_real_host(text[auth_start:delim_pos]):
                    if text[delim_pos] in "?#":
                        return None
                    post_seg = text[ats[0] + 1 : at_delims[0]].rstrip(")>],;\"'\\}")
                    if (
                        any(c in "?#" for c in text[delim_pos : ats[0]])
                        or not _looks_like_real_host(post_seg)
                        or ("/" in text[delim_pos + 1 : ats[0]] and at_delims[0] == end)
                    ):
                        return None
        return (colon + 1, ats[0]) if colon + 1 < ats[0] else None

    # Track whether a ?, #, or / precedes each '@' after the first '@'
    has_delim_before: list[bool] = [False] * len(ats)
    has_qf_before: list[bool] = [False] * len(ats)
    seen_delim = False
    seen_qf = False
    prev_pos = ats[0]
    for i in range(1, len(ats)):
        cur_pos = ats[i]
        # O(n) amortized across all gaps between consecutive '@'
        eq_pos = text.rfind("=", prev_pos + 1, cur_pos)
        for j in range(prev_pos + 1, cur_pos):
            ch = text[j]
            if ch in "/?#":
                seen_delim = True
                if ch in "?#":
                    seen_qf = True
            elif ch in ",;" and not seen_qf:
                if j < eq_pos or text[j + 1 : j + 8].lower() == "mailto:":
                    seen_qf = True
            if seen_delim and seen_qf:
                break
        has_delim_before[i] = seen_delim
        has_qf_before[i] = seen_qf
        prev_pos = cur_pos

    m = len(ats)
    has_later_real: list[bool] = [False] * m
    seen_real = False
    for i in range(m - 1, -1, -1):
        has_later_real[i] = seen_real
        if i == m - 1 or at_delims[i] < ats[i + 1]:
            if _looks_like_real_host(text[ats[i] + 1 : at_delims[i]].rstrip(")>],;\"'\\}")):
                seen_real = True

    is_real: list[bool] = [False] * m
    host_cand: list[bool] = [False] * m
    is_strong: list[bool] = [False] * m
    is_path_at_prefix: list[bool] = [False] * m
    clean_segs: list[str] = [""] * m
    has_pre_qf_anchored_host = False
    for i in range(m):
        at_pos = ats[i]
        if i < m - 1 and at_delims[i] >= ats[i + 1]:
            # Immediately followed by another '@' before any delimiter; cannot be a host
            continue
        d = at_delims[i]
        clean_seg = text[at_pos + 1 : d].rstrip(")>],;\"'\\}")
        clean_segs[i] = clean_seg
        is_path_at_prefix[i] = at_pos > colon + 1 and text[at_pos - 1] == "/"
        real = _looks_like_real_host(clean_seg)
        dotless_label_ok = (
            bool(clean_seg)
            and not is_path_at_prefix[i]
            and not has_qf_before[i]
            and clean_seg[0] != "-"
            and clean_seg[-1] != "-"
            and all(c.isascii() and (c.isalnum() or c == "-") for c in clean_seg)
        )
        is_dotless_host = dotless_label_ok and d < end and text[d] in "/?#"
        if not is_dotless_host and dotless_label_ok and d < end and text[d] in ",;":
            if i == m - 1:
                is_dotless_host = True
            else:
                after_sep = text[d + 1 : ats[i + 1]]
                if after_sep.lower().startswith("mailto:") or "=" in after_sep or not has_later_real[i]:
                    is_dotless_host = True
        is_real[i] = real
        host_cand[i] = real or is_dotless_host
        has_path_after = d < end and text[d] == "/"
        has_port_after = (":" in clean_seg and not clean_seg.startswith("[")) or (
            clean_seg.startswith("[") and "]:" in clean_seg
        )
        if host_cand[i] and not is_path_at_prefix[i]:
            if not has_qf_before[i] and (has_path_after or has_port_after):
                is_strong[i] = True
                has_pre_qf_anchored_host = True
            elif has_path_after or not has_qf_before[i]:
                is_strong[i] = True
            elif has_port_after and not has_pre_qf_anchored_host:
                is_strong[i] = True

    has_later_strong: list[bool] = [False] * m
    seen_strong = False
    for i in range(m - 1, -1, -1):
        has_later_strong[i] = seen_strong
        if is_strong[i]:
            seen_strong = True

    chosen_at = ats[0]
    last_before_qf: int | None = None
    for i in range(m):
        at_pos = ats[i]
        if i < m - 1 and at_delims[i] >= ats[i + 1]:
            continue
        if not has_qf_before[i]:
            last_before_qf = at_pos
        if i == m - 1:
            if is_strong[i] or (host_cand[i] and not has_qf_before[i]) or not has_delim_before[i]:
                chosen_at = ats[-1]
            elif last_before_qf is not None:
                chosen_at = last_before_qf
            break
        if host_cand[i]:
            if not has_later_strong[i]:
                chosen_at = at_pos
                break
    if colon + 1 >= chosen_at:
        return None
    return (colon + 1, chosen_at)


def _redact_uri_passwords(text: str) -> str:
    """Strictly O(n) URI password redactor handling raw '/' and '@' inside passwords without ReDoS."""
    if "://" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    seg_ws_end = -1
    seg_last_at = -1
    seg_last_any_at = -1
    seg_next_colon = -2
    seg_next_delim = -2
    seg_next_q_cache: dict[tuple[str, int], int] = {}
    max_failed_q_scan = -1
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(text[pos:])
            break
        # Walk back over valid URI scheme chars
        s = sep
        while s > pos and (text[s - 1].isalnum() or text[s - 1] in "+.-"):
            s -= 1
        if s == sep or not text[s].isascii() or not text[s].isalpha():
            out.append(text[pos : sep + 3])
            pos = sep + 3
            continue
        if s > 0 and (text[s - 1].isalnum() or text[s - 1] in "+.-"):
            out.append(text[pos : sep + 3])
            pos = sep + 3
            continue
        auth_start = sep + 3
        open_q = text[s - 1] if (s > 0 and text[s - 1] in ('"', "'")) else ""
        open_q_bs = 0
        if open_q:
            bs_idx = s - 2
            while bs_idx >= 0 and text[bs_idx] == "\\":
                open_q_bs += 1
                bs_idx -= 1
        # Amortized O(n): compute whitespace boundary, last '@', first ':', and first delim once per segment
        if auth_start >= seg_ws_end:
            seg_ws_end = auth_start
            while seg_ws_end < n and text[seg_ws_end] not in " \t\r\n\v\f":
                seg_ws_end += 1
            at_search_end = seg_ws_end
            seg_last_at = -1
            while at_search_end > auth_start:
                at_idx = text.rfind("@", auth_start, at_search_end)
                if at_idx == -1:
                    break
                h_end = at_idx + 1
                while h_end < seg_ws_end and text[h_end] not in "/?#,;\"'@":
                    h_end += 1
                cand = text[at_idx + 1 : h_end].rstrip(")>],;\"'\\}")
                is_dotless_cand = (
                    bool(cand)
                    and h_end < seg_ws_end
                    and text[h_end] == "/"
                    and cand[0] != "-"
                    and cand[-1] != "-"
                    and all(c.isascii() and (c.isalnum() or c == "-") for c in cand)
                )
                if _looks_like_real_host(cand) or is_dotless_cand:
                    seg_last_at = at_idx
                    break
                at_search_end = at_idx
            seg_last_any_at = -1
            any_at_idx = text.rfind("@", auth_start, seg_ws_end)
            while any_at_idx != -1:
                if any_at_idx + 1 < seg_ws_end and text[any_at_idx + 1].isalnum():
                    seg_last_any_at = any_at_idx
                    break
                any_at_idx = text.rfind("@", auth_start, any_at_idx)
            seg_next_colon = -2
            seg_next_delim = -2
            seg_next_q_cache = {}
        ws_end = seg_ws_end
        last_at = seg_last_at
        seg_next_q = -1
        if open_q in ('"', "'"):
            q_key = (open_q, open_q_bs)
            if q_key in seg_next_q_cache or len(seg_next_q_cache) < 8:
                cur_q = seg_next_q_cache.get(q_key, -2)
                if cur_q == -2 or (cur_q != -1 and cur_q < auth_start):
                    q_scan = auth_start
                    found_q = -1
                    while q_scan < ws_end:
                        idx_q = text.find(open_q, q_scan, ws_end)
                        if idx_q == -1:
                            break
                        bs_c = 0
                        bs_p = idx_q - 1
                        while bs_p >= auth_start and text[bs_p] == "\\":
                            bs_c += 1
                            bs_p -= 1
                        is_close_q = (
                            _is_closing_escaped_quote(bs_c, open_q_bs)
                            if open_q_bs > 0
                            else (bs_c % 2 == 0)
                        )
                        if is_close_q and (idx_q + 1 == ws_end or text[idx_q + 1] in ",;}])>\"'\\"):
                            found_q = idx_q
                            break
                        q_scan = idx_q + 1
                    cur_q = found_q
                    seg_next_q_cache[q_key] = cur_q
                seg_next_q = cur_q
        if seg_next_colon == -2 or (seg_next_colon != -1 and seg_next_colon < auth_start):
            seg_next_colon = text.find(":", auth_start, ws_end)
        colon = seg_next_colon
        valid_userinfo_prefix = (
            colon != -1
            and not any(bad in text[auth_start:colon] for bad in ("/", "?", "#", "'", '"', "@", "["))
        )
        first_delim = -1
        if valid_userinfo_prefix:
            if seg_next_delim == -2 or (seg_next_delim != -1 and seg_next_delim <= colon):
                found_d = -1
                for j in range(colon + 1, ws_end):
                    if text[j] in "/?#":
                        found_d = j
                        break
                seg_next_delim = found_d
            first_delim = seg_next_delim
        is_host_port_prefix = (
            valid_userinfo_prefix
            and first_delim != -1
            and _looks_like_real_host(text[auth_start:first_delim])
        )
        # Find boundary of this URI token, ignoring literal '://' inside userinfo passwords
        scan_from = auth_start
        at_scan_pos = colon + 1 if valid_userinfo_prefix else ws_end
        found_completed_host = False
        end = n
        while True:
            next_sep = text.find("://", scan_from, ws_end)
            if next_sep == -1:
                break
            ns = next_sep
            while ns > auth_start and (text[ns - 1].isalnum() or text[ns - 1] in "+.-"):
                ns -= 1
            if ns == auth_start or (ns > auth_start and text[ns - 1] == ":"):
                # Literal '://' right after user: (e.g., user:p://w@host) - keep scanning past it
                scan_from = next_sep + 3
                continue
            while at_scan_pos < ns:
                at_idx = text.find("@", at_scan_pos, ns)
                if at_idx == -1:
                    at_scan_pos = ns
                    break
                h_end = at_idx + 1
                while h_end < ns and text[h_end] not in "/?#,;\"'":
                    h_end += 1
                cand = text[at_idx + 1 : h_end].rstrip(")>],;\"'\\}")
                is_dotless_cand = (
                    bool(cand)
                    and h_end < ns
                    and text[h_end] in "/?#"
                    and cand[0] != "-"
                    and cand[-1] != "-"
                    and all(c.isascii() and (c.isalnum() or c == "-") for c in cand)
                )
                if _looks_like_real_host(cand) or is_dotless_cand:
                    found_completed_host = True
                at_scan_pos = at_idx + 1
            has_scheme = ns < next_sep and text[ns].isascii() and text[ns].isalpha()
            is_sep_uri = has_scheme and (
                (is_host_port_prefix and first_delim < ns and text[ns - 1] in ",;=?&#()<>\"'")
                or (text[ns - 1] in "?#" and first_delim != -1 and first_delim < ns)
                or found_completed_host
                or not valid_userinfo_prefix
                or (open_q != "" and seg_next_q != -1 and seg_next_q < ns)
            )
            if (
                not is_sep_uri
                and valid_userinfo_prefix
                and (
                    last_at > next_sep + 2
                    or (seg_last_any_at > next_sep + 2 and text[ns - 1] not in ",;\"'()[]{}<>?#")
                )
            ):
                scan_from = next_sep + 3
                continue
            end = ns if has_scheme else next_sep
            break
        i = auth_start
        saw_at_before_i = False
        in_quoted_userinfo_space = False
        in_quoted_end_q = -1
        while i < end:
            ch = text[i]
            if in_quoted_userinfo_space:
                if i == in_quoted_end_q:
                    end = i
                    break
                i += 1
                continue
            if ch == "@":
                saw_at_before_i = True
            if ch in " \t\r\n\v\f":
                if (
                    ch in " \t\r\n"
                    and open_q
                    and valid_userinfo_prefix
                    and not saw_at_before_i
                    and not (is_host_port_prefix and first_delim < i)
                    and i >= max_failed_q_scan
                ):
                    la = i
                    la_limit = min(n, i + 4096)
                    next_q = -1
                    next_q_tok_start = -1
                    saw_at_la = False
                    saw_qcolon_la = False
                    saw_sep_la = False
                    while la < la_limit:
                        c_la = text[la]
                        if c_la == "\n" and (
                            (la + 1 < la_limit and text[la + 1] == "\n")
                            or (la + 2 < la_limit and text[la + 1 : la + 3] == "\r\n")
                        ):
                            break
                        if c_la == "@":
                            saw_at_la = True
                        elif c_la == ":" and la + 2 < n and text[la + 1 : la + 3] == "//" and saw_at_la:
                            saw_sep_la = True
                            break
                        elif c_la == open_q:
                            q_bs = 0
                            q_bj = la - 1
                            while q_bj >= auth_start and text[q_bj] == "\\":
                                q_bs += 1
                                q_bj -= 1
                            is_la_close = (
                                _is_closing_escaped_quote(q_bs, open_q_bs)
                                if open_q_bs > 0
                                else (q_bs % 2 == 0)
                            )
                            if is_la_close:
                                if la + 1 < n and text[la + 1] == ":" and not saw_at_la:
                                    saw_qcolon_la = True
                                    break
                                if la + 1 < n and text[la + 1] == "," and not saw_at_la:
                                    pk = la + 2
                                    while pk < la_limit and text[pk] in " \t":
                                        pk += 1
                                    pk_unq = pk + 1 if pk < la_limit and text[pk] in "\"'" else pk
                                    if (
                                        text[pk_unq : pk_unq + 7].lower() == "mailto:"
                                        or _COMMA_KV_RE.match(text, pk) is not None
                                    ):
                                        saw_sep_la = True
                                        break
                                    sc_end = text.find("://", pk, min(la_limit, pk + 32))
                                    if (
                                        sc_end > pk
                                        and text[pk].isascii()
                                        and text[pk].isalpha()
                                        and all(c.isalnum() or c in "+.-" for c in text[pk:sc_end])
                                    ):
                                        saw_sep_la = True
                                        break
                                    la += 1
                                    continue
                                next_q = la
                                next_q_tok_start = la - (open_q_bs if open_q_bs > 0 else 0)
                                break
                        la += 1
                    if next_q != -1 and saw_at_la and not saw_qcolon_la and not saw_sep_la:
                        in_quoted_userinfo_space = True
                        in_quoted_end_q = next_q_tok_start
                        end = max(end, next_q)
                        i += 1
                        continue
                    max_failed_q_scan = max(max_failed_q_scan, la)
                end = i
                break
            if open_q and ch == open_q:
                bs = 0
                bs_j = i - 1
                while bs_j >= auth_start and text[bs_j] == "\\":
                    bs += 1
                    bs_j -= 1
                is_close = (
                    _is_closing_escaped_quote(bs, open_q_bs)
                    if open_q_bs > 0
                    else (bs % 2 == 0)
                )
                if is_close:
                    q_tok_start = i - (open_q_bs if open_q_bs > 0 else 0)
                    is_term = (
                        i + 1 >= end
                        or text[i + 1] in " \t\r\n\v\f;)}]>"
                        or (
                            text[i + 1] == ","
                            and (
                                i + 2 >= end
                                or text[i + 2] in " \t\r\n\v\f\"'{}[]\\-"
                                or text[i + 2].isalnum()
                            )
                        )
                    )
                    if is_term:
                        if (
                            i + 2 < n
                            and text[i + 1] == ","
                            and valid_userinfo_prefix
                            and not saw_at_before_i
                            and not (is_host_port_prefix and first_delim < i)
                            and i >= max_failed_q_scan
                        ):
                            la_limit = min(n, i + 4096)
                            ws_start = i + 2
                            while ws_start < la_limit and text[ws_start] in " \t":
                                ws_start += 1
                            la = ws_start
                            next_q = -1
                            next_q_tok_start = -1
                            saw_at = False
                            saw_qcolon = False
                            ws_unq = ws_start + 1 if ws_start < la_limit and text[ws_start] in "\"'" else ws_start
                            saw_sep_la = text[ws_unq : ws_unq + 7].lower() == "mailto:"
                            while not saw_sep_la and la < la_limit and text[la] not in "\r\n":
                                c_la = text[la]
                                if c_la == "@":
                                    saw_at = True
                                elif (
                                    c_la == "="
                                    and not saw_at
                                    and la > ws_start
                                    and bool(key_part := text[ws_start:la].rstrip(" \t"))
                                    and all(c.isalnum() or c in "_.-" for c in key_part)
                                ):
                                    saw_sep_la = True
                                    break
                                elif c_la == ":" and la + 2 < n and text[la + 1 : la + 3] == "//" and (
                                    saw_at
                                    or (
                                        la > ws_start
                                        and text[ws_start].isascii()
                                        and text[ws_start].isalpha()
                                        and all(c.isalnum() or c in "+.-" for c in text[ws_start:la])
                                    )
                                ):
                                    saw_sep_la = True
                                    break
                                elif c_la == open_q:
                                    q_bs = 0
                                    q_bj = la - 1
                                    while q_bj >= i + 2 and text[q_bj] == "\\":
                                        q_bs += 1
                                        q_bj -= 1
                                    is_la_close = (
                                        _is_closing_escaped_quote(q_bs, open_q_bs)
                                        if open_q_bs > 0
                                        else (q_bs % 2 == 0)
                                    )
                                    if is_la_close:
                                        if la + 1 < n and text[la + 1] == ":" and not saw_at:
                                            saw_qcolon = True
                                        else:
                                            next_q = la
                                            next_q_tok_start = la - (open_q_bs if open_q_bs > 0 else 0)
                                        break
                                la += 1
                            if next_q != -1 and saw_at and not saw_qcolon and not saw_sep_la:
                                in_quoted_userinfo_space = True
                                in_quoted_end_q = next_q_tok_start
                                end = max(end, next_q)
                                i += 1
                                continue
                            max_failed_q_scan = max(max_failed_q_scan, la)
                        end = q_tok_start
                        break
            i += 1
        span = _find_uri_password_span(text, auth_start, end)
        if span is not None:
            pw_start, at_pos = span
            out.append(text[pos:pw_start])
            out.append("***@")
            pos = at_pos + 1
            continue
        out.append(text[pos:end])
        pos = max(end, auth_start)
    return "".join(out)


def _extract_uri_password_linear(dsn: str) -> str | None:
    sep = dsn.find("://")
    if sep == -1:
        return None
    auth_start = sep + 3
    end = len(dsn)
    for i in range(auth_start, end):
        if dsn[i] in " \t\r\n\v\f":
            end = i
            break
    span = _find_uri_password_span(dsn, auth_start, end)
    if span is None:
        return None
    return dsn[span[0] : span[1]]


def _redact_escaped_json_password(text: str) -> str:
    """Linear-time redactor for nested JSON \\\"password\\\":\\\"...\\\" / \\\"bearer\\\" across arbitrary escaping depths."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _ESCAPED_JSON_KEY_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        open_bs = len(m.group(3))
        out.append(text[pos : m.end()])
        i = m.end()
        closed = False
        while i < n:
            if text[i] == "\\":
                bs_start = i
                while i < n and text[i] == "\\":
                    i += 1
                bs_count = i - bs_start
                if i < n and text[i] == '"':
                    if (open_bs == 0 and bs_count % 2 == 0) or (
                        open_bs > 0 and _is_closing_escaped_quote(bs_count, open_bs)
                    ):
                        out.append("***" + ("\\" * open_bs) + '"')
                        i += 1
                        closed = True
                        break
                    i += 1
            elif open_bs == 0 and text[i] == '"':
                out.append('***"')
                i += 1
                closed = True
                break
            else:
                i += 1
        if not closed:
            out.append("***")
        pos = i
    return "".join(out)


def _redact_yaml_passwords(text: str) -> str:
    """Linear-time redactor for YAML password: values (inline, list, flow, multiline quoted, next-line, block scalars)."""
    text = _redact_yaml_flow_passwords(text)
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _YAML_LINE_RE.match(line)
        if not m:
            out.append(line)
            i += 1
            continue
        prefix = m.group(1)
        rest = line[m.end() :]
        base_indent = len(prefix) - len(prefix.lstrip(" \t"))
        stripped_eol = rest.rstrip("\r\n")
        eol = rest[len(stripped_eol) :]
        val = stripped_eol
        stripped_val = val.lstrip(" \t")
        cm_pos = _find_yaml_inline_comment(val)
        if stripped_val.startswith("#"):
            val_no_comment = ""
        elif stripped_val and stripped_val[0] not in ('"', "'") and cm_pos != -1:
            val_no_comment = val[:cm_pos]
        else:
            val_no_comment = val
        # Empty inline value (including comment-only or standalone tag/anchor): redact next-line scalar(s)
        val_untagged = _strip_yaml_tag_anchor(val_no_comment.lstrip(" \t"))
        bare_amp_nonmap = False
        if val_no_comment.strip() == "&" and i + 1 < len(lines):
            for p_idx in range(i + 1, len(lines)):
                peek = lines[p_idx]
                if not peek.strip():
                    continue
                pk_s = peek.rstrip("\r\n")
                pk_indent = len(pk_s) - len(pk_s.lstrip(" \t"))
                pk_trim = pk_s.lstrip(" \t")
                if pk_trim.startswith("#"):
                    continue
                if pk_indent > base_indent and not re.match(r"^[A-Za-z0-9_.-]+[ \t]*:(?:[ \t]|$)", pk_trim):
                    bare_amp_nonmap = True
                break
        if not val_no_comment.strip() or not val_untagged.strip() or bare_amp_nonmap:
            is_list_item_key = prefix.lstrip(" \t").startswith("- ")
            if not val_no_comment.strip():
                out.append(line)
            else:
                out.append(f"{prefix}***{eol}")
            i += 1
            open_q = ""
            while i < len(lines):
                nxt = lines[i]
                if not nxt.strip():
                    out.append(nxt)
                    i += 1
                    continue
                nxt_s = nxt.rstrip("\r\n")
                nxt_eol = nxt[len(nxt_s) :]
                nxt_indent = len(nxt_s) - len(nxt_s.lstrip(" \t"))
                nxt_trim = nxt_s.lstrip(" \t")
                if open_q:
                    k = 0
                    while k < len(nxt_s):
                        if open_q == '"' and nxt_s[k] == "\\":
                            k += 2
                        elif open_q == "'" and nxt_s[k] == "'" and k + 1 < len(nxt_s) and nxt_s[k + 1] == "'":
                            k += 2
                        elif nxt_s[k] == open_q:
                            open_q = ""
                            break
                        else:
                            k += 1
                    out.append(f"{nxt_s[:nxt_indent]}***{nxt_eol}")
                    i += 1
                    continue
                if nxt_trim.startswith("#"):
                    out.append(nxt)
                    i += 1
                    continue
                if nxt_indent > base_indent or (
                    not is_list_item_key and nxt_indent == base_indent and nxt_trim.startswith("- ")
                ):
                    scalar_part = nxt_trim[2:].lstrip(" \t") if nxt_trim.startswith("- ") else nxt_trim
                    scalar_part = _strip_yaml_tag_anchor(scalar_part)
                    if scalar_part and scalar_part[0] in ('"', "'"):
                        q = scalar_part[0]
                        closed = False
                        j = 1
                        while j < len(scalar_part):
                            if q == '"' and scalar_part[j] == "\\":
                                j += 2
                            elif q == "'" and scalar_part[j] == "'" and j + 1 < len(scalar_part) and scalar_part[j + 1] == "'":
                                j += 2
                            elif scalar_part[j] == q:
                                closed = True
                                break
                            else:
                                j += 1
                        if not closed:
                            open_q = q
                    out.append(f"{nxt_s[:nxt_indent]}***{nxt_eol}")
                    i += 1
                else:
                    break
            continue
        # Block scalar header (supports YAML 1.2 |+2, |2+, tags, and anchors)
        if _YAML_BLOCK_SCALAR_RE.match(val_no_comment.strip()):
            out.append(f"{prefix}***{eol}")
            i += 1
            seen_content = False
            while i < len(lines):
                nxt = lines[i]
                if not nxt.strip():
                    out.append(nxt)
                    i += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                if nxt_indent > base_indent:
                    seen_content = True
                    nxt_eol = nxt[len(nxt.rstrip("\r\n")) :]
                    nxt_pad = nxt[:nxt_indent]
                    out.append(f"{nxt_pad}***{nxt_eol}")
                    i += 1
                elif not seen_content and nxt.lstrip(" \t").startswith("#"):
                    out.append(nxt)
                    i += 1
                else:
                    break
            continue
        # Multiline YAML flow collection ({...} or [...])
        val_stripped = _strip_yaml_tag_anchor(val.lstrip(" \t"))
        if val_stripped and val_stripped[0] in "{[":
            depth = 0
            bracket_stack: list[str] = []
            j = 0
            vs_len = len(val_stripped)
            while j < vs_len:
                c = val_stripped[j]
                if c == '"':
                    j += 1
                    while j < vs_len:
                        if val_stripped[j] == "\\":
                            j += 2
                        elif val_stripped[j] == '"':
                            j += 1
                            break
                        else:
                            j += 1
                    continue
                if c == "'":
                    j += 1
                    in_seq_ctx = bool(bracket_stack) and bracket_stack[-1] == "["
                    while j < vs_len:
                        if (
                            val_stripped[j] == "\\"
                            and j + 1 < vs_len
                            and val_stripped[j + 1] == "'"
                            and not _is_yaml_sq_bs_close(val_stripped, j, vs_len, in_seq=in_seq_ctx)
                        ):
                            j += 2
                        elif val_stripped[j] == "'" and j + 1 < vs_len and val_stripped[j + 1] == "'":
                            j += 2
                        elif val_stripped[j] == "'":
                            j += 1
                            break
                        else:
                            j += 1
                    continue
                if c in "{[":
                    depth += 1
                    bracket_stack.append(c)
                elif c in "}]":
                    if bracket_stack and bracket_stack[-1] == ("{" if c == "}" else "["):
                        bracket_stack.pop()
                        depth -= 1
                        if depth == 0:
                            break
                j += 1
            out.append(f"{prefix}***{eol}")
            i += 1
            while depth > 0 and i < len(lines):
                nxt = lines[i]
                nxt_s = nxt.rstrip("\r\n")
                nxt_eol = nxt[len(nxt_s) :]
                k = 0
                ns_len = len(nxt_s)
                while k < ns_len and depth > 0:
                    c = nxt_s[k]
                    if c == '"':
                        k += 1
                        while k < ns_len:
                            if nxt_s[k] == "\\":
                                k += 2
                            elif nxt_s[k] == '"':
                                k += 1
                                break
                            else:
                                k += 1
                        continue
                    if c == "'":
                        k += 1
                        in_seq_ctx = bool(bracket_stack) and bracket_stack[-1] == "["
                        while k < ns_len:
                            if (
                                nxt_s[k] == "\\"
                                and k + 1 < ns_len
                                and nxt_s[k + 1] == "'"
                                and not _is_yaml_sq_bs_close(nxt_s, k, ns_len, in_seq=in_seq_ctx)
                            ):
                                k += 2
                            elif nxt_s[k] == "'" and k + 1 < ns_len and nxt_s[k + 1] == "'":
                                k += 2
                            elif nxt_s[k] == "'":
                                k += 1
                                break
                            else:
                                k += 1
                        continue
                    if c in "{[":
                        depth += 1
                        bracket_stack.append(c)
                    elif c in "}]":
                        if bracket_stack and bracket_stack[-1] == ("{" if c == "}" else "["):
                            bracket_stack.pop()
                            depth -= 1
                    k += 1
                pad_len = len(nxt_s) - len(nxt_s.lstrip(" \t"))
                out.append(f"{nxt_s[:pad_len]}***{nxt_eol}")
                i += 1
            continue
        # Multiline quoted YAML scalar (including optional tags/anchors before quote)
        if val_stripped and val_stripped[0] in ('"', "'"):
            q = val_stripped[0]
            closed = False
            j = 1
            while j < len(val_stripped):
                if q == '"' and val_stripped[j] == "\\":
                    j += 2
                elif q == "'" and val_stripped[j] == "'" and j + 1 < len(val_stripped) and val_stripped[j + 1] == "'":
                    j += 2
                elif val_stripped[j] == q:
                    closed = True
                    break
                else:
                    j += 1
            out.append(f"{prefix}***{eol}")
            i += 1
            while not closed and i < len(lines):
                nxt = lines[i]
                nxt_s = nxt.rstrip("\r\n")
                nxt_eol = nxt[len(nxt_s) :]
                k = 0
                while k < len(nxt_s):
                    if q == '"' and nxt_s[k] == "\\":
                        k += 2
                    elif q == "'" and nxt_s[k] == "'" and k + 1 < len(nxt_s) and nxt_s[k + 1] == "'":
                        k += 2
                    elif nxt_s[k] == q:
                        closed = True
                        break
                    else:
                        k += 1
                pad_len = len(nxt_s) - len(nxt_s.lstrip(" \t"))
                out.append(f"{nxt_s[:pad_len]}***{nxt_eol}")
                i += 1
            continue
        # Preserve trailing YAML comment if unquoted
        if cm_pos != -1:
            comment = val[cm_pos:]
            out.append(f"{prefix}***{comment}{eol}")
        else:
            out.append(f"{prefix}***{eol}")
        i += 1
    return "".join(out)


def _redact_password_kv(text: str) -> str:
    """Linear-time redactor for password=/bearer= values (plain, quoted, doubled-quote, escaped outer quote)."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _SECRET_KEY_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos : m.end()])
        i = m.end()
        if i >= n:
            pos = i
            break

        ch = text[i]
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                elif text[i] == quote:
                    if i + 1 < n and text[i + 1] == quote:
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    i += 1
            out.append("***")
            pos = min(i, n)
            continue

        if ch == "\\" and i + 1 < n:
            bs_start = i
            while i < n and text[i] == "\\":
                i += 1
            bs_count = i - bs_start
            if i < n and text[i] in ("'", '"'):
                quote = text[i]
                i += 1
                if bs_count % 2 == 1:
                    while i < n:
                        if text[i] == "\\":
                            inner_bs_start = i
                            while i < n and text[i] == "\\":
                                i += 1
                            inner_bs_count = i - inner_bs_start
                            if i < n and text[i] == quote:
                                i += 1
                                if _is_closing_escaped_quote(inner_bs_count, bs_count):
                                    break
                        else:
                            i += 1
                else:
                    while i < n:
                        if text[i] == "\\":
                            i += 2
                        elif text[i] == quote:
                            i += 1
                            break
                        else:
                            i += 1
                out.append("***")
                pos = min(i, n)
                continue
            i = bs_start

        val_start = i
        while i < n and text[i] not in " \t\r\n\v\f&;\"'":
            i += 1
        if i > val_start:
            out.append("***")
        pos = i
    return "".join(out)


def _extract_dsn_secrets(dsn: str | None) -> list[str]:
    if not dsn or "://" not in dsn:
        return []
    out: list[str] = []
    pw_candidates: list[str] = []
    lin_pw = _extract_uri_password_linear(dsn)
    if lin_pw:
        pw_candidates.append(lin_pw)
    try:
        parsed_pw = urlparse(dsn).password
    except ValueError:
        parsed_pw = None
    if parsed_pw and parsed_pw not in pw_candidates:
        pw_candidates.append(parsed_pw)
    for pw in pw_candidates:
        cur = pw
        if cur not in out:
            out.append(cur)
        for _ in range(6):
            decoded = unquote(cur)
            if not decoded or decoded == cur:
                break
            if decoded not in out:
                out.append(decoded)
            cur = decoded
        encoded = quote(cur, safe="")
        if encoded and encoded != cur and encoded not in out:
            out.append(encoded)
    return out


def _redact_secrets(message: str, extra_secrets: list[str | None] | None = None) -> str:
    """Strip DSN passwords, PEM keys, auth headers, JSON/YAML/kv secrets, and configured secrets."""
    text = str(message)
    text = _PEM_BLOCK_RE.sub("[REDACTED PRIVATE KEY]", text)
    if "://" in text:
        text = _redact_uri_passwords(text)
    text = _redact_param_auth_headers(text)
    text = _AUTH_HEADER_TOKEN_RE.sub(_redact_auth_match, text)
    text = _JSON_PASSWORD_RE.sub(r"\1***\3", text)
    text = _redact_escaped_json_password(text)
    text = _SINGLE_QUOTED_PASSWORD_RE.sub(r"\1***\3", text)
    text = _NUMERIC_PASSWORD_RE.sub(r"\1***", text)
    text = _redact_yaml_passwords(text)
    text = _redact_password_kv(text)

    pg_dsn = os.environ.get("POSTGRES_DSN")
    sf_pem = os.environ.get("SNOWFLAKE_PRIVATE_KEY_PEM")
    candidates: list[str | None] = [
        os.environ.get("JIRA_API_TOKEN"),
        os.environ.get("FORGE_API_TOKEN"),
        pg_dsn,
        os.environ.get("SNOWFLAKE_PASSWORD"),
        os.environ.get("SNOWFLAKE_PRIVATE_KEY_PASSPHRASE"),
        sf_pem,
        os.environ.get("AWS_SECRET_ACCESS_KEY"),
        os.environ.get("AWS_SESSION_TOKEN"),
        os.environ.get("JIRAPIPE_LICENSE_KEY"),
        os.environ.get("JIRAPIPE_PII_SALT"),
    ]
    candidates.extend(_extract_dsn_secrets(pg_dsn))
    for proxy_var in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        candidates.extend(_extract_dsn_secrets(os.environ.get(proxy_var)))
    if sf_pem:
        candidates.append(sf_pem.replace("\\r\\n", "\n").replace("\\n", "\n"))
        candidates.append(sf_pem.replace("\n", "\\n"))

    if extra_secrets:
        for s in extra_secrets:
            if not s:
                continue
            candidates.append(s)
            if "://" in s:
                candidates.extend(_extract_dsn_secrets(s))
            if "BEGIN " in s and "PRIVATE KEY" in s:
                candidates.append(s.replace("\\r\\n", "\n").replace("\\n", "\n"))
                candidates.append(s.replace("\n", "\\n"))

    # Expand exact runtime secrets with URL-encoded and base64 forms
    expanded_candidates: list[str] = []
    for sec in candidates:
        if not sec:
            continue
        expanded_candidates.append(sec)
        if len(sec) >= 6 and "://" not in sec and "PRIVATE KEY" not in sec:
            pct = quote(sec, safe="")
            if pct and pct != sec:
                expanded_candidates.append(pct)
            b64 = base64.b64encode(sec.encode("utf-8")).decode("ascii")
            if b64 and b64 != sec:
                expanded_candidates.append(b64)

    # Replace longer secrets first to avoid partial residue
    unique_secrets = sorted(
        {sec for sec in expanded_candidates if sec and len(sec) >= 4},
        key=len,
        reverse=True,
    )
    for secret in unique_secrets:
        if _PCT_HEX_RE.search(secret):
            text = re.sub(re.escape(secret), "***", text, flags=re.IGNORECASE)
        else:
            text = text.replace(secret, "***")
    return text


def _basic_auth_secret(email: str, api_token: str, auth_mode: str) -> str | None:
    if auth_mode == "basic" and email and api_token:
        return base64.b64encode(f"{email}:{api_token}".encode("utf-8")).decode("ascii")
    return None


def _format_error(exc: Exception, extra_secrets: list[str | None] | None = None) -> str:
    msg = _redact_secrets(str(exc) or exc.__class__.__name__, extra_secrets=extra_secrets)
    if isinstance(exc, OSError) and exc.errno in (errno.EACCES, errno.EROFS):
        msg += (
            " (Hint: if running in Docker, ensure the output directory exists and pass "
            '--user "$(id -u):$(id -g)" with a writable mount such as -v "$PWD/out:/data/out".)'
        )
    return msg


def _resolve_jira_auth(
    site_url: str | None,
    email: str | None,
    api_token: str | None,
    auth_mode: str = "basic",
) -> tuple[str, str, str]:
    s = (site_url or os.getenv("JIRA_SITE_URL") or "").strip()
    e = (email or os.getenv("JIRA_EMAIL") or os.getenv("FORGE_EMAIL") or "").strip()
    t = (api_token or os.getenv("JIRA_API_TOKEN") or os.getenv("FORGE_API_TOKEN") or "").strip()
    if not s or not t or (auth_mode == "basic" and not e):
        raise click.ClickException(
            "Missing Jira credentials. Provide --site-url, --email, --api-token "
            "or set JIRA_SITE_URL, JIRA_EMAIL, JIRA_API_TOKEN."
        )
    return s, e, t


def _emit_license_info(license_key: str | None, site_url: str | None) -> None:
    try:
        ent = verify_license_key(license_key, site_url=site_url)
    except LicenseError as exc:
        click.echo(f"INVALID: {_redact_secrets(str(exc), [license_key])}", err=True)
        sys.exit(1)

    click.echo(
        json.dumps(
            {
                "tier": ent.tier,
                "org": ent.org,
                "max_issues": ent.max_issues,
                "max_sites": ent.max_sites,
                "allowed_destinations": list(ent.allowed_destinations),
                "changelog_history": ent.changelog_history,
                "customfield_ddl": ent.customfield_ddl,
                "jsm_slas": ent.jsm_slas,
                "expires_at": ent.expires_at,
                "days_until_expiry": ent.days_until_expiry,
                "site": ent.site,
                "sites": list(ent.sites),
                "license_fingerprint": ent.license_fingerprint,
            },
            indent=2,
        )
    )


def _run_doctor(
    site_url: str | None,
    email: str | None,
    api_token: str | None,
    cloud_id: str | None,
    scoped_token: bool,
    auth_mode: str,
    projects: str,
    include_jsm_slas: bool,
    license_key: str | None,
    as_json: bool,
    log_http_hosts: bool,
) -> None:
    s, e, t = _resolve_jira_auth(site_url, email, api_token, auth_mode=auth_mode)
    secrets: list[str | None] = [t, license_key, _basic_auth_secret(e, t, auth_mode)]
    proj_list = [p.strip() for p in projects.split(",") if p.strip()]
    try:
        entitlements = verify_license_key(license_key, site_url=s)
        with JiraClient(
            s,
            e,
            t,
            cloud_id=cloud_id,
            scoped_token=scoped_token,
            auth_mode=auth_mode,
        ) as client:
            if cloud_id and cloud_id.strip():
                client.verify_cloud_id_binding()
            report = client.probe_endpoints(
                projects=proj_list or None,
                include_jsm_slas=include_jsm_slas,
            )
    except Exception as exc:
        raise click.ClickException(_format_error(exc, extra_secrets=secrets)) from exc

    # Redact all error/note text before BOTH JSON and plain-text output.
    for detail in report.get("checks", {}).values():
        if isinstance(detail, dict):
            if detail.get("error"):
                detail["error"] = _redact_secrets(str(detail["error"]), secrets)
            if detail.get("note"):
                detail["note"] = _redact_secrets(str(detail["note"]), secrets)

    report["license"] = {
        "tier": entitlements.tier,
        "max_issues": entitlements.max_issues,
        "max_sites": entitlements.max_sites,
        "days_until_expiry": entitlements.days_until_expiry,
    }
    if as_json:
        click.echo(json.dumps(report, indent=2))
    else:
        click.echo(f"JiraPipe Doctor ({report['site_url']})")
        click.echo(f"  License Tier:   {entitlements.tier}")
        for name, detail in report["checks"].items():
            status = "OK" if detail.get("ok") else "FAIL"
            extra = detail.get("error") or detail.get("note") or ""
            suffix = f" ({extra})" if extra else ""
            click.echo(f"  {name:<16} {status}{suffix}")
        if log_http_hosts:
            click.echo(
                f"[JiraPipe] Contacted Jira HTTP hosts: {', '.join(report['contacted_hosts']) or 'none'}",
                err=True,
            )
    if not report["ok"]:
        sys.exit(1)


@click.group()
@click.version_option(version=__version__)
def main() -> None:
    """JiraPipe: Zero-egress Customer-VPC Jira & JSM Cloud sync runner."""


@main.command()
@click.option("--site-url", envvar="JIRA_SITE_URL", help="Jira Cloud base URL (e.g. https://org.atlassian.net)")
@click.option("--email", help="Atlassian account email (or JIRA_EMAIL / FORGE_EMAIL)")
@click.option("--api-token", help="Atlassian API token (or JIRA_API_TOKEN / FORGE_API_TOKEN)")
@click.option("--cloud-id", envvar="JIRA_CLOUD_ID", default=None, help="Atlassian Cloud ID for scoped API routing")
@click.option("--scoped-token", is_flag=True, help="Route requests via api.atlassian.com/ex/jira/{cloudId}")
@click.option("--auth-mode", type=click.Choice(["basic", "bearer"]), default="basic", help="Jira HTTP auth scheme")
@click.option("--projects", default="", help="Comma-separated Jira project keys (default: all accessible)")
@click.option("--days", type=click.IntRange(1, 3650), default=30, show_default=True, help="Trailing lookback window in days")
@click.option("--max-issues", type=click.IntRange(min=1), default=None, help="Optional cap on scanned issues for fast sampling")
@click.option("--json-output", "as_json", is_flag=True, help="Emit JSON output")
@click.option("--log-http-hosts", is_flag=True, help="Print unique HTTP hosts contacted (egress audit)")
def audit(
    site_url: str | None,
    email: str | None,
    api_token: str | None,
    cloud_id: str | None,
    scoped_token: bool,
    auth_mode: str,
    projects: str,
    days: int,
    max_issues: int | None,
    as_json: bool,
    log_http_hosts: bool,
) -> None:
    """Estimate trailing-window Jira MAR and connector costs locally (free)."""
    s, e, t = _resolve_jira_auth(site_url, email, api_token, auth_mode=auth_mode)
    secrets: list[str | None] = [t, _basic_auth_secret(e, t, auth_mode)]
    proj_list = [p.strip() for p in projects.split(",") if p.strip()]
    try:
        with JiraClient(
            s, e, t, cloud_id=cloud_id, scoped_token=scoped_token, auth_mode=auth_mode
        ) as client:
            if cloud_id and cloud_id.strip():
                client.verify_cloud_id_binding()
            report = run_audit(
                client,
                projects=proj_list or None,
                days=days,
                max_issues=max_issues,
            )
            hosts = sorted(client.contacted_hosts)
    except Exception as exc:
        raise click.ClickException(_format_error(exc, extra_secrets=secrets)) from exc

    click.echo(format_audit_report(report, as_json=as_json))
    if log_http_hosts:
        click.echo(f"[JiraPipe] Contacted Jira HTTP hosts: {', '.join(hosts) or 'none'}", err=True)


@main.command()
@click.option("--site-url", envvar="JIRA_SITE_URL", help="Jira Cloud base URL")
@click.option("--email", help="Atlassian account email")
@click.option("--api-token", help="Atlassian API token")
@click.option("--cloud-id", envvar="JIRA_CLOUD_ID", default=None, help="Atlassian Cloud ID for scoped tokens")
@click.option("--scoped-token", is_flag=True, help="Route requests via api.atlassian.com/ex/jira/{cloudId}")
@click.option("--auth-mode", type=click.Choice(["basic", "bearer"]), default="basic", help="Jira HTTP auth scheme")
@click.option("--projects", default="", help="Comma-separated Jira project keys")
@click.option("--include-jsm-slas", is_flag=True, help="Verify JSM Service Desk API access")
@click.option("--license-key", envvar="JIRAPIPE_LICENSE_KEY", default=None, help="Optional offline Ed25519 license key")
@click.option("--json-output", "as_json", is_flag=True, help="Emit JSON output")
@click.option("--log-http-hosts", is_flag=True, help="Print unique HTTP hosts contacted")
def doctor(
    site_url: str | None,
    email: str | None,
    api_token: str | None,
    cloud_id: str | None,
    scoped_token: bool,
    auth_mode: str,
    projects: str,
    include_jsm_slas: bool,
    license_key: str | None,
    as_json: bool,
    log_http_hosts: bool,
) -> None:
    """Verify Jira Cloud connectivity, permissions, and optional license key."""
    _run_doctor(
        site_url, email, api_token, cloud_id, scoped_token, auth_mode,
        projects, include_jsm_slas, license_key, as_json, log_http_hosts,
    )


@main.command("verify-auth")
@click.option("--site-url", envvar="JIRA_SITE_URL", help="Jira Cloud base URL")
@click.option("--email", help="Atlassian account email")
@click.option("--api-token", help="Atlassian API token")
@click.option("--cloud-id", envvar="JIRA_CLOUD_ID", default=None, help="Atlassian Cloud ID for scoped tokens")
@click.option("--scoped-token", is_flag=True, help="Route requests via api.atlassian.com/ex/jira/{cloudId}")
@click.option("--auth-mode", type=click.Choice(["basic", "bearer"]), default="basic", help="Jira HTTP auth scheme")
@click.option("--projects", default="", help="Comma-separated Jira project keys")
@click.option("--include-jsm-slas", is_flag=True, help="Verify JSM Service Desk API access")
@click.option("--license-key", envvar="JIRAPIPE_LICENSE_KEY", default=None, help="Optional offline Ed25519 license key")
@click.option("--json-output", "as_json", is_flag=True, help="Emit JSON output")
@click.option("--log-http-hosts", is_flag=True, help="Print unique HTTP hosts contacted")
def verify_auth(
    site_url: str | None,
    email: str | None,
    api_token: str | None,
    cloud_id: str | None,
    scoped_token: bool,
    auth_mode: str,
    projects: str,
    include_jsm_slas: bool,
    license_key: str | None,
    as_json: bool,
    log_http_hosts: bool,
) -> None:
    """Alias for `doctor`."""
    _run_doctor(
        site_url, email, api_token, cloud_id, scoped_token, auth_mode,
        projects, include_jsm_slas, license_key, as_json, log_http_hosts,
    )


@main.command()
@click.option("--site-url", envvar="JIRA_SITE_URL", help="Jira Cloud base URL")
@click.option("--email", help="Atlassian account email")
@click.option("--api-token", help="Atlassian API token")
@click.option("--cloud-id", envvar="JIRA_CLOUD_ID", default=None, help="Atlassian Cloud ID for scoped tokens")
@click.option("--scoped-token", is_flag=True, help="Route requests via api.atlassian.com/ex/jira/{cloudId}")
@click.option("--auth-mode", type=click.Choice(["basic", "bearer"]), default="basic", help="Jira HTTP auth scheme")
@click.option("--projects", default="", help="Comma-separated Jira project keys (e.g. SCRUM,ENG)")
@click.option("--jql", "jql_filter", default=None, help="Optional extra JQL filter clause")
@click.option("--since-days", type=click.IntRange(min=1), default=None, help="Initial backfill lookback window in days (e.g. 14)")
@click.option("--max-runtime-minutes", type=float, default=None, help="Graceful runtime budget cap (exits 3 on partial pause)")
@click.option("--max-custom-field-columns", type=click.IntRange(min=0), default=150, show_default=True, help="Max promoted customfield_* columns on issues")
@click.option("--exclude-free-text", is_flag=True, help="Null summary, description, environment, free-text custom fields, sprint goal, and worklog comments")
@click.option("--hash-user-pii", is_flag=True, help="Replace user names, account IDs, mentions, and user custom fields with salted SHA-256 hashes")
@click.option("--pii-salt", envvar="JIRAPIPE_PII_SALT", default=None, help="Salt for --hash-user-pii")
@click.option(
    "--dest",
    type=click.Choice(["parquet", "s3", "postgres", "bigquery", "snowflake"]),
    required=True,
)
@click.option("--output-dir", default="./out", help="Output directory for --dest parquet")
@click.option("--partition-by-project", is_flag=True, help="Partition Parquet issues by project=<KEY>")
@click.option("--s3-uri", envvar="JIRAPIPE_S3_URI", help="Target S3 URI for --dest s3 (s3://bucket/prefix)")
@click.option("--s3-endpoint-url", envvar="S3_ENDPOINT_URL", help="Optional custom S3 endpoint (R2/MinIO)")
@click.option("--aws-region", envvar="AWS_REGION", help="Optional AWS region for --dest s3")
@click.option("--postgres-dsn", envvar="POSTGRES_DSN", help="PostgreSQL DSN for --dest postgres")
@click.option("--pg-schema", envvar="PG_SCHEMA", default="public", show_default=True, help="PostgreSQL target schema")
@click.option("--bq-project", envvar="BQ_PROJECT", help="GCP project ID for --dest bigquery")
@click.option("--bq-dataset", envvar="BQ_DATASET", default="jirapipe", show_default=True, help="BigQuery dataset ID")
@click.option("--bq-location", envvar="BQ_LOCATION", default="US", show_default=True, help="BigQuery dataset location")
@click.option("--sf-account", envvar="SNOWFLAKE_ACCOUNT", help="Snowflake account identifier")
@click.option("--sf-user", envvar="SNOWFLAKE_USER", help="Snowflake username")
@click.option("--sf-password", envvar="SNOWFLAKE_PASSWORD", help="Snowflake password (if not using RSA key)")
@click.option("--sf-private-key-path", envvar="SNOWFLAKE_PRIVATE_KEY_PATH", help="Path to PEM RSA private key")
@click.option("--sf-private-key-pem", envvar="SNOWFLAKE_PRIVATE_KEY_PEM", help="Inline PEM RSA private key")
@click.option("--sf-private-key-passphrase", envvar="SNOWFLAKE_PRIVATE_KEY_PASSPHRASE", help="RSA key passphrase")
@click.option("--sf-warehouse", envvar="SNOWFLAKE_WAREHOUSE", help="Snowflake virtual warehouse")
@click.option("--sf-database", envvar="SNOWFLAKE_DATABASE", help="Snowflake database")
@click.option("--sf-schema", envvar="SNOWFLAKE_SCHEMA", default="PUBLIC", show_default=True, help="Snowflake schema")
@click.option("--sf-role", envvar="SNOWFLAKE_ROLE", help="Optional Snowflake role")
@click.option("--license-key", envvar="JIRAPIPE_LICENSE_KEY", default=None, help="Offline Ed25519 license key")
@click.option("--full-refresh", is_flag=True, help="Ignore saved watermark and re-sync from scratch")
@click.option("--include-jsm-slas", is_flag=True, help="Extract JSM SLA cycles")
@click.option("--log-http-hosts", is_flag=True, help="Include contacted Jira HTTP hosts in output")
def sync(
    site_url: str | None,
    email: str | None,
    api_token: str | None,
    cloud_id: str | None,
    scoped_token: bool,
    auth_mode: str,
    projects: str,
    jql_filter: str | None,
    since_days: int | None,
    max_runtime_minutes: float | None,
    max_custom_field_columns: int,
    exclude_free_text: bool,
    hash_user_pii: bool,
    pii_salt: str | None,
    dest: str,
    output_dir: str,
    partition_by_project: bool,
    s3_uri: str | None,
    s3_endpoint_url: str | None,
    aws_region: str | None,
    postgres_dsn: str | None,
    pg_schema: str,
    bq_project: str | None,
    bq_dataset: str,
    bq_location: str,
    sf_account: str | None,
    sf_user: str | None,
    sf_password: str | None,
    sf_private_key_path: str | None,
    sf_private_key_pem: str | None,
    sf_private_key_passphrase: str | None,
    sf_warehouse: str | None,
    sf_database: str | None,
    sf_schema: str,
    sf_role: str | None,
    license_key: str | None,
    full_refresh: bool,
    include_jsm_slas: bool,
    log_http_hosts: bool,
) -> None:
    """Incrementally sync Jira & JSM Cloud into Parquet, S3/R2, Postgres, BigQuery, or Snowflake."""
    s, e, t = _resolve_jira_auth(site_url, email, api_token, auth_mode=auth_mode)
    secrets: list[str | None] = [
        t,
        _basic_auth_secret(e, t, auth_mode),
        license_key,
        postgres_dsn,
        s3_endpoint_url,
        sf_password,
        sf_private_key_pem,
        sf_private_key_passphrase,
        pii_salt,
    ]
    if max_runtime_minutes is not None and (
        not math.isfinite(max_runtime_minutes) or max_runtime_minutes <= 0
    ):
        raise click.ClickException("--max-runtime-minutes must be a finite positive number.")
    if hash_user_pii and not (pii_salt and pii_salt.strip()):
        raise click.ClickException(
            "--hash-user-pii requires a non-empty --pii-salt or JIRAPIPE_PII_SALT."
        )

    try:
        entitlements = verify_license_key(license_key, site_url=s)
    except LicenseError as exc:
        raise click.ClickException(_redact_secrets(str(exc), secrets)) from exc

    if dest not in entitlements.allowed_destinations:
        raise click.ClickException(
            f"Destination '{dest}' requires a Team or Scale license "
            f"(your '{entitlements.tier}' tier supports: {', '.join(entitlements.allowed_destinations)}). "
            "Free Sandbox supports all destinations up to 1,500 issues."
        )

    # Validate required destination args BEFORE opening JiraClient / making network calls.
    if dest == "parquet" and not (output_dir and output_dir.strip()):
        raise click.ClickException("--output-dir must be non-empty for --dest parquet.")
    if dest == "s3" and not (s3_uri and s3_uri.strip()):
        raise click.ClickException("--s3-uri or JIRAPIPE_S3_URI is required for --dest s3.")
    if dest == "postgres" and not (postgres_dsn and postgres_dsn.strip()):
        raise click.ClickException("--postgres-dsn or POSTGRES_DSN is required for --dest postgres.")
    if dest == "bigquery" and not (bq_project and bq_project.strip()):
        raise click.ClickException("--bq-project or BQ_PROJECT is required for --dest bigquery.")
    if dest == "snowflake":
        if not (
            (sf_account and sf_account.strip())
            and (sf_user and sf_user.strip())
            and (sf_database and sf_database.strip())
        ):
            raise click.ClickException(
                "--sf-account, --sf-user, and --sf-database are required for --dest snowflake."
            )
        if not (
            (sf_password and sf_password.strip())
            or (sf_private_key_path and sf_private_key_path.strip())
            or (sf_private_key_pem and sf_private_key_pem.strip())
        ):
            raise click.ClickException(
                "Snowflake authentication requires --sf-password, --sf-private-key-path, or --sf-private-key-pem."
            )

    if entitlements.tier == "free":
        click.echo(
            f"[JiraPipe] Running in 'free' sandbox (all 6 tables + all destinations unlocked, max {entitlements.max_issues:,} issues).",
            err=True,
        )
    if entitlements.days_until_expiry is not None and entitlements.days_until_expiry <= 7:
        click.echo(
            f"[JiraPipe] WARNING: License expires in {entitlements.days_until_expiry} day(s) on {entitlements.expires_at}.",
            err=True,
        )

    proj_list = [p.strip() for p in projects.split(",") if p.strip()]
    destination: object | None = None

    try:
        with JiraClient(
            s,
            e,
            t,
            cloud_id=cloud_id,
            scoped_token=scoped_token,
            auth_mode=auth_mode,
        ) as client:
            if cloud_id and cloud_id.strip():
                client.verify_cloud_id_binding()

            if dest == "parquet":
                destination = ParquetDestination(
                    output_dir,
                    partition_issues_by_project=partition_by_project,
                    deferred_compaction=True,
                )
            elif dest == "s3":
                from jirapipe.destinations.s3_parquet import S3ParquetDestination

                destination = S3ParquetDestination(
                    s3_uri=str(s3_uri),
                    partition_issues_by_project=partition_by_project,
                    region=aws_region,
                    endpoint_url=s3_endpoint_url,
                )
            elif dest == "postgres":
                destination = PostgresDestination(str(postgres_dsn), schema=pg_schema)
            elif dest == "bigquery":
                try:
                    from jirapipe.destinations.bigquery import BigQueryDestination

                    destination = BigQueryDestination(
                        project_id=str(bq_project),
                        dataset_id=bq_dataset,
                        location=bq_location,
                        deferred_merge=True,
                    )
                except ImportError as exc:
                    raise click.ClickException(
                        'BigQuery dependencies are not installed. Install with: pip install "jirapipe[bigquery]"'
                    ) from exc
            else:
                try:
                    from jirapipe.destinations.snowflake import SnowflakeDestination

                    destination = SnowflakeDestination(
                        account=str(sf_account),
                        user=str(sf_user),
                        database=str(sf_database),
                        schema=sf_schema,
                        warehouse=sf_warehouse,
                        role=sf_role,
                        password=sf_password,
                        private_key_path=sf_private_key_path,
                        private_key_pem=sf_private_key_pem,
                        private_key_passphrase=sf_private_key_passphrase,
                        deferred_merge=True,
                    )
                except ImportError as exc:
                    raise click.ClickException(
                        'Snowflake dependencies are not installed. Install with: pip install "jirapipe[snowflake]"'
                    ) from exc

            try:
                result = run_sync(
                    client,
                    destination,  # type: ignore[arg-type]
                    entitlements,
                    projects=proj_list or None,
                    full_refresh=full_refresh,
                    include_jsm_slas=include_jsm_slas,
                    jql_filter=jql_filter,
                    since_days=since_days,
                    max_runtime_minutes=max_runtime_minutes,
                    max_custom_field_columns=max_custom_field_columns,
                    exclude_free_text=exclude_free_text,
                    hash_user_pii=hash_user_pii,
                    pii_salt=pii_salt,
                )
            finally:
                close_fn = getattr(destination, "close", None)
                if callable(close_fn):
                    close_fn()
            hosts = sorted(client.contacted_hosts)
    except click.ClickException:
        raise
    except Exception as exc:
        raise click.ClickException(_format_error(exc, extra_secrets=secrets)) from exc

    summary: dict[str, object] = {
        "source_key": result.source_key,
        "tier": result.tier,
        "issues_fetched": result.issues_fetched,
        "truncated_by_tier_limit": result.truncated_by_tier_limit,
        "timed_out": result.timed_out,
        "counts": result.counts,
        "watermark_utc": result.watermark_utc.isoformat() if result.watermark_utc else None,
        "license_expires_in_days": entitlements.days_until_expiry,
    }
    if log_http_hosts:
        summary["contacted_hosts"] = hosts
    click.echo(json.dumps(summary, indent=2))
    if result.truncated_by_tier_limit:
        click.echo(
            f"[JiraPipe] Stopped at {entitlements.tier} tier issue cap ({entitlements.max_issues:,}). "
            "Use --since-days or --projects/--jql to scope a sandbox test, or upgrade tier.",
            err=True,
        )
        sys.exit(2)
    if result.timed_out:
        click.echo(
            "[JiraPipe] Paused cleanly at --max-runtime-minutes budget; re-run to resume from saved watermark.",
            err=True,
        )
        sys.exit(3)


@main.command("license-info")
@click.option("--license-key", envvar="JIRAPIPE_LICENSE_KEY", default=None, help="License key to inspect")
@click.option("--site-url", envvar="JIRA_SITE_URL", default=None, help="Optional Jira site URL to validate binding")
def license_info(license_key: str | None, site_url: str | None) -> None:
    """Verify and inspect an offline JiraPipe Ed25519 license key."""
    _emit_license_info(license_key, site_url)


@main.command("check-license")
@click.option("--license-key", envvar="JIRAPIPE_LICENSE_KEY", default=None, help="License key to inspect")
@click.option("--site-url", envvar="JIRA_SITE_URL", default=None, help="Optional Jira site URL to validate binding")
def check_license(license_key: str | None, site_url: str | None) -> None:
    """Alias for `license-info`."""
    _emit_license_info(license_key, site_url)
