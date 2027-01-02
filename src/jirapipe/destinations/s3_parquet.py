"""S3 / Cloudflare R2 / MinIO Parquet destination with O(N) local staging and single upload compaction."""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

import pyarrow as pa
import pyarrow.fs as pafs
import pyarrow.parquet as pq

from jirapipe.destinations.parquet import (
    _INT64_MAX,
    _INT64_MIN,
    TABLE_PKS,
    _normalize_utc,
    _pk_str,
    _safe_partition_key,
    merge_arrow_tables,
    rows_to_aligned_arrow_table,
)
from jirapipe.transform import (
    SyncBatch,
    _clean_json_str,
    _safe_json_dumps,
    _safe_str,
    _sanitize_json_value,
    parse_jira_timestamp,
)


_S3_BUCKET_RE = re.compile(r"\A[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\Z")
_IPV4_BUCKET_RE = re.compile(r"\A(?:\d{1,3}\.){3}\d{1,3}\Z")


def _has_unsafe_uri_char(s: str, *, allow_space: bool = False) -> bool:
    return any(
        (not allow_space and ch.isspace())
        or ord(ch) < 32
        or (0x7F <= ord(ch) <= 0x9F)
        or (0xD800 <= ord(ch) <= 0xDFFF)
        for ch in s
    )


def parse_s3_uri(s3_uri: str) -> tuple[str, str]:
    """Parse s3://bucket/optional/prefix into (bucket, prefix_without_leading_or_trailing_slash)."""
    if not isinstance(s3_uri, str):
        raise ValueError("Invalid S3 URI. Expected format: s3://bucket/prefix")
    if any(
        ord(ch) < 32
        or (0x7F <= ord(ch) <= 0x9F)
        or (0xD800 <= ord(ch) <= 0xDFFF)
        or (ch.isspace() and ch != " ")
        for ch in s3_uri
    ):
        raise ValueError("Invalid S3 URI: control characters or non-space whitespace are not allowed.")
    raw = s3_uri.strip()
    if not raw or _has_unsafe_uri_char(raw, allow_space=False):
        raise ValueError(f"Invalid S3 URI '{s3_uri}'. Expected format: s3://bucket/prefix")
    if "?" in raw or "#" in raw or "\\" in raw:
        raise ValueError(f"Invalid S3 URI '{s3_uri}'. Must not contain query, fragment, or backslash.")
    parsed = urlparse(raw)
    if parsed.scheme != "s3" or not parsed.netloc:
        raise ValueError(f"Invalid S3 URI '{s3_uri}'. Expected format: s3://bucket/prefix")
    bucket = parsed.netloc
    if (
        not _S3_BUCKET_RE.match(bucket)
        or ".." in bucket
        or "-." in bucket
        or ".-" in bucket
        or _IPV4_BUCKET_RE.match(bucket)
    ):
        raise ValueError(f"Invalid S3 bucket in URI '{s3_uri}'.")
    if parsed.query or parsed.fragment:
        raise ValueError(f"Invalid S3 URI '{s3_uri}'. Must not contain query, or fragment.")
    if "//" in parsed.path:
        raise ValueError(f"Invalid S3 URI '{s3_uri}'. Path must not contain empty segments ('//').")
    prefix = parsed.path.strip("/")
    if prefix:
        parts = [p for p in prefix.split("/") if p]
        for p in parts:
            cand = p
            for _ in range(10):
                low_c = cand.lower()
                if "%2f" in low_c or "%5c" in low_c or "\\" in cand:
                    raise ValueError(f"Invalid S3 URI '{s3_uri}'. Prefix contains unsafe separator.")
                if _has_unsafe_uri_char(cand, allow_space=True):
                    raise ValueError(f"Invalid S3 URI '{s3_uri}'. Prefix contains control characters.")
                for seg in cand.split("/"):
                    if seg in (".", ".."):
                        raise ValueError(f"Invalid S3 URI '{s3_uri}'. Prefix contains unsafe segment.")
                dec = unquote(cand)
                if dec == cand:
                    break
                cand = dec
            else:
                if unquote(cand) != cand:
                    raise ValueError(f"Invalid S3 URI '{s3_uri}'. Prefix is excessively percent-encoded.")
            if cand.lower().find("%2f") != -1 or cand.lower().find("%5c") != -1 or "\\" in cand:
                raise ValueError(f"Invalid S3 URI '{s3_uri}'. Prefix contains unsafe separator.")
            if _has_unsafe_uri_char(cand, allow_space=True):
                raise ValueError(f"Invalid S3 URI '{s3_uri}'. Prefix contains control characters.")
            for seg in cand.split("/"):
                if seg in (".", ".."):
                    raise ValueError(f"Invalid S3 URI '{s3_uri}'. Prefix contains unsafe segment.")
        prefix = "/".join(parts)
    return bucket, prefix


class S3ParquetDestination:
    """Writes normalized Jira Parquet tables and _jirapipe_state.json directly to S3-compatible storage."""

    def __init__(
        self,
        s3_uri: str,
        partition_issues_by_project: bool = False,
        region: str | None = None,
        endpoint_url: str | None = None,
        filesystem: pafs.FileSystem | None = None,
    ) -> None:
        self.bucket, self.prefix = parse_s3_uri(s3_uri)
        self.partition_issues_by_project = partition_issues_by_project
        self.defers_commit = True

        if filesystem is not None:
            self.fs = filesystem
        else:
            fs_kwargs: dict[str, Any] = {}
            if region:
                fs_kwargs["region"] = region
            if endpoint_url:
                if any(
                    ord(ch) < 32
                    or (0x7F <= ord(ch) <= 0x9F)
                    or (0xD800 <= ord(ch) <= 0xDFFF)
                    or (ch.isspace() and ch not in " \t")
                    for ch in endpoint_url
                ):
                    raise ValueError("S3 endpoint_url must not contain whitespace or control characters.")
                ep = endpoint_url.strip()
                if _has_unsafe_uri_char(ep, allow_space=False):
                    raise ValueError("S3 endpoint_url must not contain whitespace or control characters.")
                if any(ch in ep for ch in ("\\", ";", "?", "#")):
                    raise ValueError("S3 endpoint_url must not contain backslash, semicolon, query, or fragment.")
                if "://" not in ep:
                    # Reject malformed schemes like "https:example.com" while allowing bare "host:port"
                    authority = ep.split("/", 1)[0]
                    if ":" in authority and not authority.startswith("["):
                        before_colon, after_colon = authority.split(":", 1)
                        if (
                            before_colon.lower() in {"http", "https", "s3", "ftp", "file"}
                            or not after_colon
                            or not after_colon.isascii()
                            or not after_colon.isdigit()
                        ):
                            raise ValueError(f"Invalid S3 endpoint_url '{endpoint_url}'.")
                parsed_ep = urlparse(ep if "://" in ep else f"https://{ep}")
                if (
                    "@" in parsed_ep.netloc
                    or "@" in ep
                    or parsed_ep.username is not None
                    or parsed_ep.password is not None
                ):
                    raise ValueError("S3 endpoint_url must not contain embedded userinfo credentials.")
                if parsed_ep.netloc.endswith(":"):
                    raise ValueError(f"Invalid empty port in S3 endpoint_url '{endpoint_url}'.")
                if re.search(r":0\d+$", parsed_ep.netloc):
                    raise ValueError(f"Invalid leading-zero port in S3 endpoint_url '{endpoint_url}'.")
                if parsed_ep.query or parsed_ep.fragment or parsed_ep.params:
                    raise ValueError("S3 endpoint_url must not contain query parameters, params, or fragments.")
                scheme = parsed_ep.scheme.lower()
                if scheme not in ("http", "https"):
                    raise ValueError(f"Unsupported S3 endpoint_url scheme '{parsed_ep.scheme}'.")
                try:
                    ep_port = parsed_ep.port
                except ValueError as exc:
                    raise ValueError(f"Invalid port in S3 endpoint_url '{endpoint_url}'.") from exc
                if ep_port is not None and not (1 <= ep_port <= 65535):
                    raise ValueError(f"Invalid port {ep_port} in S3 endpoint_url '{endpoint_url}'.")
                host_ep = (parsed_ep.hostname or "").rstrip(".").lower()
                if not host_ep or "%" in parsed_ep.netloc or "%" in host_ep:
                    raise ValueError(f"Invalid S3 endpoint_url '{endpoint_url}'.")
                if parsed_ep.path:
                    pcand = parsed_ep.path
                    for _ in range(10):
                        low_p = pcand.lower()
                        if "%2f" in low_p or "%5c" in low_p or "\\" in pcand:
                            raise ValueError(f"Invalid path separator in S3 endpoint_url '{endpoint_url}'.")
                        if _has_unsafe_uri_char(pcand, allow_space=True):
                            raise ValueError(f"Invalid path in S3 endpoint_url '{endpoint_url}'.")
                        if any(seg in (".", "..") for seg in pcand.split("/")):
                            raise ValueError(f"Invalid traversal in S3 endpoint_url '{endpoint_url}'.")
                        pdec = unquote(pcand)
                        if pdec == pcand:
                            break
                        pcand = pdec
                    else:
                        if unquote(pcand) != pcand:
                            raise ValueError(f"Excessively encoded path in S3 endpoint_url '{endpoint_url}'.")
                    low_p = pcand.lower()
                    if "%2f" in low_p or "%5c" in low_p or "\\" in pcand:
                        raise ValueError(f"Invalid path separator in S3 endpoint_url '{endpoint_url}'.")
                    if _has_unsafe_uri_char(pcand, allow_space=True):
                        raise ValueError(f"Invalid path in S3 endpoint_url '{endpoint_url}'.")
                    if any(seg in (".", "..") for seg in pcand.split("/")):
                        raise ValueError(f"Invalid traversal in S3 endpoint_url '{endpoint_url}'.")
                if "//" in parsed_ep.path:
                    raise ValueError(f"Invalid duplicate slash in S3 endpoint_url '{endpoint_url}'.")
                if scheme == "http" and host_ep not in ("localhost", "127.0.0.1", "::1") and not host_ep.endswith(".localhost"):
                    print(
                        f"[JiraPipe] WARNING: Using plaintext http:// S3 endpoint '{host_ep}'.",
                        file=sys.stderr,
                    )
                fs_kwargs["scheme"] = scheme
                override = parsed_ep.netloc + (parsed_ep.path.rstrip("/") if parsed_ep.path else "")
                fs_kwargs["endpoint_override"] = override
                # Force virtual/path-style safe behavior for R2/MinIO endpoints
                fs_kwargs["force_virtual_addressing"] = False
            self.fs = pafs.S3FileSystem(**fs_kwargs)

        self._staging_dir: Path | None = None
        self._chunk_seq = 0
        self._staged_targets: dict[str, tuple[str, list[Path]]] = {}
        self._latest_issue_target: dict[str, str] = {}

    def close(self) -> None:
        """Clean up local temporary staging directory."""
        self._staged_targets.clear()
        self._latest_issue_target.clear()
        if self._staging_dir is not None and self._staging_dir.exists():
            shutil.rmtree(self._staging_dir, ignore_errors=True)
        self._staging_dir = None

    def __enter__(self) -> "S3ParquetDestination":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _object_path(self, rel_path: str) -> str:
        rel_clean = rel_path.lstrip("/")
        if self.prefix:
            return f"{self.bucket}/{self.prefix}/{rel_clean}"
        return f"{self.bucket}/{rel_clean}"

    def _exists(self, obj_path: str) -> bool:
        info = self.fs.get_file_info(obj_path)
        return info.type == pafs.FileType.File

    def _read_remote_parquet(self, obj_path: str) -> pa.Table | None:
        if not self._exists(obj_path):
            return None
        with self.fs.open_input_file(obj_path) as fh:
            return pq.read_table(fh)

    def _write_remote_parquet(self, obj_path: str, table: pa.Table) -> None:
        parent = obj_path.rsplit("/", 1)[0]
        if not isinstance(self.fs, pafs.S3FileSystem):
            self.fs.create_dir(parent, recursive=True)
        with self.fs.open_output_stream(obj_path) as fh:
            pq.write_table(table, fh, compression="snappy")

    def _load_state(self) -> dict[str, Any]:
        obj_path = self._object_path("_jirapipe_state.json")
        if not self._exists(obj_path):
            return {}
        try:
            with self.fs.open_input_stream(obj_path) as fh:
                raw = fh.readall().decode("utf-8")
            data = json.loads(raw)
        except Exception as exc:
            raise ValueError(f"Corrupt _jirapipe_state.json at {obj_path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"Corrupt _jirapipe_state.json at {obj_path}: expected JSON object.")
        return data

    def list_source_keys(self) -> list[str]:
        return list(self._load_state().keys())

    def get_existing_issue_ids(self) -> set[str]:
        ids: set[str] = set()
        issues_prefix = self._object_path("issues")
        info = self.fs.get_file_info(issues_prefix)
        if info.type != pafs.FileType.Directory:
            return ids
        selector = pafs.FileSelector(issues_prefix, recursive=True)
        for entry in self.fs.get_file_info(selector):
            if entry.type != pafs.FileType.File or not entry.path.endswith("/part-00000.parquet"):
                continue
            try:
                with self.fs.open_input_file(entry.path) as fh:
                    tbl = pq.read_table(fh, columns=["issue_id"])
                for val in tbl["issue_id"].to_pylist():
                    key = _pk_str(val)
                    if key:
                        ids.add(key)
            except Exception as exc:
                print(
                    f"[JiraPipe] WARNING: Failed reading existing issue IDs from '{entry.path}': {exc}",
                    file=sys.stderr,
                )
                continue
        return ids

    def get_state_metadata(self, source_key: str) -> dict[str, Any] | None:
        state = self._load_state()
        entry = state.get(_clean_json_str(_safe_str(source_key)))
        return dict(entry) if isinstance(entry, dict) else None

    def get_watermark(self, source_key: str) -> datetime | None:
        state = self._load_state()
        entry = state.get(_clean_json_str(_safe_str(source_key)))
        raw = entry.get("watermark_utc") if isinstance(entry, dict) else None
        return parse_jira_timestamp(raw)

    def save_watermark(
        self,
        source_key: str,
        watermark_utc: datetime,
        synced_issues: int,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if isinstance(synced_issues, bool) or not isinstance(synced_issues, int):
            raise ValueError("synced_issues must be an integer.")
        if not (_INT64_MIN <= synced_issues <= _INT64_MAX):
            raise ValueError(f"synced_issues {_safe_str(synced_issues)} is out of INT64 range.")
        clean_sk = _clean_json_str(_safe_str(source_key))
        if not clean_sk.strip():
            raise ValueError("source_key must not be empty.")
        state = self._load_state()
        entry: dict[str, Any] = {
            "watermark_utc": _normalize_utc(watermark_utc).isoformat(),
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "last_run_issues": synced_issues,
        }
        if metadata:
            exact_clean_keys = {
                k for k in metadata.keys() if isinstance(k, str) and _clean_json_str(k) == k
            }
            for k, v in metadata.items():
                clean_k = _clean_json_str(_safe_str(k))
                if not clean_k or clean_k in {"watermark_utc", "updated_at", "last_run_issues"}:
                    continue
                if clean_k in exact_clean_keys and k != clean_k:
                    continue
                if clean_k == "since_days" and v is not None:
                    if isinstance(v, bool) or not isinstance(v, int):
                        raise ValueError("since_days metadata must be an integer.")
                    if not (_INT64_MIN <= v <= _INT64_MAX):
                        raise ValueError(f"since_days {_safe_str(v)} is out of INT64 range.")
                entry[clean_k] = _sanitize_json_value(v)
        state[clean_sk] = entry
        obj_path = self._object_path("_jirapipe_state.json")
        if not isinstance(self.fs, pafs.S3FileSystem):
            self.fs.create_dir(obj_path.rsplit("/", 1)[0], recursive=True)
        payload = _safe_json_dumps(state, indent=2, sort_keys=True).encode("utf-8")
        with self.fs.open_output_stream(obj_path) as fh:
            fh.write(payload)

    def _stage_chunk(self, rel_target: str, pk: str, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        if self._staging_dir is None:
            self._staging_dir = Path(tempfile.mkdtemp(prefix="jirapipe-s3-"))
        self._chunk_seq += 1
        chunk_path = self._staging_dir / f"chunk-{self._chunk_seq:06d}.parquet"
        table = rows_to_aligned_arrow_table(rows, pk=pk)
        pq.write_table(table, chunk_path, compression="snappy")
        _, paths = self._staged_targets.setdefault(rel_target, (pk, []))
        paths.append(chunk_path)
        return len(rows)

    def _prune_moved_issues_from_other_partitions(
        self,
        winning_obj_by_id: dict[str, str],
    ) -> None:
        if not winning_obj_by_id:
            return
        issues_prefix = self._object_path("issues")
        info = self.fs.get_file_info(issues_prefix)
        if info.type != pafs.FileType.Directory:
            return
        def _issue_part_rel(p: str) -> str | None:
            marker = "/issues/"
            idx = p.rfind(marker)
            if idx == -1:
                return None
            rel = p[idx + len(marker) :]
            if not rel.startswith("project=") or not rel.endswith("/part-00000.parquet"):
                return None
            return rel

        selector = pafs.FileSelector(issues_prefix, recursive=True)
        for entry in self.fs.get_file_info(selector):
            if entry.type != pafs.FileType.File:
                continue
            entry_rel = _issue_part_rel(entry.path)
            if entry_rel is None:
                continue
            ids_to_remove = {
                iid
                for iid, win_obj in winning_obj_by_id.items()
                if _issue_part_rel(win_obj) != entry_rel
            }
            if not ids_to_remove:
                continue
            table = self._read_remote_parquet(entry.path)
            if table is None or "issue_id" not in table.column_names:
                continue
            mask_vals = [_pk_str(v) not in ids_to_remove for v in table["issue_id"].to_pylist()]
            if all(mask_vals):
                continue
            if any(mask_vals):
                rewritten = table.filter(pa.array(mask_vals, type=pa.bool_()))
                self._write_remote_parquet(entry.path, rewritten)
            else:
                self.fs.delete_file(entry.path)

    def write_batch(self, batch: SyncBatch) -> dict[str, int]:
        counts: dict[str, int] = {}

        if batch.issues:
            if self.partition_issues_by_project:
                latest_rows_by_id: dict[str, tuple[str, dict[str, Any]]] = {}
                for row in batch.issues:
                    iid = _pk_str(row.get("issue_id"))
                    if not iid:
                        continue
                    pkey = _safe_partition_key(row.get("project_key"))
                    rel = f"issues/project={pkey}/part-00000.parquet"
                    latest_rows_by_id[iid] = (rel, row)
                    self._latest_issue_target[iid] = rel

                by_target: dict[str, list[dict[str, Any]]] = {}
                for _, (rel, row) in latest_rows_by_id.items():
                    by_target.setdefault(rel, []).append(row)

                written = 0
                for rel, rows in by_target.items():
                    self._stage_chunk(rel, "issue_id", rows)
                    written += len(rows)
                counts["issues"] = written
            else:
                valid_issues = [r for r in batch.issues if _pk_str(r.get("issue_id"))]
                if valid_issues:
                    self._stage_chunk("issues/part-00000.parquet", "issue_id", valid_issues)
                counts["issues"] = len(valid_issues)

        for table_name, pk in TABLE_PKS.items():
            if table_name == "issues":
                continue
            rows = [r for r in getattr(batch, table_name, []) if _pk_str(r.get(pk))]
            if rows:
                self._stage_chunk(f"{table_name}/part-00000.parquet", pk, rows)
                counts[table_name] = len(rows)

        return counts

    def finalize(self) -> None:
        """Compact staged local chunks with remote S3 Parquet targets once per entity/partition."""
        winning_obj_by_id = {
            iid: self._object_path(rel) for iid, rel in self._latest_issue_target.items()
        }
        winning_rel_by_id = dict(self._latest_issue_target)
        try:
            for rel_target, (pk, chunk_paths) in self._staged_targets.items():
                obj_path = self._object_path(rel_target)
                existing_table = self._read_remote_parquet(obj_path)
                incoming_rows: list[dict[str, Any]] = []
                for cp in chunk_paths:
                    incoming_rows.extend(pq.read_table(cp).to_pylist())
                if self.partition_issues_by_project and rel_target.startswith("issues/project="):
                    incoming_rows = [
                        r for r in incoming_rows
                        if _pk_str(r.get("issue_id")) and winning_rel_by_id.get(_pk_str(r.get("issue_id"))) == rel_target
                    ]
                    if not incoming_rows:
                        continue
                merged = merge_arrow_tables(existing_table, incoming_rows, pk)
                if merged is not None:
                    self._write_remote_parquet(obj_path, merged)
            if self.partition_issues_by_project and winning_obj_by_id:
                self._prune_moved_issues_from_other_partitions(winning_obj_by_id)
        finally:
            self.close()
