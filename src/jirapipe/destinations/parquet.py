"""Atomic, DuckDB-ready Parquet destination writer with deferred O(N) compaction and PK deduplication."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import uuid
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from jirapipe.transform import (
    SyncBatch,
    _clean_json_str,
    _safe_json_dumps,
    _safe_str,
    _sanitize_json_value,
    parse_jira_timestamp,
)

TABLE_PKS: dict[str, str] = {
    "issues": "issue_id",
    "issue_field_history": "history_id",
    "sprints": "sprint_id",
    "worklogs": "worklog_id",
    "custom_fields": "field_id",
    "jsm_sla_cycles": "sla_cycle_id",
}

_SAFE_PART_RE = re.compile(r"[^A-Za-z0-9_-]")
_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1
_MAX_SAFE_FLOAT_INT = 1 << 53


def _safe_partition_key(raw: Any) -> str:
    """Sanitize a Jira project key for safe filesystem / object-store partitioning."""
    if raw is None:
        return "UNKNOWN"
    cleaned = _SAFE_PART_RE.sub("", _safe_str(raw).strip())
    if not cleaned:
        return "UNKNOWN"
    if len(cleaned) > 64:
        digest = hashlib.sha256(cleaned.encode("utf-8", "replace")).hexdigest()[:8]
        return f"{cleaned[:55]}_{digest}"
    return cleaned


def _normalize_utc(dt: datetime) -> datetime:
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


_UTC_TZ_ALIASES = frozenset({"UTC", "+00:00", "ETC/UTC", "Z", "GMT", "ETC/GMT", "UNIVERSAL"})


def _pk_str(val: Any) -> str:
    if val is None or isinstance(val, bool):
        return ""
    s = _stringify_value(val)
    if s is None or not s.strip():
        return ""
    return s


def _extract_pk_ci(row: dict[str, Any], pk: str) -> str:
    if pk in row:
        exact = _pk_str(row[pk])
        if exact:
            return exact
    pk_low = pk.lower()
    for k, v in row.items():
        if _safe_str(k).lower() == pk_low:
            cand = _pk_str(v)
            if cand:
                return cand
    return ""


def _strip_trailing_zeros_exact(d: Decimal) -> Decimal:
    """Losslessly strip trailing fractional/integer zeros without touching decimal context precision."""
    if not d.is_finite():
        return d
    tup = d.as_tuple()
    exp = tup.exponent
    if not isinstance(exp, int):
        return d
    digits = list(tup.digits)
    if not digits or all(dig == 0 for dig in digits):
        return Decimal(0)
    while len(digits) > 1 and digits[-1] == 0:
        digits.pop()
        exp += 1
    return Decimal((tup.sign, tuple(digits), exp))


def _encode_bytes_for_text(raw_b: bytes) -> str:
    try:
        decoded = raw_b.decode("utf-8")
        if "\x00" in decoded or decoded.startswith("base64:"):
            return f"base64:{base64.b64encode(raw_b).decode('ascii')}"
        return decoded
    except UnicodeDecodeError:
        return f"base64:{base64.b64encode(raw_b).decode('ascii')}"


def _decimal_int_and_scale(val: Decimal) -> tuple[int, int] | None:
    if not val.is_finite():
        return None
    tup = val.as_tuple()
    exp = tup.exponent if isinstance(tup.exponent, int) else 0
    ndigits = len(tup.digits)
    if exp >= 0:
        return (ndigits + exp, 0)
    scale = -exp
    int_digits = max(0, ndigits - scale)
    return (int_digits, scale)


def _normalize_utc_arrow_type(arrow_type: pa.DataType) -> pa.DataType:
    if pa.types.is_timestamp(arrow_type) and _arrow_type_family(arrow_type) == "timestamp_utc":
        return pa.timestamp(arrow_type.unit, tz="UTC")
    return arrow_type


def _arrow_type_family(arrow_type: pa.DataType) -> str | None:
    if pa.types.is_null(arrow_type):
        return None
    if pa.types.is_boolean(arrow_type):
        return "bool"
    if pa.types.is_decimal(arrow_type):
        return "decimal"
    if pa.types.is_integer(arrow_type) or pa.types.is_floating(arrow_type):
        return "number"
    if pa.types.is_timestamp(arrow_type):
        if arrow_type.tz is None:
            return "timestamp_naive"
        if str(arrow_type.tz).upper() in _UTC_TZ_ALIASES:
            return "timestamp_utc"
        return f"timestamp_tz:{arrow_type.tz}"
    if pa.types.is_date(arrow_type):
        return "date"
    if pa.types.is_binary(arrow_type) or pa.types.is_large_binary(arrow_type):
        return "binary"
    if pa.types.is_string(arrow_type) or pa.types.is_large_string(arrow_type):
        return "string"
    return f"other:{arrow_type}"


def _py_val_family(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, Decimal):
        ds = _decimal_int_and_scale(val)
        if ds is None or (ds[0] + ds[1]) > 76:
            return "decimal_overflow"
        return "decimal"
    if isinstance(val, int):
        if val < _INT64_MIN or val > _INT64_MAX:
            return "bigint_overflow"
        return "int"
    if isinstance(val, float):
        return "float"
    if isinstance(val, datetime):
        return "timestamp_utc"
    if isinstance(val, date):
        return "date"
    if isinstance(val, (bytes, bytearray)):
        return "binary"
    if isinstance(val, (list, dict, tuple)):
        return "complex"
    return "string"


def _stringify_value(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return _normalize_utc(val).isoformat()
    if isinstance(val, date):
        return val.isoformat()
    if isinstance(val, (bytes, bytearray)):
        return _encode_bytes_for_text(bytes(val))
    if isinstance(val, (list, dict, tuple)):
        return _safe_json_dumps(val, separators=(",", ":"), sort_keys=True)
    return _clean_json_str(_safe_str(val))


def rows_to_aligned_arrow_table(
    rows: list[dict[str, Any]],
    existing_schema: pa.Schema | None = None,
    *,
    pk: str | None = None,
) -> pa.Table:
    """Convert row dicts to a PyArrow Table aligned with any prior schema, widening type conflicts to string."""
    col_names: list[str] = []
    seen_cols: set[str] = set()
    for row in rows:
        for col in row.keys():
            if col not in seen_cols:
                seen_cols.add(col)
                col_names.append(col)

    existing_field_map: dict[str, pa.Field] = {}
    if existing_schema is not None:
        for fld in existing_schema:
            existing_field_map[fld.name] = fld

    widen_to_string: set[str] = set()
    for col in col_names:
        fams: set[str] = set()
        has_float = False
        has_int = False
        has_unsafe_int = False
        ex_is_uint64 = False
        has_negative_int = False
        max_dec_int = 0
        max_dec_scale = 0
        ex_dec_scale: int | None = None
        if col in existing_field_map:
            ex_type = existing_field_map[col].type
            ex_fam = _arrow_type_family(ex_type)
            if ex_fam is not None:
                fams.add(ex_fam)
            if pa.types.is_floating(ex_type):
                has_float = True
            elif pa.types.is_integer(ex_type):
                has_int = True
                if pa.types.is_int64(ex_type) or pa.types.is_uint64(ex_type):
                    has_unsafe_int = True
                    if pa.types.is_uint64(ex_type):
                        ex_is_uint64 = True
            elif pa.types.is_decimal(ex_type):
                ex_dec_scale = ex_type.scale
                max_dec_int = max(max_dec_int, ex_type.precision - ex_type.scale)
                max_dec_scale = max(max_dec_scale, ex_type.scale)
        for row in rows:
            val = row.get(col)
            vfam = _py_val_family(val)
            if vfam is not None:
                if vfam == "float":
                    has_float = True
                    fams.add("number")
                elif vfam == "int":
                    has_int = True
                    if isinstance(val, int) and abs(val) > _MAX_SAFE_FLOAT_INT:
                        has_unsafe_int = True
                    if isinstance(val, int) and not isinstance(val, bool) and val < 0:
                        has_negative_int = True
                    fams.add("number")
                elif vfam == "decimal" and isinstance(val, Decimal):
                    ds = _decimal_int_and_scale(val)
                    if ds is None:
                        fams.add("decimal_overflow")
                    else:
                        max_dec_int = max(max_dec_int, ds[0])
                        max_dec_scale = max(max_dec_scale, ds[1])
                        fams.add("decimal")
                else:
                    fams.add(vfam)
        if (
            len(fams) > 1
            or "complex" in fams
            or "bigint_overflow" in fams
            or "decimal_overflow" in fams
            or (has_float and has_unsafe_int)
            or (ex_is_uint64 and has_negative_int)
            or ("decimal" in fams and (max_dec_int + max_dec_scale) > 76)
        ):
            widen_to_string.add(col)
        elif pk is not None and col == pk:
            if has_float and has_int:
                widen_to_string.add(col)
            elif has_float:
                float_strs = {_pk_str(r.get(col)) for r in rows if isinstance(r.get(col), float)}
                if "0.0" in float_strs and "-0.0" in float_strs:
                    widen_to_string.add(col)
            elif "decimal" in fams:
                dec_by_num: dict[Decimal, set[str]] = {}
                seen_scales: set[int] = set()
                scale_mismatch = False
                for r in rows:
                    dv = r.get(col)
                    if isinstance(dv, Decimal) and dv.is_finite():
                        dexp = dv.as_tuple().exponent
                        if (dv.is_zero() and dv.is_signed()) or (isinstance(dexp, int) and dexp > 0):
                            scale_mismatch = True
                            break
                        if isinstance(dexp, int):
                            norm_scale = max(0, -dexp)
                            if ex_dec_scale is not None and norm_scale != ex_dec_scale:
                                scale_mismatch = True
                                break
                            seen_scales.add(norm_scale)
                            if len(seen_scales) > 1:
                                scale_mismatch = True
                                break
                        dec_by_num.setdefault(_strip_trailing_zeros_exact(dv), set()).add(_pk_str(dv))
                if scale_mismatch or any(len(s) > 1 for s in dec_by_num.values()):
                    widen_to_string.add(col)

    normalized_rows: list[dict[str, Any]] = []
    for row in rows:
        out_row: dict[str, Any] = {}
        for col in col_names:
            val = row.get(col)
            if val is None:
                out_row[col] = None
            elif col in widen_to_string:
                out_row[col] = _stringify_value(val)
            elif isinstance(val, datetime):
                out_row[col] = _normalize_utc(val)
            elif isinstance(val, str):
                out_row[col] = _clean_json_str(val)
            elif _py_val_family(val) == "string":
                out_row[col] = _clean_json_str(str(val))
            else:
                out_row[col] = val
        normalized_rows.append(out_row)

    arrays: dict[str, pa.Array] = {}
    num_rows = len(normalized_rows)
    for col in col_names:
        col_vals = [r[col] for r in normalized_rows]
        if col in widen_to_string:
            arrays[col] = pa.array(col_vals, type=pa.string())
        elif all(v is None for v in col_vals) and col in existing_field_map:
            ex_type = _normalize_utc_arrow_type(existing_field_map[col].type)
            if not pa.types.is_null(ex_type):
                arrays[col] = pa.nulls(num_rows, type=ex_type)
            else:
                arrays[col] = pa.array(col_vals)
        else:
            arrays[col] = pa.array(col_vals)

    new_table = pa.table(arrays)
    if existing_schema is not None:
        adjusted_fields = []
        for fld in existing_schema:
            if fld.name in widen_to_string:
                adjusted_fields.append(pa.field(fld.name, pa.string(), nullable=True))
            else:
                norm_type = _normalize_utc_arrow_type(fld.type)
                need_nullable = fld.nullable or (fld.name not in new_table.column_names)
                if norm_type != fld.type or need_nullable != fld.nullable:
                    adjusted_fields.append(pa.field(fld.name, norm_type, nullable=need_nullable))
                else:
                    adjusted_fields.append(fld)
        adjusted_existing = pa.schema(adjusted_fields)
        unified = pa.unify_schemas([adjusted_existing, new_table.schema], promote_options="permissive")
        unified_fields = list(unified)
        cols_data: dict[str, pa.Array] = {}
        for idx, name in enumerate(unified.names):
            target_type = unified.field(name).type
            if name in new_table.column_names:
                arr = new_table[name]
                if arr.type != target_type:
                    try:
                        arr = arr.cast(target_type, safe=True)
                    except pa.ArrowInvalid:
                        if pa.types.is_timestamp(target_type) and pa.types.is_timestamp(arr.type):
                            target_type = pa.timestamp("us", tz="UTC")
                            arr = arr.cast(target_type, safe=True)
                            unified_fields[idx] = pa.field(name, target_type, nullable=unified_fields[idx].nullable)
                        else:
                            raise
                cols_data[name] = arr
            else:
                cols_data[name] = pa.nulls(new_table.num_rows, type=target_type)
        new_table = pa.table(cols_data, schema=pa.schema(unified_fields))
    return new_table


def merge_arrow_tables(
    existing_table: pa.Table | None,
    incoming_rows: list[dict[str, Any]],
    pk: str,
) -> pa.Table | None:
    """Merge existing Parquet table and incoming rows, keeping the latest row per primary key."""
    if not incoming_rows and existing_table is None:
        return None
    merged: dict[str, dict[str, Any]] = {}
    existing_schema: pa.Schema | None = None
    if existing_table is not None:
        norm_fields = [
            pa.field(fld.name, _normalize_utc_arrow_type(fld.type), nullable=fld.nullable)
            for fld in existing_table.schema
        ]
        existing_schema = pa.schema(norm_fields)
        if existing_schema != existing_table.schema:
            cols_cast = []
            for idx, fld in enumerate(existing_table.schema):
                col = existing_table.column(idx)
                target_t = norm_fields[idx].type
                if fld.type != target_t:
                    col = col.cast(target_t)
                cols_cast.append(col)
            existing_table = pa.table(cols_cast, schema=existing_schema)
        try:
            existing_pyrows = existing_table.to_pylist()
        except ValueError:
            ns_cols = [
                fld.name
                for fld in existing_table.schema
                if pa.types.is_timestamp(fld.type) and fld.type.unit == "ns"
            ]
            if not ns_cols:
                raise
            print(
                f"[JiraPipe] WARNING: Truncating sub-microsecond nanosecond timestamps to microsecond precision in columns {ns_cols}.",
                file=sys.stderr,
            )
            cast_fields = []
            cast_arrays = []
            for idx, fld in enumerate(existing_table.schema):
                col = existing_table.column(idx)
                if pa.types.is_timestamp(fld.type) and fld.type.unit == "ns":
                    us_type = pa.timestamp("us", tz=fld.type.tz)
                    col = col.cast(us_type, safe=False)
                    cast_fields.append(pa.field(fld.name, us_type, nullable=fld.nullable))
                else:
                    cast_fields.append(fld)
                cast_arrays.append(col)
            existing_schema = pa.schema(cast_fields)
            existing_table = pa.table(cast_arrays, schema=existing_schema)
            existing_pyrows = existing_table.to_pylist()
        for row in existing_pyrows:
            key = _pk_str(row.get(pk))
            if key:
                merged[key] = row

    for row in incoming_rows:
        key = _pk_str(row.get(pk))
        if key:
            merged[key] = row

    all_rows = list(merged.values())
    if not all_rows:
        return existing_table
    return rows_to_aligned_arrow_table(all_rows, existing_schema=existing_schema, pk=pk)


class ParquetDestination:
    """Writes normalized Jira tables to Parquet files with optional deferred end-of-run compaction."""

    def __init__(
        self,
        output_dir: str | Path,
        partition_issues_by_project: bool = False,
        deferred_compaction: bool = False,
    ) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.partition_issues_by_project = partition_issues_by_project
        self.deferred_compaction = deferred_compaction
        self.defers_commit = deferred_compaction
        self.state_path = self.output_dir / "_jirapipe_state.json"
        self._staging_dir: Path | None = None
        self._chunk_seq = 0
        self._staged_targets: dict[str, tuple[str, list[Path]]] = {}
        # Track winning partition per issue_id in write order so same-run moves never delete from both.
        self._latest_issue_target: dict[str, str] = {}

    def close(self) -> None:
        """Clean up any leftover temporary staging directory."""
        self._staged_targets.clear()
        self._latest_issue_target.clear()
        if self._staging_dir is not None and self._staging_dir.exists():
            shutil.rmtree(self._staging_dir, ignore_errors=True)
        self._staging_dir = None

    def __enter__(self) -> "ParquetDestination":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return {}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f"Corrupt _jirapipe_state.json at {self.state_path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"Corrupt _jirapipe_state.json at {self.state_path}: expected JSON object.")
        return data

    def list_source_keys(self) -> list[str]:
        return list(self._load_state().keys())

    def get_existing_issue_ids(self) -> set[str]:
        ids: set[str] = set()
        issues_dir = self.output_dir / "issues"
        if not issues_dir.exists():
            return ids
        for part_file in issues_dir.rglob("part-00000.parquet"):
            try:
                tbl = pq.read_table(part_file, columns=["issue_id"])
                for val in tbl["issue_id"].to_pylist():
                    key = _pk_str(val)
                    if key:
                        ids.add(key)
            except Exception as exc:
                print(
                    f"[JiraPipe] WARNING: Failed reading existing issue IDs from '{part_file}': {exc}",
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
        self._atomic_write_text(self.state_path, _safe_json_dumps(state, indent=2, sort_keys=True))

    @staticmethod
    def _atomic_write_text(target: Path, content: str) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, target)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    @staticmethod
    def _atomic_write_arrow(path: Path, table: pa.Table) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".parquet")
        os.close(fd)
        try:
            pq.write_table(table, tmp_name, compression="snappy")
            sync_fd = os.open(tmp_name, os.O_RDONLY)
            try:
                os.fsync(sync_fd)
            finally:
                os.close(sync_fd)
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    @classmethod
    def _upsert_parquet_file(cls, path: Path, pk: str, incoming_rows: list[dict[str, Any]]) -> int:
        if not incoming_rows:
            return 0
        existing_table = pq.read_table(path) if path.exists() else None
        merged_table = merge_arrow_tables(existing_table, incoming_rows, pk)
        if merged_table is not None:
            cls._atomic_write_arrow(path, merged_table)
        return len(incoming_rows)

    def _prune_moved_issues_from_other_partitions(
        self,
        winning_target_by_id: dict[str, str],
    ) -> None:
        if not winning_target_by_id:
            return
        issues_dir = self.output_dir / "issues"
        if not issues_dir.exists():
            return
        for part_file in sorted(issues_dir.glob("project=*/part-00000.parquet")):
            rel = part_file.relative_to(self.output_dir).as_posix()
            ids_to_remove = {
                iid for iid, win_rel in winning_target_by_id.items() if win_rel != rel
            }
            if not ids_to_remove:
                continue
            table = pq.read_table(part_file)
            if "issue_id" not in table.column_names:
                continue
            mask_vals = [_pk_str(v) not in ids_to_remove for v in table["issue_id"].to_pylist()]
            if all(mask_vals):
                continue
            if any(mask_vals):
                rewritten = table.filter(pa.array(mask_vals, type=pa.bool_()))
                self._atomic_write_arrow(part_file, rewritten)
            else:
                part_file.unlink(missing_ok=True)
                try:
                    part_file.parent.rmdir()
                except OSError:
                    pass

    def _stage_chunk(self, rel_target: str, pk: str, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        if self._staging_dir is None:
            self._staging_dir = self.output_dir / f".staging_{uuid.uuid4().hex[:10]}"
            self._staging_dir.mkdir(parents=True, exist_ok=True)
        self._chunk_seq += 1
        chunk_path = self._staging_dir / f"chunk-{self._chunk_seq:06d}.parquet"
        table = rows_to_aligned_arrow_table(rows, pk=pk)
        pq.write_table(table, chunk_path, compression="snappy")
        _, paths = self._staged_targets.setdefault(rel_target, (pk, []))
        paths.append(chunk_path)
        return len(rows)

    def _write_or_stage(self, rel_target: str, pk: str, rows: list[dict[str, Any]]) -> int:
        if self.deferred_compaction:
            return self._stage_chunk(rel_target, pk, rows)
        return self._upsert_parquet_file(self.output_dir / rel_target, pk, rows)

    def write_batch(self, batch: SyncBatch) -> dict[str, int]:
        counts: dict[str, int] = {}

        if batch.issues:
            if self.partition_issues_by_project:
                # Keep only each valid issue_id's latest row within this batch (by write order).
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
                batch_winning: dict[str, str] = {}
                for rel, rows in by_target.items():
                    self._write_or_stage(rel, "issue_id", rows)
                    for r in rows:
                        iid = _pk_str(r.get("issue_id"))
                        if iid:
                            batch_winning[iid] = rel
                            written += 1
                if not self.deferred_compaction:
                    self._prune_moved_issues_from_other_partitions(batch_winning)
                counts["issues"] = written
            else:
                valid_issues = [r for r in batch.issues if _pk_str(r.get("issue_id"))]
                if valid_issues:
                    self._write_or_stage("issues/part-00000.parquet", "issue_id", valid_issues)
                counts["issues"] = len(valid_issues)

        for table_name, pk in TABLE_PKS.items():
            if table_name == "issues":
                continue
            rows = [r for r in getattr(batch, table_name, []) if _pk_str(r.get(pk))]
            if rows:
                self._write_or_stage(f"{table_name}/part-00000.parquet", pk, rows)
                counts[table_name] = len(rows)

        return counts

    def finalize(self) -> None:
        """Compact all staged chunks into atomic PK-deduplicated target Parquet files once."""
        if not self._staged_targets:
            return
        winning_targets = dict(self._latest_issue_target)
        try:
            for rel_target, (pk, chunk_paths) in self._staged_targets.items():
                target_path = self.output_dir / rel_target
                existing_table = pq.read_table(target_path) if target_path.exists() else None
                incoming_rows: list[dict[str, Any]] = []
                for cp in chunk_paths:
                    incoming_rows.extend(pq.read_table(cp).to_pylist())
                if self.partition_issues_by_project and rel_target.startswith("issues/project="):
                    incoming_rows = [
                        r for r in incoming_rows
                        if _pk_str(r.get("issue_id")) and winning_targets.get(_pk_str(r.get("issue_id"))) == rel_target
                    ]
                    if not incoming_rows:
                        continue
                merged = merge_arrow_tables(existing_table, incoming_rows, pk)
                if merged is not None:
                    self._atomic_write_arrow(target_path, merged)
            if self.partition_issues_by_project and winning_targets:
                self._prune_moved_issues_from_other_partitions(winning_targets)
        finally:
            self.close()
