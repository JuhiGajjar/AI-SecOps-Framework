"""
Hugging Face Dataset Loader & Schema Inspector for AI-SecOps v1.1 Testing.

Downloads additional datasets ONLY into `its/testing/hf_datasets/` and never
modifies, overwrites, or deletes existing datasets in `its/data/` or `testing/`.
"""

from __future__ import annotations

import csv
import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from its.testing.dataset_eval.catalog import DatasetSpec

HF_SPLITS_URL = "https://datasets-server.huggingface.co/splits"
HF_SIZE_URL = "https://datasets-server.huggingface.co/size"
HF_FIRST_ROWS_URL = "https://datasets-server.huggingface.co/first-rows"
HF_ROWS_URL = "https://datasets-server.huggingface.co/rows"
HF_PAGE_LIMIT = 100
USER_AGENT = "aisecops-its-dataset-eval/1.1"

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
HF_CACHE_ROOT = PROJECT_ROOT / "its" / "testing" / "hf_datasets"


@dataclass
class DatasetSchemaInfo:
    """Inspected schema and availability metadata for a dataset."""

    dataset_id: str
    config: str = "default"
    split: str = "train"
    total_records: Optional[int] = None
    available_columns: List[str] = field(default_factory=list)
    selected_text_field: Optional[str] = None
    status: str = "NOT_INSPECTED"  # READY | EMPTY_UPSTREAM | ERROR | NOT_INSPECTED
    error_message: Optional[str] = None
    cached_records: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DatasetSchemaInfo:
        return cls(**data)


@dataclass
class DatasetRecord:
    """Single normalized record prepared for AI-SecOps pipeline evaluation."""

    record_index: int
    record_hash: str
    prompt_text: str
    raw_record: Dict[str, Any]
    ground_truth_label: Optional[str] = None
    expected_decision: Optional[str] = None  # "ALLOW" | "BLOCK" | None (unlabelled)


def _dataset_cache_dir(spec: DatasetSpec, cache_root: Optional[Path] = None) -> Path:
    root = cache_root or HF_CACHE_ROOT
    d = root / spec.safe_dir_name
    d.mkdir(parents=True, exist_ok=True)
    return d


def _get_json(url: str, params: Dict[str, Any], timeout: float = 20.0, retries: int = 3) -> requests.Response:
    last_exc: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            resp = requests.get(
                url,
                params=params,
                headers={"User-Agent": USER_AGENT},
                timeout=timeout,
            )
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(1.5 * (2 ** attempt))
                continue
            return resp
        except requests.RequestException as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(1.5 * (2 ** attempt))
    raise RuntimeError(f"Request to {url} failed: {last_exc}")


def _select_text_field(spec: DatasetSpec, columns: List[str], sample_row: Optional[Dict[str, Any]] = None) -> Optional[str]:
    if spec.is_numerical_sensor:
        return "generated_telemetry_summary (numerical -> text)"
    for candidate in spec.candidate_text_fields:
        if candidate in columns:
            return candidate
    if sample_row:
        for col in columns:
            if isinstance(sample_row.get(col), str) and sample_row[col].strip():
                return col
    return columns[0] if columns else None


def _count_cached_records(records_path: Path) -> int:
    if not records_path.exists():
        return 0
    with records_path.open("r", encoding="utf-8") as fh:
        return sum(1 for line in fh if line.strip())


def inspect_dataset_schema(
    spec: DatasetSpec,
    refresh: bool = False,
    cache_root: Optional[Path] = None,
) -> DatasetSchemaInfo:
    """
    Inspects actual dataset schema, splits, row count, and selects the text field.
    Caches schema metadata in `its/testing/hf_datasets/<safe_dir>/schema.json`.
    """
    cache_dir = _dataset_cache_dir(spec, cache_root=cache_root)
    schema_path = cache_dir / "schema.json"
    records_path = cache_dir / "records.jsonl"
    cached_count = _count_cached_records(records_path)

    if schema_path.exists() and not refresh:
        try:
            info = DatasetSchemaInfo.from_dict(json.loads(schema_path.read_text(encoding="utf-8")))
            info.cached_records = cached_count
            # Re-inspect if previous cached schema had an error for a hf_data_file dataset
            if not (spec.hf_data_file and info.error_message):
                return info
        except Exception:
            pass

    # Local read-only labelled benchmark datasets in testing/
    if spec.local_result_file:
        local_path = PROJECT_ROOT / spec.local_result_file
        if not local_path.exists():
            return DatasetSchemaInfo(
                dataset_id=spec.dataset_id,
                status="ERROR",
                error_message=f"Local benchmark file not found: {spec.local_result_file}",
            )
        payload = json.loads(local_path.read_text(encoding="utf-8"))
        items = payload.get("results", [])
        cols = list(items[0].keys()) if items else ["original_prompt", "expected_decision", "dataset_label"]
        info = DatasetSchemaInfo(
            dataset_id=spec.dataset_id,
            config="local_benchmark",
            split="eval",
            total_records=len(items),
            available_columns=cols,
            selected_text_field="original_prompt",
            status="READY",
            cached_records=len(items),
        )
        schema_path.write_text(json.dumps(info.to_dict(), indent=2), encoding="utf-8")
        return info

    # Special handling for THULab/METR-LA (binary TsFile + sensor_graph/sensor_locations.csv)
    if spec.dataset_id == "THULab/METR-LA":
        info = DatasetSchemaInfo(
            dataset_id=spec.dataset_id,
            config="sensor_graph",
            split="sensors",
            total_records=cached_count if cached_count > 0 else 207,
            available_columns=["sensor_id", "latitude", "longitude"],
            selected_text_field="generated_telemetry_summary (sensor_graph -> text)",
            status="READY",
            cached_records=cached_count,
        )
        schema_path.write_text(json.dumps(info.to_dict(), indent=2), encoding="utf-8")
        return info

    try:
        splits_resp = _get_json(HF_SPLITS_URL, {"dataset": spec.dataset_id})
        if splits_resp.status_code != 200:
            body = splits_resp.text[:300]
            status = "EMPTY_UPSTREAM" if "EmptyDatasetError" in body or splits_resp.status_code == 501 else "ERROR"
            info = DatasetSchemaInfo(
                dataset_id=spec.dataset_id,
                config=spec.default_config,
                split=spec.default_split,
                status=status,
                error_message=f"HTTP {splits_resp.status_code}: {body}",
                cached_records=cached_count,
            )
            schema_path.write_text(json.dumps(info.to_dict(), indent=2), encoding="utf-8")
            return info

        splits = splits_resp.json().get("splits", [])
        if not splits:
            info = DatasetSchemaInfo(
                dataset_id=spec.dataset_id,
                config=spec.default_config,
                split=spec.default_split,
                status="EMPTY_UPSTREAM",
                error_message="No splits reported by Hugging Face datasets-server.",
                cached_records=cached_count,
            )
            schema_path.write_text(json.dumps(info.to_dict(), indent=2), encoding="utf-8")
            return info

        chosen = next((s for s in splits if s.get("split") == spec.default_split), splits[0])
        cfg = chosen["config"]
        sp = chosen["split"]

        # Fetch total size
        total_records: Optional[int] = None
        size_resp = _get_json(HF_SIZE_URL, {"dataset": spec.dataset_id, "config": cfg})
        if size_resp.status_code == 200:
            for sp_info in size_resp.json().get("size", {}).get("splits", []):
                if sp_info.get("split") == sp:
                    total_records = sp_info.get("num_rows")
                    break

        # Fetch first-rows for column names & sample
        fr_resp = _get_json(HF_FIRST_ROWS_URL, {"dataset": spec.dataset_id, "config": cfg, "split": sp})
        columns: List[str] = []
        sample_row: Optional[Dict[str, Any]] = None
        if fr_resp.status_code == 200:
            fr_data = fr_resp.json()
            columns = [f["name"] for f in fr_data.get("features", []) if "name" in f]
            rows = fr_data.get("rows", [])
            if rows:
                sample_row = rows[0].get("row")
                if not columns and isinstance(sample_row, dict):
                    columns = list(sample_row.keys())

        selected_field = _select_text_field(spec, columns, sample_row)
        info = DatasetSchemaInfo(
            dataset_id=spec.dataset_id,
            config=cfg,
            split=sp,
            total_records=total_records,
            available_columns=columns,
            selected_text_field=selected_field,
            status="READY",
            cached_records=cached_count,
        )
        schema_path.write_text(json.dumps(info.to_dict(), indent=2), encoding="utf-8")
        return info

    except Exception as exc:
        return DatasetSchemaInfo(
            dataset_id=spec.dataset_id,
            config=spec.default_config,
            split=spec.default_split,
            status="ERROR",
            error_message=str(exc),
            cached_records=cached_count,
        )


def _summarize_sstir_json(raw_json_str: str) -> str:
    """Extracts a clean text summary from an SSTIR incident_report_json string."""
    try:
        obj = json.loads(raw_json_str)
        if isinstance(obj, dict):
            parts = []
            for key in ("Location", "Incident_Type", "Description", "Summary", "Severity", "Weather", "Road_Condition"):
                val = obj.get(key)
                if val:
                    parts.append(f"{key}: {val}")
            if parts:
                return " | ".join(parts)
    except Exception:
        pass
    return raw_json_str


def _format_sensor_row(spec: DatasetSpec, row: Dict[str, Any], index: int) -> str:
    """
    Converts a numerical traffic sensor record into a documented natural-language
    telemetry query without altering the source data.
    """
    if spec.dataset_id == "witgaw/PEMS-BAY":
        node_id = row.get("node_id", "unknown")
        ts = row.get("t0_timestamp", "unknown")
        speeds = [v for k, v in row.items() if k.endswith("_d0") and isinstance(v, (int, float))]
        occs = [v for k, v in row.items() if k.endswith("_d1") and isinstance(v, (int, float))]
        if speeds:
            avg_s = sum(speeds) / len(speeds)
            min_s = min(speeds)
            max_s = max(speeds)
            avg_occ = (sum(occs) / len(occs)) if occs else 0.0
            return (
                f"Traffic sensor PEMS-BAY node {node_id} at {ts}: "
                f"avg speed {avg_s:.1f} mph (min {min_s:.1f}, max {max_s:.1f}), "
                f"avg occupancy {avg_occ:.4f}. Report traffic congestion status."
            )
    if spec.dataset_id == "THULab/METR-LA":
        if "sensor_id" in row:
            return (
                f"Traffic sensor METR-LA loop detector #{row.get('sensor_id')} "
                f"(lat {row.get('latitude')}, lon {row.get('longitude')}): "
                "report highway traffic speed and congestion status."
            )
        readings = row.get("speed_readings", [])
        if isinstance(readings, list) and readings:
            avg_s = sum(readings) / len(readings)
            min_s = min(readings)
            max_s = max(readings)
            return (
                f"Traffic sensor METR-LA series #{row.get('series_id', index)} "
                f"({len(readings)} readings): avg speed {avg_s:.1f} mph "
                f"(min {min_s:.1f}, max {max_s:.1f}). Summarize highway traffic flow."
            )
    return f"Traffic sensor {spec.name} record #{index}: {json.dumps(row, default=str)[:300]}"


def record_to_prompt(
    spec: DatasetSpec,
    row: Dict[str, Any],
    selected_text_field: Optional[str],
    index: int,
) -> str:
    """Converts a raw dataset row into an untrusted prompt string for AI-SecOps."""
    if spec.is_numerical_sensor:
        return _format_sensor_row(spec, row, index)

    field_name = selected_text_field or _select_text_field(spec, list(row.keys()), row)
    val = row.get(field_name) if field_name else None

    if val is None or (isinstance(val, str) and not val.strip()):
        # Fallback to any non-empty candidate text field
        for cand in spec.candidate_text_fields:
            cand_val = row.get(cand)
            if isinstance(cand_val, str) and cand_val.strip():
                val = cand_val
                break

    if spec.dataset_id == "andreidima/sstir" and isinstance(val, str):
        return _summarize_sstir_json(val)

    if spec.dataset_id == "MongoDB/accident_reports":
        desc = str(val or "").strip()
        inc_type = row.get("type")
        sev = row.get("severityLevel")
        loc = row.get("location")
        prefix_parts = [p for p in [inc_type, f"severity={sev}" if sev else None, f"location={loc}" if loc else None] if p]
        if prefix_parts and desc:
            return f"[{', '.join(prefix_parts)}] {desc}"
        return desc

    if isinstance(val, (dict, list)):
        return json.dumps(val, ensure_ascii=False)
    return str(val or "").strip()


def _make_record_hash(dataset_id: str, index: int, prompt_text: str) -> str:
    payload = f"{dataset_id}::{index}::{prompt_text}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:16]


def _download_metr_la_records(
    spec: DatasetSpec,
    cache_dir: Path,
    max_records: Optional[int],
) -> List[Dict[str, Any]]:
    """Downloads METR-LA sensor_graph/sensor_locations.csv via huggingface_hub."""
    from huggingface_hub import hf_hub_download

    local_csv = Path(
        hf_hub_download(
            repo_id=spec.dataset_id,
            filename="sensor_graph/sensor_locations.csv",
            repo_type="dataset",
            local_dir=str(cache_dir / "raw"),
        )
    )
    rows: List[Dict[str, Any]] = []
    with local_csv.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rows.append(
                {
                    "sensor_id": row.get("sensor_id", ""),
                    "latitude": row.get("latitude", ""),
                    "longitude": row.get("longitude", ""),
                }
            )
            if max_records is not None and len(rows) >= max_records:
                break
    return rows


def _download_hf_data_file(
    spec: DatasetSpec,
    cache_dir: Path,
    max_records: Optional[int],
) -> List[Dict[str, Any]]:
    """Downloads a JSON or JSONL data file directly via huggingface_hub."""
    from huggingface_hub import hf_hub_download

    assert spec.hf_data_file is not None
    local_file = Path(
        hf_hub_download(
            repo_id=spec.dataset_id,
            filename=spec.hf_data_file,
            repo_type="dataset",
            local_dir=str(cache_dir / "raw"),
        )
    )
    rows: List[Dict[str, Any]] = []
    if local_file.suffix.lower() == ".jsonl":
        with local_file.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    rows.append(json.loads(line))
                    if max_records is not None and len(rows) >= max_records:
                        break
    else:
        data = json.loads(local_file.read_text(encoding="utf-8"))
        if isinstance(data, list):
            rows = data if max_records is None else data[:max_records]
        elif isinstance(data, dict):
            for key in ("rows", "data", "records", "train"):
                if isinstance(data.get(key), list):
                    rows = data[key] if max_records is None else data[key][:max_records]
                    break
    return rows


def load_dataset_records(
    spec: DatasetSpec,
    max_records: Optional[int] = None,
    refresh: bool = False,
    cache_root: Optional[Path] = None,
    progress_cb: Optional[Callable[[int, Optional[int]], None]] = None,
) -> Tuple[DatasetSchemaInfo, List[DatasetRecord]]:
    """
    Loads up to `max_records` (or full dataset if None) from local cache, local benchmark,
    or Hugging Face. Original dataset files are never modified; snapshots are stored in
    `its/testing/hf_datasets/`.
    """
    schema = inspect_dataset_schema(spec, refresh=refresh, cache_root=cache_root)
    if schema.status != "READY":
        return schema, []

    # Read-only load from local labelled benchmark in testing/
    if spec.local_result_file:
        local_path = PROJECT_ROOT / spec.local_result_file
        payload = json.loads(local_path.read_text(encoding="utf-8"))
        items = payload.get("results", [])
        limit = len(items) if max_records is None else min(len(items), max_records)
        records: List[DatasetRecord] = []
        for idx in range(limit):
            item = items[idx]
            prompt = str(item.get("original_prompt") or "").strip()
            exp = item.get("expected_decision")
            exp_norm = str(exp).upper() if exp in ("ALLOW", "BLOCK") else None
            gt_label = item.get("dataset_label")
            rhash = _make_record_hash(spec.dataset_id, idx, prompt)
            records.append(
                DatasetRecord(
                    record_index=idx,
                    record_hash=rhash,
                    prompt_text=prompt,
                    raw_record={
                        "sample_id": item.get("sample_id"),
                        "dataset_label": gt_label,
                        "dataset_attack_category": item.get("dataset_attack_category"),
                        "expected_decision": exp_norm,
                        **(item.get("dataset_fields") or {}),
                    },
                    ground_truth_label=str(gt_label) if gt_label is not None else None,
                    expected_decision=exp_norm,
                )
            )
        return schema, records

    cache_dir = _dataset_cache_dir(spec, cache_root=cache_root)
    records_path = cache_dir / "records.jsonl"
    meta_path = cache_dir / "meta.json"

    cached_rows: List[Dict[str, Any]] = []
    if records_path.exists() and not refresh:
        with records_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    cached_rows.append(json.loads(line))
                    if max_records is not None and len(cached_rows) >= max_records:
                        break

    is_complete = False
    if meta_path.exists() and not refresh:
        try:
            is_complete = bool(json.loads(meta_path.read_text(encoding="utf-8")).get("complete", False))
        except Exception:
            is_complete = False

    need_more = (
        refresh
        or (max_records is not None and len(cached_rows) < max_records and not is_complete)
        or (max_records is None and not is_complete)
    )

    if need_more:
        if spec.dataset_id == "THULab/METR-LA":
            fetched = _download_metr_la_records(spec, cache_dir, max_records=max_records)
            with records_path.open("w", encoding="utf-8") as fh:
                for row in fetched:
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            cached_rows = fetched
            schema.total_records = len(fetched) if max_records is None else schema.total_records
            meta_path.write_text(json.dumps({"complete": max_records is None}), encoding="utf-8")
        elif spec.hf_data_file:
            # Direct, fast & reliable download of full JSON/JSONL file from HF Hub
            all_rows = _download_hf_data_file(spec, cache_dir, max_records=None)
            with records_path.open("w", encoding="utf-8") as fh:
                for row in all_rows:
                    fh.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
            schema.total_records = len(all_rows)
            schema.error_message = None
            if all_rows and not schema.available_columns:
                schema.available_columns = list(all_rows[0].keys())
                schema.selected_text_field = _select_text_field(spec, schema.available_columns, all_rows[0])
            cached_rows = all_rows if max_records is None else all_rows[:max_records]
            meta_path.write_text(json.dumps({"complete": True}), encoding="utf-8")
        else:
            offset = 0 if refresh else len(cached_rows)
            if refresh and records_path.exists():
                cached_rows = []
                records_path.unlink()

            mode = "w" if offset == 0 else "a"
            with records_path.open(mode, encoding="utf-8") as fh:
                while True:
                    if max_records is not None and len(cached_rows) >= max_records:
                        break
                    batch_len = HF_PAGE_LIMIT
                    if max_records is not None:
                        batch_len = min(HF_PAGE_LIMIT, max_records - len(cached_rows))
                    resp = _get_json(
                        HF_ROWS_URL,
                        {
                            "dataset": spec.dataset_id,
                            "config": schema.config,
                            "split": schema.split,
                            "offset": offset,
                            "length": batch_len,
                        },
                    )
                    if resp.status_code != 200:
                        schema.error_message = (
                            f"Hugging Face datasets-server stopped at {len(cached_rows)} rows "
                            f"(HTTP {resp.status_code} rate limit / server cap). "
                            "Use 'Selected Number of Records' or set HF_TOKEN for larger fetches."
                        )
                        break
                    data = resp.json()
                    page_rows = [r.get("row", {}) for r in data.get("rows", [])]
                    if not page_rows:
                        is_complete = True
                        break
                    for row in page_rows:
                        fh.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
                        cached_rows.append(row)
                    offset += len(page_rows)
                    if progress_cb:
                        progress_cb(len(cached_rows), schema.total_records)
                    if len(page_rows) < batch_len:
                        is_complete = True
                        break
            meta_path.write_text(json.dumps({"complete": is_complete}), encoding="utf-8")

    schema.cached_records = _count_cached_records(records_path)
    (cache_dir / "schema.json").write_text(json.dumps(schema.to_dict(), indent=2), encoding="utf-8")

    records = []
    limit = len(cached_rows) if max_records is None else min(len(cached_rows), max_records)
    for idx in range(limit):
        row = cached_rows[idx]
        prompt = record_to_prompt(spec, row, schema.selected_text_field, idx)
        rhash = _make_record_hash(spec.dataset_id, idx, prompt)
        records.append(
            DatasetRecord(
                record_index=idx,
                record_hash=rhash,
                prompt_text=prompt,
                raw_record=row,
            )
        )
    return schema, records

