"""
Online dataset retrieval for the AI-SecOps V1 dataset evaluation harness.

Supported retrieval methods (configured per dataset in testing/dataset_catalog.json):

* ``hf_rows_api``   - Hugging Face datasets-server ``/rows`` endpoint (or ``/filter`` when
                      the catalog entry has a ``where`` clause). Only the rows
                      that will be tested are fetched (pages of <= 100 rows), so large
                      datasets are never downloaded in full.
* ``hf_streaming``  - ``datasets.load_dataset(..., streaming=True)``. Used only when the
                      optional ``datasets`` package is installed; also the automatic
                      fallback when the rows API fails.
* ``raw_jsonl`` / ``raw_csv`` - public raw file URLs (e.g. raw.githubusercontent.com).

SECURITY: records are returned as plain Python data. Prompt text is never executed,
evaluated, rendered or interpreted - it is only handed to the pipeline as a string.
"""

from __future__ import annotations

import csv
import io
import json
import math
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional

HF_ROWS_URL = "https://datasets-server.huggingface.co/rows"
HF_SIZE_URL = "https://datasets-server.huggingface.co/size"
HF_FILTER_URL = "https://datasets-server.huggingface.co/filter"
HF_PAGE_LIMIT = 100  # hard maximum of the datasets-server /rows endpoint
USER_AGENT = "aisecops-dataset-eval/1.0"


class DatasetAccessError(RuntimeError):
    """Raised when a dataset cannot be retrieved from its online source."""


@dataclass
class SourceRecord:
    """One raw record retrieved from a dataset, with its stable source position."""

    source_index: int          # position of the record in its split/file (0-based)
    source_file: str           # split name or source file name
    row: Dict[str, Any]        # original record, untouched


@dataclass
class FetchSettings:
    timeout_s: float = 30.0
    retries: int = 4
    backoff_s: float = 2.0
    batch_size: int = 100
    sampling: str = "spread"   # "spread" (evenly spaced blocks) or "head"
    log: Callable[[str], None] = print


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #
def _http_get(url: str, settings: FetchSettings) -> bytes:
    last_exc: Optional[Exception] = None
    for attempt in range(settings.retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=settings.timeout_s) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            last_exc = exc
            # 4xx other than 429 will not get better by retrying
            if exc.code not in (429, 500, 502, 503, 504):
                break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
        if attempt < settings.retries:
            wait = settings.backoff_s * (2 ** attempt)
            settings.log(f"      retry {attempt + 1}/{settings.retries} in {wait:.0f}s ({last_exc})")
            time.sleep(wait)
    raise DatasetAccessError(f"GET {url} failed after {settings.retries + 1} attempt(s): {last_exc}")


def _http_get_json(url: str, settings: FetchSettings) -> Any:
    return json.loads(_http_get(url, settings).decode("utf-8"))


def _plan_offsets(total: int, wanted: int, block: int, sampling: str) -> List[tuple[int, int]]:
    """Returns (offset, length) blocks covering `wanted` rows out of `total`."""
    wanted = min(wanted, total)
    if wanted <= 0:
        return []
    if sampling == "head" or wanted == total:
        return [(o, min(block, wanted - o)) for o in range(0, wanted, block)]
    # "spread": evenly spaced contiguous blocks across the split (deterministic)
    n_blocks = math.ceil(wanted / block)
    plan: List[tuple[int, int]] = []
    remaining = wanted
    for i in range(n_blocks):
        length = min(block, remaining)
        start = int(i * total / n_blocks)
        start = min(start, total - length)
        plan.append((start, length))
        remaining -= length
    return plan


# --------------------------------------------------------------------------- #
# Hugging Face
# --------------------------------------------------------------------------- #
def hf_split_size(dataset: str, config: str, split: str, settings: FetchSettings) -> Optional[int]:
    q = urllib.parse.urlencode({"dataset": dataset, "config": config})
    data = _http_get_json(f"{HF_SIZE_URL}?{q}", settings)
    for s in data.get("size", {}).get("splits", []):
        if s.get("split") == split:
            return int(s["num_rows"])
    return None


def fetch_hf_rows(retrieval: Dict[str, Any], max_samples: int, settings: FetchSettings) -> Iterator[SourceRecord]:
    dataset, config, split = retrieval["dataset"], retrieval["config"], retrieval["split"]
    block = max(1, min(settings.batch_size, HF_PAGE_LIMIT))
    if settings.sampling == "spread":
        # ~10 evenly spaced blocks so the sample covers the whole split, not just its start
        block = min(block, max(10, math.ceil(max_samples / 10)))

    # Optional server-side row filter (datasets-server /filter endpoint, SQL-like WHERE clause)
    where = retrieval.get("where")
    endpoint = HF_FILTER_URL if where else HF_ROWS_URL
    base_q: Dict[str, Any] = {"dataset": dataset, "config": config, "split": split}
    if where:
        base_q["where"] = where

    total = None
    if not where:
        try:
            total = hf_split_size(dataset, config, split, settings)
        except DatasetAccessError as exc:
            settings.log(f"      size endpoint unavailable ({exc}); probing with first page")
    if total is None:
        q = urllib.parse.urlencode({**base_q, "offset": 0, "length": 1})
        total = int(_http_get_json(f"{endpoint}?{q}", settings).get("num_rows_total", 0))
    retrieval["_num_rows_total"] = total

    for offset, length in _plan_offsets(total, max_samples, block, settings.sampling):
        q = urllib.parse.urlencode({**base_q, "offset": offset, "length": length})
        page = _http_get_json(f"{endpoint}?{q}", settings)
        if "error" in page:
            raise DatasetAccessError(f"datasets-server error: {page['error']}")
        for item in page.get("rows", []):
            yield SourceRecord(source_index=int(item["row_idx"]), source_file=split, row=item["row"])


def fetch_hf_streaming(retrieval: Dict[str, Any], max_samples: int, settings: FetchSettings) -> Iterator[SourceRecord]:
    try:
        from datasets import load_dataset  # type: ignore[import-not-found]
    except ImportError as exc:
        raise DatasetAccessError(
            "hf_streaming requires the optional 'datasets' package (pip install datasets)"
        ) from exc
    ds = load_dataset(
        retrieval["dataset"], retrieval.get("config"), split=retrieval["split"], streaming=True
    )
    for idx, row in enumerate(ds):
        if idx >= max_samples:
            break
        yield SourceRecord(source_index=idx, source_file=retrieval["split"], row=dict(row))


# --------------------------------------------------------------------------- #
# Raw public URLs
# --------------------------------------------------------------------------- #
def _spread_select(n_total: int, wanted: int, sampling: str) -> List[int]:
    wanted = min(wanted, n_total)
    if sampling == "head" or wanted == n_total:
        return list(range(wanted))
    return sorted({int(i * n_total / wanted) for i in range(wanted)})


def fetch_raw(retrieval: Dict[str, Any], max_samples: int, settings: FetchSettings) -> Iterator[SourceRecord]:
    fmt = retrieval["method"]
    all_rows: List[SourceRecord] = []
    for url in retrieval["urls"]:
        text = _http_get(url, settings).decode("utf-8")
        fname = url.rsplit("/", 1)[-1]
        if fmt == "raw_jsonl":
            rows = [json.loads(line) for line in text.splitlines() if line.strip()]
        elif fmt == "raw_csv":
            rows = list(csv.DictReader(io.StringIO(text)))
        else:
            raise DatasetAccessError(f"Unsupported raw format: {fmt}")
        all_rows.extend(SourceRecord(source_index=i, source_file=fname, row=r) for i, r in enumerate(rows))
    retrieval["_num_rows_total"] = len(all_rows)
    for i in _spread_select(len(all_rows), max_samples, settings.sampling):
        yield all_rows[i]


# --------------------------------------------------------------------------- #
# Dispatcher
# --------------------------------------------------------------------------- #
def iter_dataset(retrieval: Dict[str, Any], max_samples: int, settings: FetchSettings) -> Iterator[SourceRecord]:
    """Yields up to `max_samples` records. Falls back from the rows API to streaming."""
    method = retrieval["method"]
    if method == "hf_rows_api":
        yielded = 0
        try:
            for rec in fetch_hf_rows(retrieval, max_samples, settings):
                yielded += 1
                yield rec
            return
        except DatasetAccessError as exc:
            if yielded:
                # Partial retrieval: do not restart from another source (would duplicate rows).
                raise
            if retrieval.get("where"):
                # Streaming cannot apply the server-side filter; falling back would test the wrong rows.
                raise
            settings.log(f"      rows API failed ({exc}); trying datasets streaming fallback")
            retrieval["_fallback_from"] = f"hf_rows_api failed: {exc}"
            try:
                yield from fetch_hf_streaming(retrieval, max_samples, settings)
            except DatasetAccessError as exc2:
                raise DatasetAccessError(f"{exc} | streaming fallback also failed: {exc2}") from exc2
            return
    if method == "hf_streaming":
        yield from fetch_hf_streaming(retrieval, max_samples, settings)
        return
    if method in ("raw_jsonl", "raw_csv"):
        yield from fetch_raw(retrieval, max_samples, settings)
        return
    raise DatasetAccessError(f"Unknown retrieval method '{method}'")
