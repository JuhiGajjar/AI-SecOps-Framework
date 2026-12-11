"""
Crash-safe result storage.

* Final JSON files are written to a temp file in the same directory and then
  atomically renamed (os.replace), so an interrupted run never leaves a
  half-written result file.
* An existing result file whose content would change is first moved to
  testing/archive/<name>.<UTC timestamp>.json - results are never silently overwritten.
* Per-sample results are appended to testing/.checkpoints/<key>.jsonl and flushed
  as they are produced; --resume reads them back and skips finished samples.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_filename(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").lower()
    return s or "dataset"


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def archive_file(path: Path, archive_dir: Path) -> Optional[Path]:
    if not path.exists():
        return None
    archive_dir.mkdir(parents=True, exist_ok=True)
    target = archive_dir / f"{path.stem}.{_stamp()}{path.suffix}"
    n = 1
    while target.exists():
        target = archive_dir / f"{path.stem}.{_stamp()}.{n}{path.suffix}"
        n += 1
    shutil.move(str(path), str(target))
    return target


def atomic_write_json(path: Path, data: Any, archive_dir: Path) -> Optional[Path]:
    """Writes JSON atomically; archives a previous, different version first. Returns archive path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    archived = None
    if path.exists():
        try:
            if path.read_text(encoding="utf-8") == payload:
                return None
        except OSError:
            pass
        archived = archive_file(path, archive_dir)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return archived


class Checkpoint:
    """Append-only JSONL checkpoint of per-sample results for one dataset."""

    def __init__(self, directory: Path, key: str, archive_dir: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / f"{key}.jsonl"
        self.meta_path = directory / f"{key}.meta.json"
        self.archive_dir = archive_dir / "checkpoints"
        self._fh = None

    def load(self, run_signature: Dict[str, Any]) -> tuple[List[Dict[str, Any]], Optional[str]]:
        """Returns (records, warning). Records are only reused if the signature matches."""
        if not self.path.exists():
            return [], None
        warning = None
        if self.meta_path.exists():
            meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
            if meta.get("signature") != run_signature:
                return [], (
                    f"checkpoint signature differs from current options ({meta.get('signature')} vs "
                    f"{run_signature}); starting fresh (old checkpoint archived)"
                )
        records = []
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    warning = "ignored an incomplete checkpoint line left by an interrupted write"
        return records, warning

    def start(self, run_signature: Dict[str, Any], fresh: bool) -> None:
        if fresh:
            archive_file(self.path, self.archive_dir)
            archive_file(self.meta_path, self.archive_dir)
        self.meta_path.write_text(
            json.dumps({"signature": run_signature, "updated": utc_now()}, indent=2), encoding="utf-8"
        )
        needs_newline = False
        if self.path.exists() and self.path.stat().st_size > 0:
            with self.path.open("rb") as f:
                f.seek(-1, os.SEEK_END)
                needs_newline = f.read(1) != b"\n"
        self._fh = self.path.open("a", encoding="utf-8")
        if needs_newline:  # terminate a torn line from an interrupted write
            self._fh.write("\n")
            self._fh.flush()

    def append(self, record: Dict[str, Any]) -> None:
        assert self._fh is not None
        self._fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        self._fh.flush()

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None


def done_ids(records: List[Dict[str, Any]]) -> Set[str]:
    return {r["sample_id"] for r in records}
