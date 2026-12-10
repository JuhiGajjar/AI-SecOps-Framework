"""
Evaluation service for the dashboard: reads the real Hugging Face evaluation
reports written by ``testing/run_hf_evaluation.py`` and the regression-test
JUnit report, and can (re)run the regression suite on demand.

Nothing here is simulated: if a report file does not exist the dashboard says so.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

from dashboard.config import EVALUATION_DIR, REGRESSION_REPORT

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class EvaluationService:
    def __init__(self, root: Path = PROJECT_ROOT) -> None:
        self.root = root
        self.eval_dir = root / EVALUATION_DIR
        self.junit_path = root / REGRESSION_REPORT

    # ------------------------------------------------------------ HF evaluation
    def list_runs(self) -> List[Dict[str, Any]]:
        """Evaluation result files, newest first."""
        runs = []
        for path in sorted(self.eval_dir.glob("hf_evaluation_results*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            runs.append({
                "path": path,
                "name": path.stem.replace("hf_evaluation_results", "").lstrip("_") or "latest",
                "generated_at": data.get("generated_at", ""),
                "note": data.get("note", ""),
                "datasets": [r.get("dataset_key") for r in data.get("reports", [])],
            })
        return sorted(runs, key=lambda r: r["generated_at"], reverse=True)

    def load_run(self, path: Path) -> Dict[str, Any]:
        return json.loads(Path(path).read_text(encoding="utf-8"))

    def load_predictions(self, dataset_key: str, run_name: str) -> List[Dict[str, Any]]:
        suffix = "" if run_name == "latest" else f"_{run_name}"
        path = self.eval_dir / f"{dataset_key}_predictions{suffix}.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    # ------------------------------------------------------------ regression
    def load_test_report(self) -> Optional[Dict[str, Any]]:
        """Parses the last JUnit XML regression report, if any."""
        if not self.junit_path.exists():
            return None
        root = ET.parse(self.junit_path).getroot()
        suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
        totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0, "time_s": 0.0}
        failed: List[Dict[str, str]] = []
        by_module: Dict[str, Dict[str, int]] = {}
        for suite in suites:
            totals["tests"] += int(suite.get("tests", 0))
            totals["failures"] += int(suite.get("failures", 0))
            totals["errors"] += int(suite.get("errors", 0))
            totals["skipped"] += int(suite.get("skipped", 0))
            totals["time_s"] += float(suite.get("time", 0.0))
            for case in suite.iter("testcase"):
                module = (case.get("classname") or "").split(".")
                area = module[1] if len(module) > 2 and module[0] == "tests" else (module[0] if module else "?")
                bucket = by_module.setdefault(area, {"passed": 0, "failed": 0, "skipped": 0})
                if case.find("failure") is not None or case.find("error") is not None:
                    bucket["failed"] += 1
                    node = case.find("failure") if case.find("failure") is not None else case.find("error")
                    failed.append({"test": f"{case.get('classname')}::{case.get('name')}",
                                   "message": (node.get("message") or "")[:300]})
                elif case.find("skipped") is not None:
                    bucket["skipped"] += 1
                else:
                    bucket["passed"] += 1
        totals["passed"] = totals["tests"] - totals["failures"] - totals["errors"] - totals["skipped"]
        return {
            "totals": totals,
            "by_area": by_module,
            "failed": failed,
            "report_path": str(self.junit_path.relative_to(self.root)),
            "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.junit_path.stat().st_mtime)),
        }

    def run_regression_suite(self, timeout_s: int = 900) -> Dict[str, Any]:
        """Runs the core pytest suite and writes a fresh JUnit report."""
        self.junit_path.parent.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
             f"--junitxml={self.junit_path}"],
            cwd=self.root, capture_output=True, text=True, timeout=timeout_s,
        )
        tail = "\n".join(proc.stdout.strip().splitlines()[-15:])
        return {"returncode": proc.returncode, "output_tail": tail}
