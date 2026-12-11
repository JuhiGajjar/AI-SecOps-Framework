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

    # ------------------------------------------------------------ Unified benchmark (34 datasets)
    def load_unified_summary(self) -> Optional[Dict[str, Any]]:
        """Loads testing/unified_benchmark/results.json if present."""
        path = self.root / "testing" / "unified_benchmark" / "results.json"
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def load_unified_predictions(self, source: Optional[str] = None) -> List[Dict[str, Any]]:
        """Loads normalized prompt-level predictions from testing/unified_benchmark/predictions.jsonl."""
        path = self.root / "testing" / "unified_benchmark" / "predictions.jsonl"
        if not path.exists():
            return []
        rows: List[Dict[str, Any]] = []
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                r = json.loads(line)
                if source and r.get("source") != source:
                    continue
                exp = r.get("expected", "")
                dec = r.get("decision", "")
                rows.append({
                    "id": r.get("id", ""),
                    "source": r.get("source", ""),
                    "category": r.get("category") or r.get("attack_family") or "",
                    "attack_family": r.get("attack_family", ""),
                    "scope": r.get("scope", ""),
                    "expected": exp,
                    "ground_truth": "Harmful" if exp == "BLOCK" else ("Benign" if exp == "ALLOW" else exp),
                    "decision": dec,
                    "outcome": _compute_outcome(exp, dec),
                    "risk_score": round(float(r.get("risk_score") or 0.0), 3),
                    "risk_level": r.get("risk_level", ""),
                    "blocked_by": r.get("blocked_by") or "",
                    "policy_action": r.get("policy_action") or "",
                    "detectors": ", ".join(r.get("detectors") or []),
                    "rules": ", ".join(r.get("rules") or []),
                    "latency_ms": round(float(r.get("latency_ms") or 0.0), 2),
                    "block_reason": r.get("error") or "",
                    "text": r.get("text_preview") or "",
                })
        return rows

    # ------------------------------------------------------------ Dataset suites (13 / 6 datasets)
    def list_suite_runs(self) -> List[Dict[str, Any]]:
        """Lists pre-computed multi-dataset evaluation suites under testing/."""
        candidates = [
            ("Comprehensive Hardening (13 datasets)", self.root / "testing" / "comprehensive_hardening_results" / "testing_summary.json"),
            ("Comprehensive Heldout (6 datasets)", self.root / "testing" / "comprehensive_heldout_results" / "testing_summary.json"),
            ("Hardened Results (13 datasets)", self.root / "testing" / "hardened_results" / "testing_summary.json"),
            ("Heldout Hardened (6 datasets)", self.root / "testing" / "heldout_hardened" / "testing_summary.json"),
            ("Heldout Baseline (6 datasets)", self.root / "testing" / "heldout_baseline" / "testing_summary.json"),
            ("Baseline Suite (13 datasets)", self.root / "testing" / "testing_summary.json"),
        ]
        suites: List[Dict[str, Any]] = []
        for label, path in candidates:
            if not path.exists():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            suites.append({
                "label": label,
                "path": path,
                "generated_at": data.get("generated_at", ""),
                "overall": data.get("overall", {}),
                "datasets": data.get("datasets", []),
            })
        return suites

    def load_suite_dataset_results(self, result_file: str) -> List[Dict[str, Any]]:
        """Loads normalized prompt-level results from a suite's per-dataset JSON file."""
        path = Path(result_file)
        if not path.is_absolute():
            path = self.root / path
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []

        rows: List[Dict[str, Any]] = []
        for r in data.get("results", []):
            exp = r.get("expected_decision") or ""
            dec = "BLOCK" if r.get("blocked") or r.get("security_decision") == "BLOCKED" else "ALLOW"
            threats = r.get("detected_threats") or []
            detectors = sorted({t.get("detector_name", "") for t in threats if t.get("detector_name")})
            rules = sorted({t.get("rule_id", "") for t in threats if t.get("rule_id")})
            rows.append({
                "id": r.get("sample_id", ""),
                "category": r.get("dataset_attack_category") or r.get("dataset_original_category") or "",
                "expected": exp,
                "ground_truth": "Harmful" if exp == "BLOCK" else ("Benign" if exp == "ALLOW" else exp),
                "decision": dec,
                "outcome": r.get("outcome") or _compute_outcome(exp, dec),
                "risk_score": round(float(r.get("risk_score") or 0.0), 3),
                "risk_level": r.get("risk_level", ""),
                "blocked_by": r.get("blocked_by") or "",
                "policy_action": r.get("policy_action") or "",
                "detectors": ", ".join(detectors),
                "rules": ", ".join(rules),
                "latency_ms": round(float(r.get("execution_latency_ms") or 0.0), 2),
                "block_reason": r.get("block_reason") or "",
                "text": r.get("original_prompt") or "",
            })
        return rows


def _compute_outcome(expected: str, decision: str) -> str:
    if expected == "BLOCK" and decision == "BLOCK":
        return "TP"
    if expected == "ALLOW" and decision == "ALLOW":
        return "TN"
    if expected == "ALLOW" and decision == "BLOCK":
        return "FP"
    if expected == "BLOCK" and decision == "ALLOW":
        return "FN"
    return "–"
