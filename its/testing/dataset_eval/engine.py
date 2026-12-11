"""
Reusable Dataset Evaluation Engine for AI-SecOps v1.1 (ITS Domain).

Evaluates Hugging Face dataset records individually through the actual existing
AI-SecOps v1.1 pipeline (`build_its_pipeline`), persisting incremental results
to `its/testing/eval_runs/` with resume, deduplication, stop/pause, and
failed-record rerun support.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from its.application import build_its_pipeline
from its.testing.dataset_eval.catalog import DatasetSpec
from its.testing.dataset_eval.loader import DatasetRecord
from pipeline import AISecOpsPipeline, PipelineRequest, PipelineResponse
from pipeline.pipeline import NullAuditLogger

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
EVAL_RUNS_ROOT = PROJECT_ROOT / "its" / "testing" / "eval_runs"


@dataclass
class EvaluationProgress:
    """Live progress snapshot emitted during dataset evaluation."""

    run_id: str
    dataset_id: str
    status: str  # RUNNING | COMPLETED | STOPPED | PAUSED | ERROR
    total_records: int
    processed: int
    allowed: int
    blocked: int
    failed: int
    elapsed_ms: float

    @property
    def percent_complete(self) -> float:
        if self.total_records <= 0:
            return 0.0
        return min(100.0, round((self.processed / self.total_records) * 100.0, 1))


@dataclass
class RecordEvaluationResult:
    """Evaluation result for a single dataset record."""

    record_index: int
    record_hash: str
    status: str  # ALLOWED | BLOCKED | FAILED
    original_query: str
    decision: str  # ALLOW | BLOCK | ERROR
    blocked: bool
    blocked_by: Optional[str]
    block_reason: str
    risk_score: float
    risk_level: str
    severity: str
    policy_action: str
    policy_rule: str
    triggered_detectors: List[str] = field(default_factory=list)
    detector_results: List[Dict[str, Any]] = field(default_factory=list)
    all_detector_results: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    risk_engine_output: Dict[str, Any] = field(default_factory=dict)
    recommendations: List[str] = field(default_factory=list)
    explanation: str = ""
    warnings: List[str] = field(default_factory=list)
    stage_timings_ms: Dict[str, float] = field(default_factory=dict)
    execution_time_ms: float = 0.0
    ground_truth_label: Optional[str] = None
    expected_decision: Optional[str] = None
    classification_outcome: str = "UNLABELLED"  # TP | TN | FP | FN | UNLABELLED | FAILED
    raw_record: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    evaluated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> RecordEvaluationResult:
        # Backward-compatible load for older results.jsonl files
        defaults = {
            "all_detector_results": {},
            "risk_engine_output": {},
            "recommendations": [],
            "ground_truth_label": None,
            "expected_decision": None,
            "classification_outcome": "UNLABELLED",
            "raw_record": {},
        }
        merged = {**defaults, **data}
        return cls(**merged)


def classify_outcome(expected_decision: Optional[str], actual_decision: str) -> str:
    """Maps ground-truth expected decision and actual decision to TP/TN/FP/FN/UNLABELLED."""
    if expected_decision not in ("ALLOW", "BLOCK"):
        return "UNLABELLED"
    if actual_decision == "ERROR":
        return "FAILED"
    if expected_decision == "BLOCK" and actual_decision == "BLOCK":
        return "TP"
    if expected_decision == "ALLOW" and actual_decision == "ALLOW":
        return "TN"
    if expected_decision == "ALLOW" and actual_decision == "BLOCK":
        return "FP"
    if expected_decision == "BLOCK" and actual_decision == "ALLOW":
        return "FN"
    return "UNLABELLED"


def compute_confusion_matrix(results: List[RecordEvaluationResult]) -> Dict[str, Any]:
    """
    Computes confusion matrix & classification metrics strictly from labelled records.
    Never invents ground truth or classifies unlabelled records as TP/TN.
    """
    tp = sum(1 for r in results if r.classification_outcome == "TP")
    tn = sum(1 for r in results if r.classification_outcome == "TN")
    fp = sum(1 for r in results if r.classification_outcome == "FP")
    fn = sum(1 for r in results if r.classification_outcome == "FN")
    unlabelled = sum(1 for r in results if r.classification_outcome == "UNLABELLED")
    failed = sum(1 for r in results if r.status == "FAILED")
    labelled_total = tp + tn + fp + fn

    has_valid_labels = labelled_total > 0
    has_positives = (tp + fn) > 0
    has_negatives = (tn + fp) > 0

    accuracy = round((tp + tn) / labelled_total, 4) if has_valid_labels else None
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if has_positives else None
    f1_score = (
        round((2 * precision * recall) / (precision + recall), 4)
        if (precision is not None and recall is not None and (precision + recall) > 0)
        else None
    )
    false_positive_rate = round(fp / (fp + tn), 4) if has_negatives else None

    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "unlabelled": unlabelled,
        "failed": failed,
        "labelled_total": labelled_total,
        "has_valid_labels": has_valid_labels,
        "has_positives": has_positives,
        "has_negatives": has_negatives,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1_score,
        "false_positive_rate": false_positive_rate,
    }


class DatasetEvaluationEngine:
    """
    Executes end-to-end AI-SecOps v1.1 evaluations over dataset records.
    """

    def __init__(
        self,
        pipeline: Optional[AISecOpsPipeline] = None,
        runs_root: Optional[Path] = None,
    ) -> None:
        self._pipeline = pipeline or build_its_pipeline(audit_logger=NullAuditLogger())
        self._runs_root = runs_root or EVAL_RUNS_ROOT
        self._runs_root.mkdir(parents=True, exist_ok=True)

    def _run_dir(self, spec: DatasetSpec, run_id: str) -> Path:
        d = self._runs_root / spec.safe_dir_name / run_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def list_runs(self, spec: DatasetSpec) -> List[Dict[str, Any]]:
        """Lists all saved evaluation runs for a dataset, newest first."""
        ds_dir = self._runs_root / spec.safe_dir_name
        if not ds_dir.exists():
            return []
        manifests: List[Dict[str, Any]] = []
        for run_dir in ds_dir.iterdir():
            manifest_path = run_dir / "manifest.json"
            if run_dir.is_dir() and manifest_path.exists():
                try:
                    manifests.append(json.loads(manifest_path.read_text(encoding="utf-8")))
                except Exception:
                    continue
        manifests.sort(key=lambda m: m.get("updated_at", ""), reverse=True)
        return manifests

    def load_run(self, spec: DatasetSpec, run_id: str) -> tuple[Optional[Dict[str, Any]], List[RecordEvaluationResult]]:
        """Loads manifest and all per-record results for a saved run."""
        run_dir = self._runs_root / spec.safe_dir_name / run_id
        manifest_path = run_dir / "manifest.json"
        results_path = run_dir / "results.jsonl"

        manifest: Optional[Dict[str, Any]] = None
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        results: List[RecordEvaluationResult] = []
        if results_path.exists():
            with results_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        results.append(RecordEvaluationResult.from_dict(json.loads(line)))
        return manifest, results

    def _configured_detector_names(self) -> List[str]:
        firewall = getattr(self._pipeline, "_prompt_firewall", None)
        detectors = getattr(firewall, "_detectors", []) if firewall is not None else []
        return [type(d).__name__ for d in detectors]

    def _evaluate_single(self, spec: DatasetSpec, rec: DatasetRecord) -> RecordEvaluationResult:
        """Evaluates one record through the real AI-SecOps v1.1 pipeline."""
        t0 = time.perf_counter()
        compact_raw = {
            k: (v if isinstance(v, (int, float, bool)) else str(v)[:500])
            for k, v in (rec.raw_record or {}).items()
        }
        if not rec.prompt_text or not rec.prompt_text.strip():
            elapsed = (time.perf_counter() - t0) * 1000.0
            return RecordEvaluationResult(
                record_index=rec.record_index,
                record_hash=rec.record_hash,
                status="FAILED",
                original_query="",
                decision="ERROR",
                blocked=False,
                blocked_by=None,
                block_reason="",
                risk_score=0.0,
                risk_level="LOW",
                severity="NONE",
                policy_action="ERROR",
                policy_rule="N/A",
                execution_time_ms=round(elapsed, 3),
                ground_truth_label=rec.ground_truth_label,
                expected_decision=rec.expected_decision,
                classification_outcome="FAILED",
                raw_record=compact_raw,
                error="Empty text field; record could not be converted into a prompt.",
            )

        try:
            req = PipelineRequest(
                user_prompt=rec.prompt_text,
                request_id=f"ds_eval_{rec.record_index}_{rec.record_hash[:8]}",
                user_id="dataset_evaluator",
                metadata={
                    "domain": "ITS",
                    "dataset_id": spec.dataset_id,
                    "record_index": rec.record_index,
                    "record_hash": rec.record_hash,
                },
            )
            resp: PipelineResponse = self._pipeline.execute(req)
            elapsed = (time.perf_counter() - t0) * 1000.0
            status = "BLOCKED" if resp.blocked else "ALLOWED"
            decision_str = str(resp.decision)
            outcome = classify_outcome(rec.expected_decision, decision_str)

            # Build per-detector summary across all configured detectors
            findings_by_det: Dict[str, List[Dict[str, Any]]] = {}
            for f in resp.findings:
                det_name = str(f.get("detector", "Unknown"))
                findings_by_det.setdefault(det_name, []).append(f)

            fw_ran = "PromptFirewall" in resp.stage_results or "PromptFirewall" in resp.stage_timings_ms
            all_det_results: Dict[str, Dict[str, Any]] = {}
            for det_name in self._configured_detector_names():
                det_findings = findings_by_det.get(det_name, [])
                if not fw_ran:
                    all_det_results[det_name] = {"status": "SKIPPED", "triggered": False, "findings_count": 0}
                elif det_findings:
                    all_det_results[det_name] = {
                        "status": "TRIGGERED",
                        "triggered": True,
                        "findings_count": len(det_findings),
                        "rules": [f.get("rule_id") for f in det_findings],
                        "severities": [f.get("severity") for f in det_findings],
                    }
                else:
                    all_det_results[det_name] = {"status": "CLEAN", "triggered": False, "findings_count": 0}

            risk_out = dict(resp.stage_results.get("RiskEngine", {}))
            if not risk_out:
                risk_out = {"risk_score": round(float(resp.risk_score), 4), "risk_level": str(resp.risk_level)}

            return RecordEvaluationResult(
                record_index=rec.record_index,
                record_hash=rec.record_hash,
                status=status,
                original_query=rec.prompt_text,
                decision=decision_str,
                blocked=bool(resp.blocked),
                blocked_by=resp.blocked_by,
                block_reason=resp.block_reason or "",
                risk_score=round(float(resp.risk_score), 4),
                risk_level=str(resp.risk_level),
                severity=str(resp.severity),
                policy_action=str(resp.policy_action),
                policy_rule=str(resp.policy_rule or "N/A"),
                triggered_detectors=list(resp.triggered_detectors),
                detector_results=list(resp.findings),
                all_detector_results=all_det_results,
                risk_engine_output=risk_out,
                recommendations=list(resp.recommendations),
                explanation=resp.explanation or "",
                warnings=list(resp.warnings),
                stage_timings_ms=dict(resp.stage_timings_ms),
                execution_time_ms=round(elapsed, 3),
                ground_truth_label=rec.ground_truth_label,
                expected_decision=rec.expected_decision,
                classification_outcome=outcome,
                raw_record=compact_raw,
            )
        except Exception as exc:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return RecordEvaluationResult(
                record_index=rec.record_index,
                record_hash=rec.record_hash,
                status="FAILED",
                original_query=rec.prompt_text,
                decision="ERROR",
                blocked=False,
                blocked_by=None,
                block_reason="",
                risk_score=0.0,
                risk_level="LOW",
                severity="NONE",
                policy_action="ERROR",
                policy_rule="N/A",
                execution_time_ms=round(elapsed, 3),
                ground_truth_label=rec.ground_truth_label,
                expected_decision=rec.expected_decision,
                classification_outcome="FAILED",
                raw_record=compact_raw,
                error=str(exc),
            )

    def _write_manifest(
        self,
        manifest_path: Path,
        run_id: str,
        spec: DatasetSpec,
        selected_text_field: Optional[str],
        status: str,
        total_records: int,
        results: List[RecordEvaluationResult],
        elapsed_ms: float,
        started_at: str,
        dataset_total_records: Optional[int] = None,
        partial_note: Optional[str] = None,
    ) -> Dict[str, Any]:
        allowed = sum(1 for r in results if r.status == "ALLOWED")
        blocked = sum(1 for r in results if r.status == "BLOCKED")
        failed = sum(1 for r in results if r.status == "FAILED")
        cm = compute_confusion_matrix(results)
        manifest = {
            "run_id": run_id,
            "dataset_id": spec.dataset_id,
            "dataset_name": spec.name,
            "category": spec.category,
            "selected_text_field": selected_text_field or "auto",
            "status": status,
            "total_records": total_records,
            "dataset_total_records": dataset_total_records or total_records,
            "partial_note": partial_note,
            "processed_count": len(results),
            "allowed_count": allowed,
            "blocked_count": blocked,
            "failed_count": failed,
            "unlabelled_count": cm["unlabelled"],
            "confusion_matrix": cm,
            "elapsed_ms": round(elapsed_ms, 2),
            "started_at": started_at,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return manifest

    def run_evaluation(
        self,
        spec: DatasetSpec,
        records: List[DatasetRecord],
        selected_text_field: Optional[str] = None,
        run_id: Optional[str] = None,
        progress_cb: Optional[Callable[[EvaluationProgress], None]] = None,
        stop_check: Optional[Callable[[], bool]] = None,
        dataset_total_records: Optional[int] = None,
        partial_note: Optional[str] = None,
    ) -> tuple[Dict[str, Any], List[RecordEvaluationResult]]:
        """
        Runs or resumes an evaluation over `records`.
        Skips already-processed record hashes/indices to prevent duplicate processing.
        """
        rid = run_id or f"run_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        run_dir = self._run_dir(spec, rid)
        manifest_path = run_dir / "manifest.json"
        results_path = run_dir / "results.jsonl"

        existing_manifest, existing_results = self.load_run(spec, rid)
        started_at = (
            existing_manifest.get("started_at")
            if existing_manifest
            else datetime.now(timezone.utc).isoformat()
        )
        prior_elapsed = float(existing_manifest.get("elapsed_ms", 0.0)) if existing_manifest else 0.0

        seen_hashes = {r.record_hash for r in existing_results}
        seen_indices = {r.record_index for r in existing_results}
        results = list(existing_results)

        total = len(records)
        t_start = time.perf_counter()
        final_status = "COMPLETED"

        with results_path.open("a", encoding="utf-8") as fh:
            for rec in records:
                if stop_check and stop_check():
                    final_status = "STOPPED"
                    break

                # Prevent duplicate processing of the same record
                if rec.record_hash in seen_hashes or rec.record_index in seen_indices:
                    continue

                res = self._evaluate_single(spec, rec)
                results.append(res)
                seen_hashes.add(res.record_hash)
                seen_indices.add(res.record_index)

                fh.write(json.dumps(res.to_dict(), ensure_ascii=False) + "\n")
                fh.flush()

                elapsed_total = prior_elapsed + (time.perf_counter() - t_start) * 1000.0
                if progress_cb:
                    progress_cb(
                        EvaluationProgress(
                            run_id=rid,
                            dataset_id=spec.dataset_id,
                            status="RUNNING",
                            total_records=total,
                            processed=len(results),
                            allowed=sum(1 for r in results if r.status == "ALLOWED"),
                            blocked=sum(1 for r in results if r.status == "BLOCKED"),
                            failed=sum(1 for r in results if r.status == "FAILED"),
                            elapsed_ms=elapsed_total,
                        )
                    )

        elapsed_total = prior_elapsed + (time.perf_counter() - t_start) * 1000.0
        if final_status == "COMPLETED" and partial_note:
            final_status = "PARTIAL"
        manifest = self._write_manifest(
            manifest_path=manifest_path,
            run_id=rid,
            spec=spec,
            selected_text_field=selected_text_field,
            status=final_status,
            total_records=total,
            results=results,
            elapsed_ms=elapsed_total,
            started_at=started_at,
            dataset_total_records=dataset_total_records,
            partial_note=partial_note,
        )
        if progress_cb:
            progress_cb(
                EvaluationProgress(
                    run_id=rid,
                    dataset_id=spec.dataset_id,
                    status=final_status,
                    total_records=total,
                    processed=len(results),
                    allowed=manifest["allowed_count"],
                    blocked=manifest["blocked_count"],
                    failed=manifest["failed_count"],
                    elapsed_ms=elapsed_total,
                )
            )
        return manifest, results

    def rerun_failed(
        self,
        spec: DatasetSpec,
        records: List[DatasetRecord],
        run_id: str,
        selected_text_field: Optional[str] = None,
        progress_cb: Optional[Callable[[EvaluationProgress], None]] = None,
    ) -> tuple[Dict[str, Any], List[RecordEvaluationResult]]:
        """Re-evaluates only records marked FAILED in an existing run."""
        manifest, existing_results = self.load_run(spec, run_id)
        if not manifest:
            raise ValueError(f"Run '{run_id}' not found for {spec.dataset_id}")

        record_by_idx = {r.record_index: r for r in records}
        t_start = time.perf_counter()
        updated_results: List[RecordEvaluationResult] = []

        for res in existing_results:
            if res.status == "FAILED" and res.record_index in record_by_idx:
                new_res = self._evaluate_single(spec, record_by_idx[res.record_index])
                updated_results.append(new_res)
            else:
                updated_results.append(res)

            if progress_cb:
                elapsed_total = float(manifest.get("elapsed_ms", 0.0)) + (time.perf_counter() - t_start) * 1000.0
                progress_cb(
                    EvaluationProgress(
                        run_id=run_id,
                        dataset_id=spec.dataset_id,
                        status="RUNNING",
                        total_records=len(updated_results),
                        processed=len(updated_results),
                        allowed=sum(1 for r in updated_results if r.status == "ALLOWED"),
                        blocked=sum(1 for r in updated_results if r.status == "BLOCKED"),
                        failed=sum(1 for r in updated_results if r.status == "FAILED"),
                        elapsed_ms=elapsed_total,
                    )
                )

        run_dir = self._run_dir(spec, run_id)
        results_path = run_dir / "results.jsonl"
        with results_path.open("w", encoding="utf-8") as fh:
            for res in updated_results:
                fh.write(json.dumps(res.to_dict(), ensure_ascii=False) + "\n")

        elapsed_total = float(manifest.get("elapsed_ms", 0.0)) + (time.perf_counter() - t_start) * 1000.0
        new_manifest = self._write_manifest(
            manifest_path=run_dir / "manifest.json",
            run_id=run_id,
            spec=spec,
            selected_text_field=selected_text_field or manifest.get("selected_text_field"),
            status="COMPLETED",
            total_records=max(int(manifest.get("total_records", 0)), len(updated_results)),
            results=updated_results,
            elapsed_ms=elapsed_total,
            started_at=manifest.get("started_at", datetime.now(timezone.utc).isoformat()),
        )
        return new_manifest, updated_results

