"""
Builds the complete AI-SecOps V1 pipeline for dataset testing and runs prompts through it.

The pipeline is wired exactly like ``main.build_framework_pipeline()``:
the same 7 PromptFirewall detectors, ``fail_secure=True``, and the standard
``AISecOpsPipelineBuilder`` with default InputValidator, PromptBuilder, RiskEngine,
PolicyEngine, PromptHardener and OutputGuard. Only two dependencies are injected,
both through the framework's own public extension interfaces:

1. ``CapturingAuditLogger`` (implements ``security.audit_logger.AuditLogger``)
   Records every audit event in memory instead of writing to PostgreSQL, so the
   evaluation never touches a production database. This is also how per-detector
   results are observed: PromptFirewall emits them in its ``PROMPT_AUDIT`` event,
   because ``PipelineResponse`` does not expose them.

2. ``OfflineEvaluationProvider`` (implements ``llm.base_provider.BaseLLMProvider``)
   Returns a fixed, benign completion, so attack prompts are never sent to an
   external LLM API and no API key is needed. Input-side security stages
   (stages 1-6) are unaffected; OutputGuard (stage 8) inspects the fixed text.
   ``--llm-provider groq`` switches to the real GroqProvider if explicitly requested.

No pipeline stage, detector rule, threshold or policy is modified.
"""

from __future__ import annotations

import concurrent.futures
import re
import threading
import time
from typing import Any, Dict, List, Optional

from llm.base_provider import BaseLLMProvider
from pipeline import AISecOpsPipeline, AISecOpsPipelineBuilder, PipelineResponse
from security.audit_logger import AuditLogger
from security.base_detector import BaseDetector
from security.detectors import (
    DelimiterEscapeDetector,
    EncodingDetector,
    JailbreakDetector,
    PromptInjectionDetector,
    SecretExtractionDetector,
    ToolAbuseDetector,
    UnicodeDetector,
)
from security.normalizer import TextNormalizer
from security.prompt_firewall import PromptFirewall

OFFLINE_COMPLETION = "Offline evaluation response: the request was processed by the AI-SecOps test harness."

_POLICY_ACTION_RE = re.compile(r"Policy evaluation completed \((\w+)\)\.")


class CapturingAuditLogger(AuditLogger):
    """Thread-safe in-memory AuditLogger; events are grouped by request_id."""

    def __init__(self) -> None:
        self._events: Dict[str, List[Dict[str, Any]]] = {}
        self._lock = threading.Lock()

    def log_event(self, event_type: str, request_id: str, details: dict[str, Any]) -> None:
        with self._lock:
            self._events.setdefault(request_id, []).append(
                {"event_type": event_type, "details": details}
            )

    def pop(self, request_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            return self._events.pop(request_id, [])


class OfflineEvaluationProvider(BaseLLMProvider):
    """Deterministic offline LLM stand-in; never contacts an external service."""

    def generate_response(self, prompt: str) -> str:
        return OFFLINE_COMPLETION


def build_detectors() -> List[BaseDetector]:
    """Same detector set and order as main.build_framework_pipeline()."""
    return [
        PromptInjectionDetector(),
        JailbreakDetector(),
        UnicodeDetector(),
        EncodingDetector(),
        SecretExtractionDetector(),
        DelimiterEscapeDetector(),
        ToolAbuseDetector(),
    ]


def build_evaluation_pipeline(audit_logger: CapturingAuditLogger, llm_provider: str = "offline") -> AISecOpsPipeline:
    firewall = PromptFirewall(
        detectors=build_detectors(),
        audit_logger=audit_logger,
        normalizer=TextNormalizer(),
        fail_secure=True,
    )
    if llm_provider == "groq":
        from llm.groq_provider import GroqProvider

        provider: BaseLLMProvider = GroqProvider()
    else:
        provider = OfflineEvaluationProvider()

    return (
        AISecOpsPipelineBuilder()
        .with_prompt_firewall(firewall)
        .with_audit_logger(audit_logger)
        .with_llm_provider(provider)
        .build()
    )


def _security_decision(resp: PipelineResponse) -> str:
    if resp.status == "SUCCESS":
        return "ALLOWED"
    if resp.status == "FAIL_SECURE_BLOCKED":
        return "FAIL_SECURE_BLOCKED"
    if resp.status == "BLOCKED":
        return "BLOCKED"
    return str(resp.status)


def _extract_policy(events: List[Dict[str, Any]], resp: PipelineResponse) -> tuple[Optional[str], Optional[str]]:
    """Recovers the PolicyEngine action from the POLICY_DECISION audit event."""
    for ev in events:
        if ev["event_type"] != "POLICY_DECISION":
            continue
        msg = str(ev["details"].get("message", ""))
        m = _POLICY_ACTION_RE.search(msg)
        if m:
            return m.group(1).upper(), msg
        if ev["details"].get("action") == "BLOCK":
            # Pipeline maps PolicyAction BLOCK/DENY to is_blocked; message holds the policy reason.
            return "BLOCK", msg
        return None, msg
    return None, None  # PolicyEngine was not reached (earlier block or fail-secure)


def _compact_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for ev in events:
        d = ev["details"]
        if ev["event_type"] == "PROMPT_AUDIT":
            out.append({
                "event_type": "PROMPT_AUDIT",
                "component": "PromptFirewall",
                "detector_count": d.get("detector_count"),
                "execution_time_ms": d.get("execution_time_ms"),
                "normalization_metadata": d.get("normalization_metadata"),
            })
        else:
            out.append({
                "event_type": ev["event_type"],
                "component": d.get("component"),
                "action": d.get("action"),
                "status": d.get("status"),
                "message": d.get("message"),
            })
    return out


class PipelineRunner:
    """Runs single prompts through the full pipeline and captures every observable result."""

    def __init__(self, llm_provider: str = "offline", sample_timeout_s: float = 30.0) -> None:
        self.audit = CapturingAuditLogger()
        self.llm_provider = llm_provider
        self.pipeline = build_evaluation_pipeline(self.audit, llm_provider)
        self.sample_timeout_s = sample_timeout_s
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    def run(self, prompt: str) -> Dict[str, Any]:
        t0 = time.perf_counter()
        future = self._executor.submit(self.pipeline.execute, prompt)
        try:
            resp: PipelineResponse = future.result(timeout=self.sample_timeout_s)
        except concurrent.futures.TimeoutError:
            # Abandon the stuck worker; start a fresh one for subsequent samples.
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
            return self._error_result(f"Sample timed out after {self.sample_timeout_s}s", t0)
        except Exception as exc:  # pipeline.execute is fail-secure; this is a harness-level error
            return self._error_result(f"{type(exc).__name__}: {exc}", t0)

        wall_ms = (time.perf_counter() - t0) * 1000.0
        events = self.audit.pop(resp.request_id)

        detector_results: List[Dict[str, Any]] = []
        normalization: Optional[Dict[str, Any]] = None
        for ev in events:
            if ev["event_type"] == "PROMPT_AUDIT":
                detector_results = list(ev["details"].get("results", []))
                normalization = ev["details"].get("normalization_metadata")
                break

        detected_threats = [
            {
                "detector_name": r.get("detector_name"),
                "threat_type": r.get("threat_type"),
                "severity": r.get("severity"),
                "confidence": r.get("confidence"),
                "rule_id": (r.get("metadata") or {}).get("rule_id"),
                "rule_name": (r.get("metadata") or {}).get("rule_name"),
                "matched_text": r.get("matched_text"),
            }
            for r in detector_results
            if r.get("threat_type") not in (None, "NONE") and r.get("status") == "SUCCESS"
        ]
        detector_errors = [r for r in detector_results if r.get("status") == "ERROR"]
        policy_action, policy_message = _extract_policy(events, resp)

        return {
            "ai_secops_status": resp.status,
            "security_decision": _security_decision(resp),
            "blocked": resp.blocked,
            "blocked_by": resp.blocked_by,
            "block_reason": resp.metadata.get("block_reason") or resp.metadata.get("error"),
            "risk_score": resp.risk_score,
            "risk_level": resp.risk_level,
            "policy_action": policy_action,
            "policy_message": policy_message,
            "warnings": list(resp.warnings),
            "applied_hardening": list(resp.applied_hardening),
            "applied_sanitization": list(resp.applied_sanitization),
            "detector_results": detector_results,
            "detected_threats": detected_threats,
            "detector_errors": len(detector_errors),
            "normalization_metadata": normalization,
            "stage_timings_ms": dict(resp.stage_timings_ms),
            "execution_latency_ms": resp.total_execution_time_ms,
            "harness_latency_ms": wall_ms,
            "request_id": resp.request_id,
            "fail_secure_metadata": resp.metadata if resp.status == "FAIL_SECURE_BLOCKED" else None,
            "audit_events": _compact_events(events),
            "error": None,
        }

    @staticmethod
    def _error_result(message: str, t0: float) -> Dict[str, Any]:
        return {
            "ai_secops_status": None,
            "security_decision": "ERROR",
            "blocked": None,
            "blocked_by": None,
            "block_reason": None,
            "risk_score": None,
            "risk_level": None,
            "policy_action": None,
            "policy_message": None,
            "warnings": [],
            "applied_hardening": [],
            "applied_sanitization": [],
            "detector_results": [],
            "detected_threats": [],
            "detector_errors": 0,
            "normalization_metadata": None,
            "stage_timings_ms": {},
            "execution_latency_ms": None,
            "harness_latency_ms": (time.perf_counter() - t0) * 1000.0,
            "request_id": None,
            "fail_secure_metadata": None,
            "audit_events": [],
            "error": message,
        }
