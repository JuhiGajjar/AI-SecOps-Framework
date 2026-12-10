"""
PipelineResponse DTO, PipelineStatus and SecurityDecision enums for the
AI-SecOps LLM Security Decision Engine (v1.1).

The engine no longer calls an LLM: its product is a security *decision*
(ALLOW / BLOCK) plus the evidence that produced it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class PipelineStatus(str, Enum):
    """Execution status enum for AISecOpsPipeline."""

    SUCCESS = "SUCCESS"
    BLOCKED = "BLOCKED"
    FAIL_SECURE_BLOCKED = "FAIL_SECURE_BLOCKED"
    ERROR = "ERROR"


class SecurityDecision(str, Enum):
    """Final binary security verdict returned by the decision engine."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


@dataclass(slots=True, frozen=True)
class PipelineResponse:
    """
    Final composite response object returned by AISecOpsPipeline.execute().

    Attributes:
        request_id: Correlation identifier matching the request.
        decision: Final security verdict (``ALLOW`` or ``BLOCK``).
        status: Execution status (PipelineStatus).
        success: True if the pipeline completed and the prompt was allowed.
        blocked: True if the prompt was blocked by a stage or by fail-secure.
        blocked_by: Name of the stage that produced the block (if blocked).
        block_reason: Human-readable reason for the block (if blocked).
        risk_score: Normalized composite risk score (0.0 to 1.0) from the Risk Engine.
        risk_level: Risk level from the Risk Engine ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL').
        severity: Highest detector severity observed ('NONE' when nothing triggered).
        policy_action: Raw Policy Engine action (ALLOW / WARN / SANITIZE / BLOCK).
        policy_rule: Policy rule that produced the action.
        findings: Triggered detector findings (detector, threat type, rule, evidence, OWASP ref).
        recommendations: De-duplicated remediation recommendations for the findings.
        explanation: One-paragraph explanation of why the decision was made.
        warnings: Non-fatal advisories (e.g. policy WARN / SANITIZE on an allowed prompt).
        total_execution_time_ms: Total end-to-end wall-clock time in milliseconds.
        stage_timings_ms: Execution duration breakdown by pipeline stage.
        stage_results: Per-stage summary (status, key outputs) for observability.
        metadata: Auxiliary execution telemetry.
        timestamp: Timezone-aware UTC completion timestamp.
    """

    request_id: str
    decision: SecurityDecision | str = SecurityDecision.ALLOW
    status: PipelineStatus | str = PipelineStatus.SUCCESS
    success: bool = True
    blocked: bool = False
    blocked_by: Optional[str] = None
    block_reason: str = ""
    risk_score: float = 0.0
    risk_level: str = "LOW"
    severity: str = "NONE"
    policy_action: str = "ALLOW"
    policy_rule: str = ""
    findings: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    explanation: str = ""
    warnings: List[str] = field(default_factory=list)
    total_execution_time_ms: float = 0.0
    stage_timings_ms: Dict[str, float] = field(default_factory=dict)
    stage_results: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Normalizes enum fields to plain strings and keeps decision/blocked consistent."""
        status_val = self.status.value if isinstance(self.status, Enum) else str(self.status)
        object.__setattr__(self, "status", status_val)
        decision_val = (
            self.decision.value if isinstance(self.decision, Enum) else str(self.decision).upper()
        )
        if decision_val not in (SecurityDecision.ALLOW.value, SecurityDecision.BLOCK.value):
            raise ValueError(f"decision must be ALLOW or BLOCK, got {decision_val!r}")
        object.__setattr__(self, "decision", decision_val)

    @property
    def is_allowed(self) -> bool:
        """True when the final decision is ALLOW."""
        return self.decision == SecurityDecision.ALLOW.value

    @property
    def triggered_detectors(self) -> List[str]:
        """Names of detectors that produced at least one finding (order preserved)."""
        seen: List[str] = []
        for f in self.findings:
            name = f.get("detector")
            if name and name not in seen:
                seen.append(name)
        return seen

    def to_dict(self) -> Dict[str, Any]:
        """Serializes response to a JSON-compatible dictionary."""
        return {
            "request_id": self.request_id,
            "decision": self.decision,
            "status": self.status,
            "success": self.success,
            "blocked": self.blocked,
            "blocked_by": self.blocked_by,
            "block_reason": self.block_reason,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "severity": self.severity,
            "policy_action": self.policy_action,
            "policy_rule": self.policy_rule,
            "triggered_detectors": self.triggered_detectors,
            "findings": [dict(f) for f in self.findings],
            "recommendations": list(self.recommendations),
            "explanation": self.explanation,
            "warnings": list(self.warnings),
            "total_execution_time_ms": self.total_execution_time_ms,
            "stage_timings_ms": dict(self.stage_timings_ms),
            "stage_results": {k: dict(v) for k, v in self.stage_results.items()},
            "metadata": dict(self.metadata),
            "timestamp": self.timestamp.isoformat(),
        }
