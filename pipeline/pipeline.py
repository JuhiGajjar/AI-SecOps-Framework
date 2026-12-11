"""
AISecOpsPipeline — LLM Security Decision Engine (AI-SecOps Framework v1.1).

Analyzes an incoming prompt and returns an ``ALLOW`` / ``BLOCK`` decision
through four stages, in a strict fail-secure sequence:

    Input Validator → Prompt Firewall → Risk Engine → Policy Engine → ALLOW / BLOCK

1. Input Validator  — rejects malformed requests (empty, oversized, bad encoding).
2. Prompt Firewall  — seven detectors (prompt injection, jailbreak, unicode,
                      encoding, secret extraction, delimiter escape, tool abuse).
3. Risk Engine      — aggregates findings into a composite risk score/level.
4. Policy Engine    — applies security policy; a BLOCK/DENY action blocks.

The engine never calls a language model and needs no LLM API key. Prompt
building, prompt hardening, LLM generation and output guarding were removed
from the runtime in v1.1 (the code is archived under ``legacy/``).
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, Optional, Union

from input_validator.input_validator import InputValidator
from pipeline.config import PipelineConfig
from pipeline.context import PipelineContext
from pipeline.exceptions import (
    FailSecurePipelineError,
    PipelineConfigurationError,
    PipelineError,
)
from pipeline.findings import (
    AUDIT_SEVERITY,
    build_explanation,
    detector_errors,
    extract_findings,
    is_triggered,
    max_severity,
    recommendations_for,
    validation_findings,
)
from pipeline.logger import PipelineLogger
from pipeline.request import PipelineRequest
from pipeline.response import PipelineResponse, PipelineStatus, SecurityDecision
from policy_engine.actions import PolicyAction
from policy_engine.context import RiskContext
from policy_engine.engine import PolicyEngine
from risk_engine.engine import RiskEngine
from risk_engine.enums import RecommendedAction, RiskLevel
from risk_engine.exceptions import InvalidRiskInputError
from risk_engine.models import RiskAssessment
from risk_engine.policy_mapper import PolicyMapper
from risk_engine.scoring.adaptive import AdaptiveScorer
from risk_engine.scoring.composite import CompositeScorer
from risk_engine.scoring.threshold import ThresholdScorer
from risk_engine.scoring.weighted import WeightedScorer
from security.audit_logger import AuditLogger
from security.normalizer import TextNormalizer
from security.prompt_firewall import PromptFirewall

#: Ordered stage names of the decision engine (also used by the dashboard).
PIPELINE_STAGES = ("InputValidator", "PromptFirewall", "RiskEngine", "PolicyEngine")

StageCallback = Callable[[str, str, Dict[str, Any]], None]


class NullAuditLogger(AuditLogger):
    """Fallback silent AuditLogger used when no audit sink is injected."""

    def log_event(
        self, event_type: str, request_id: str, details: dict[str, Any]
    ) -> None:
        pass


class AISecOpsPipeline:
    """
    Orchestrator of the LLM Security Decision Engine.

    Implements zero-business-logic orchestration over the security facades and
    returns a :class:`PipelineResponse` carrying the ALLOW/BLOCK decision.
    """

    def __init__(
        self,
        config: Optional[PipelineConfig] = None,
        input_validator: Optional[InputValidator] = None,
        prompt_firewall: Optional[PromptFirewall] = None,
        risk_engine: Optional[RiskEngine] = None,
        policy_engine: Optional[PolicyEngine] = None,
        logger: Optional[PipelineLogger] = None,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        """Initializes pipeline with injected or default component facades."""
        self._config = config or PipelineConfig()
        self._logger = logger or PipelineLogger()
        self._audit_logger = audit_logger or NullAuditLogger()

        if input_validator is not None:
            self._input_validator = input_validator
        else:
            from input_validator.validators import (
                EmptyValidator,
                EncodingValidator,
                LengthValidator,
            )
            self._input_validator = InputValidator(
                config=self._config.input_validator_config,
                validators=[
                    EmptyValidator(self._config.input_validator_config),
                    LengthValidator(self._config.input_validator_config.length),
                    EncodingValidator(self._config.input_validator_config),
                ],
            )

        if prompt_firewall is not None:
            self._prompt_firewall = prompt_firewall
        else:
            from security.detectors import (
                DelimiterEscapeDetector,
                EncodingDetector,
                JailbreakDetector,
                PromptInjectionDetector,
                SecretExtractionDetector,
                ToolAbuseDetector,
                UnicodeDetector,
            )
            self._prompt_firewall = PromptFirewall(
                detectors=[
                    PromptInjectionDetector(),
                    JailbreakDetector(),
                    UnicodeDetector(),
                    EncodingDetector(),
                    SecretExtractionDetector(),
                    DelimiterEscapeDetector(),
                    ToolAbuseDetector(),
                ],
                audit_logger=self._audit_logger,
                normalizer=TextNormalizer(),
                fail_secure=self._config.fail_secure_default,
            )

        if risk_engine is not None:
            self._risk_engine = risk_engine
        else:
            w_scorer = WeightedScorer(config=self._config.risk_engine_config)
            t_scorer = ThresholdScorer(config=self._config.risk_engine_config)
            a_scorer = AdaptiveScorer(config=self._config.risk_engine_config)
            scorer = CompositeScorer(
                weighted_scorer=w_scorer,
                threshold_scorer=t_scorer,
                adaptive_scorer=a_scorer,
                config=self._config.risk_engine_config,
            )
            policy_mapper = PolicyMapper(config=self._config.risk_engine_config)
            self._risk_engine = RiskEngine(
                config=self._config.risk_engine_config,
                scorer=scorer,
                policy_mapper=policy_mapper,
            )
        self._policy_engine = policy_engine or PolicyEngine(
            config=self._config.policy_engine_config
        )

    @property
    def config(self) -> PipelineConfig:
        """Exposes read-only pipeline configuration."""
        return self._config

    @property
    def stages(self) -> tuple[str, ...]:
        """Ordered stage names executed by this pipeline."""
        return PIPELINE_STAGES

    def _notify_stage(
        self,
        callback: Optional[StageCallback],
        stage: str,
        status: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Safely invokes progress notification callback for UI observability."""
        if callback:
            try:
                callback(stage, status, details or {})
            except Exception as exc:
                self._logger.warning(
                    f"Stage notification callback failed for stage '{stage}': {exc}"
                )

    def _run_stage(
        self,
        context: PipelineContext,
        stage: str,
        handler: Callable[[PipelineContext], None],
        callback: Optional[StageCallback],
    ) -> bool:
        """Runs one stage with notifications. Returns True when the stage blocked."""
        self._notify_stage(callback, stage, "PROCESSING")
        handler(context)
        details: Dict[str, Any] = {"elapsed_ms": context.stage_timings_ms.get(stage, 0.0)}
        details.update(context.stage_results.get(stage, {}))
        if context.is_blocked:
            details["reason"] = context.block_reason
            self._notify_stage(callback, stage, "BLOCKED", details)
            return True
        self._notify_stage(callback, stage, "COMPLETED", details)
        return False

    def execute(
        self,
        request: Union[PipelineRequest, str],
        stage_callback: Optional[StageCallback] = None,
    ) -> PipelineResponse:
        """
        Analyzes a prompt and returns the security decision.

        Args:
            request: PipelineRequest object or prompt string.
            stage_callback: Optional status observer callback (stage_name, status, details).

        Returns:
            PipelineResponse with ``decision`` set to ``ALLOW`` or ``BLOCK``.
        """
        if isinstance(request, str):
            pipeline_req = PipelineRequest(user_prompt=request)
        elif isinstance(request, PipelineRequest):
            pipeline_req = request
        else:
            raise PipelineConfigurationError(
                f"Invalid request type: expected PipelineRequest or str, got {type(request)}"
            )

        context = PipelineContext(
            request=pipeline_req, request_id=pipeline_req.request_id
        )
        try:
            self._record_audit(
                "PIPELINE_EVENT",
                context.request_id,
                {
                    "component": "AISecOpsPipeline",
                    "message": "Security analysis started.",
                    "action": "EXECUTE",
                    "status": "SUCCESS",
                    "user_id": context.request.user_id,
                },
            )

            stages = (
                ("InputValidator", self._execute_input_validation),
                ("PromptFirewall", self._execute_prompt_firewall),
                ("RiskEngine", self._execute_risk_engine),
                ("PolicyEngine", self._execute_policy_engine),
            )
            for stage_name, handler in stages:
                if self._run_stage(context, stage_name, handler, stage_callback):
                    return self._build_response(context)

            return self._build_response(context)

        except PipelineError as pe:
            self._logger.error(
                f"Pipeline exception: {pe.message}",
                request_id=context.request_id,
                exc_info=True,
            )
            return self._handle_fail_secure(context, pe, stage=pe.stage or "Pipeline")
        except Exception as exc:
            self._logger.error(
                f"Unhandled unexpected failure: {exc}",
                request_id=context.request_id,
                exc_info=True,
            )
            return self._handle_fail_secure(context, exc, stage="UncaughtBoundary")

    def _record_audit(
        self, event_type: str, request_id: str, details: Dict[str, Any]
    ) -> None:
        """Safely dispatches audit event to configured audit_logger."""
        if not getattr(self._config, "enable_audit_logging", True):
            return
        try:
            self._audit_logger.log_event(event_type, request_id, details)
        except Exception as exc:
            self._logger.error(
                f"Audit logging failure for event '{event_type}': {exc}",
                request_id=request_id,
            )
            if (
                getattr(self._config, "fail_secure_on_db_error", False)
                and event_type != "FAIL_SECURE"
            ):
                raise FailSecurePipelineError(
                    f"Audit logging failed: {exc}", original_exception=exc, stage="AuditLogging"
                ) from exc

    # =========================================================================
    # Internal Stage Handlers
    # =========================================================================

    def _execute_input_validation(self, context: PipelineContext) -> None:
        stage = "InputValidator"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            val_resp = self._input_validator.validate(
                prompt=context.request.user_prompt,
                context={"request_id": context.request_id},
            )
            context.validation_response = val_resp
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )

            if not val_resp.is_valid:
                context.is_blocked = True
                context.blocked_by = stage
                err_msgs = [r.error_message for r in val_resp.results if not r.is_valid and r.error_message]
                context.block_reason = "; ".join(err_msgs) or "Input validation checks failed."
                self._logger.log_stage_block(stage, context.request_id, context.block_reason)

            results = list(getattr(val_resp, "results", []) or [])
            context.stage_results[stage] = {
                "status": "BLOCKED" if context.is_blocked else "PASSED",
                "checks_run": len(results),
                "failed_checks": [r.validator_name for r in results if not r.is_valid],
            }

            self._record_audit(
                "INPUT_VALIDATION",
                context.request_id,
                {
                    "component": stage,
                    "message": context.block_reason or "Input validation passed.",
                    "action": "BLOCK" if context.is_blocked else "ALLOW",
                    "status": "BLOCKED" if context.is_blocked else "SUCCESS",
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"InputValidator failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    def _execute_prompt_firewall(self, context: PipelineContext) -> None:
        stage = "PromptFirewall"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            firewall_resp = self._prompt_firewall.inspect_prompt(
                prompt=context.request.user_prompt,
                context={"request_id": context.request_id},
            )
            context.firewall_response = firewall_resp
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )

            results = list(getattr(firewall_resp, "results", []) or [])
            triggered = [r for r in results if is_triggered(r)]
            errored = detector_errors(firewall_resp)
            for name in errored:
                context.add_warning(f"Detector {name} reported an execution error.")
            fired = sorted({r.detector_name for r in triggered})
            context.stage_results[stage] = {
                "status": "THREATS_DETECTED" if triggered else "CLEAN",
                "detectors_run": len(results),
                "detectors_triggered": fired,
                "detector_errors": errored,
                "findings": len(triggered),
            }
            # The firewall reports evidence only; blocking is the Policy Engine's job.
            self._record_audit(
                "PROMPT_FIREWALL",
                context.request_id,
                {
                    "component": stage,
                    "message": (
                        f"{len(triggered)} finding(s) from: {', '.join(fired)}"
                        if triggered
                        else "Prompt firewall found no threats."
                    ),
                    "action": "WARN" if triggered else "ALLOW",
                    "status": "SUCCESS",
                    "severity": AUDIT_SEVERITY[max_severity(extract_findings(firewall_resp))],
                    "detector_severity": max_severity(extract_findings(firewall_resp)),
                    "detectors_triggered": fired,
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"PromptFirewall failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    def _execute_risk_engine(self, context: PipelineContext) -> None:
        stage = "RiskEngine"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            sources = []
            if context.validation_response:
                val_threats = [r for r in context.validation_response.results if not r.is_valid]
                if val_threats:
                    sources.append(val_threats)

            if context.firewall_response:
                fw_threats = [
                    r for r in context.firewall_response.results
                    if getattr(r.threat_type, "value", str(r.threat_type)).upper() not in ("NONE", "CLEAN")
                    or getattr(r.severity, "value", str(r.severity)).upper() not in ("INFORMATIONAL", "INFO")
                ]
                if fw_threats:
                    sources.append(fw_threats)

            if not sources:
                risk_assessment = RiskAssessment(
                    assessment_id=f"ast_{context.request_id}",
                    composite_score=0.0,
                    confidence_score=1.0,
                    risk_level=RiskLevel.LOW,
                    recommended_action=RecommendedAction.ALLOW,
                    evidence=(),
                    scores=(),
                )
            else:
                try:
                    risk_assessment = self._risk_engine.evaluate(*sources)
                except InvalidRiskInputError:
                    risk_assessment = RiskAssessment(
                        assessment_id=f"ast_{context.request_id}",
                        composite_score=0.0,
                        confidence_score=1.0,
                        risk_level=RiskLevel.LOW,
                        recommended_action=RecommendedAction.ALLOW,
                        evidence=(),
                        scores=(),
                    )

            context.risk_assessment = risk_assessment
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            context.stage_results[stage] = {
                "status": "SCORED",
                "risk_score": round(float(getattr(risk_assessment, "composite_score", 0.0)), 4),
                "risk_level": _enum_str(getattr(risk_assessment, "risk_level", "LOW")),
                "recommended_action": _enum_str(
                    getattr(risk_assessment, "recommended_action", "ALLOW")
                ),
                "evidence_sources": len(sources),
            }
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )
            self._record_audit(
                "RISK_ASSESSMENT",
                context.request_id,
                {
                    "component": stage,
                    "message": f"Risk assessment completed. Score: {getattr(risk_assessment, 'composite_score', 0.0)}",
                    "action": "ALLOW",
                    "status": "SUCCESS",
                    "composite_score": getattr(risk_assessment, "composite_score", 0.0),
                    "risk_level": str(getattr(risk_assessment, "risk_level", "LOW")),
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"RiskEngine failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    def _execute_policy_engine(self, context: PipelineContext) -> None:
        stage = "PolicyEngine"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            risk_ctx = RiskContext.from_risk_response(
                request_id=context.request_id,
                original_prompt=context.request.user_prompt,
                risk_response=context.risk_assessment,
                metadata={"user_id": context.request.user_id},
            )
            context.risk_context = risk_ctx

            policy_decision = self._policy_engine.evaluate(risk_ctx)
            context.policy_decision = policy_decision
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )

            action_val = getattr(policy_decision, "action", PolicyAction.ALLOW)
            action_str = (
                action_val.value if hasattr(action_val, "value") else str(action_val)
            ).upper()

            sanitize_blocks = action_str == "SANITIZE" and self._config.block_on_sanitize
            if action_str in ("DENY", "BLOCK") or sanitize_blocks:
                context.is_blocked = True
                context.blocked_by = stage
                context.block_reason = (
                    getattr(policy_decision, "reason", None)
                    or f"Request blocked by PolicyEngine decision: {action_str}"
                )
                if sanitize_blocks:
                    context.block_reason += (
                        " [Policy action SANITIZE: v1.1 has no prompt-sanitization stage, "
                        "so the request is blocked (fail closed).]"
                    )
                self._logger.log_stage_block(stage, context.request_id, context.block_reason)
            elif action_str in ("WARN", "SANITIZE"):
                # Advisory only (WARN, or SANITIZE with block_on_sanitize=False).
                context.add_warning(
                    f"PolicyEngine {action_str}: "
                    f"{getattr(policy_decision, 'reason', 'Policy advisory triggered.')}"
                )

            context.stage_results[stage] = {
                "status": "BLOCKED" if context.is_blocked else "ALLOWED",
                "action": action_str,
                "rule_triggered": str(getattr(policy_decision, "rule_triggered", "") or ""),
                "reason": str(getattr(policy_decision, "reason", "") or ""),
            }

            self._record_audit(
                "POLICY_DECISION",
                context.request_id,
                {
                    "component": stage,
                    "message": context.block_reason or f"Policy evaluation completed ({action_str}).",
                    "action": "BLOCK" if context.is_blocked else "ALLOW",
                    "status": "BLOCKED" if context.is_blocked else "SUCCESS",
                    "policy_action": action_str,
                    "rule_triggered": context.stage_results[stage]["rule_triggered"],
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"PolicyEngine failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    # =========================================================================
    # Response Builders
    # =========================================================================

    def _build_response(self, context: PipelineContext) -> PipelineResponse:
        """Assembles the ALLOW/BLOCK response from the completed (or halted) stages."""
        total_time = context.total_elapsed_ms()
        risk_score = 0.0
        risk_level = "LOW"
        if context.risk_assessment is not None:
            risk_score = float(getattr(context.risk_assessment, "composite_score", 0.0))
            risk_level = _enum_str(getattr(context.risk_assessment, "risk_level", "LOW"))

        findings = validation_findings(context.validation_response) + extract_findings(
            context.firewall_response
        )
        policy = context.stage_results.get("PolicyEngine", {})
        policy_action = policy.get("action", "BLOCK" if context.is_blocked else "ALLOW")
        decision = SecurityDecision.BLOCK if context.is_blocked else SecurityDecision.ALLOW
        explanation = build_explanation(
            decision=decision.value,
            findings=findings,
            risk_score=risk_score,
            risk_level=risk_level,
            policy_action=policy_action,
            policy_reason=policy.get("reason", ""),
            blocked_by=context.blocked_by,
            block_reason=context.block_reason,
        )
        for stage in PIPELINE_STAGES:
            context.stage_results.setdefault(stage, {"status": "SKIPPED"})

        if context.is_blocked:
            self._logger.warning(
                f"Prompt BLOCKED by {context.blocked_by}: {context.block_reason}",
                request_id=context.request_id,
            )
        else:
            self._logger.info(
                f"Prompt ALLOWED in {total_time:.2f} ms.", request_id=context.request_id
            )

        self._record_audit(
            "PIPELINE_EVENT",
            context.request_id,
            {
                "component": "AISecOpsPipeline",
                "message": f"Decision {decision.value}: {explanation}"[:1000],
                "action": decision.value,
                "status": "BLOCKED" if context.is_blocked else "SUCCESS",
                "severity": AUDIT_SEVERITY[max_severity(findings)],
                "detector_severity": max_severity(findings),
                "decision": decision.value,
                "blocked_by": context.blocked_by,
                "block_reason": context.block_reason,
                "risk_score": risk_score,
                "detectors_triggered": sorted({f["detector"] for f in findings}),
                "total_execution_time_ms": total_time,
                # Compact scan record so the dashboard can show previous scan results.
                "scan_result": {
                    "prompt_preview": context.request.user_prompt[:200],
                    "risk_level": risk_level,
                    "policy_action": policy_action,
                    "policy_rule": policy.get("rule_triggered", ""),
                    "findings": [
                        {k: f[k] for k in ("detector", "threat_type", "severity", "rule_id",
                                           "rule_name", "matched_text", "owasp")}
                        for f in findings
                    ],
                    "explanation": explanation,
                    "stage_timings_ms": dict(context.stage_timings_ms),
                },
            },
        )

        return PipelineResponse(
            request_id=context.request_id,
            decision=decision,
            status=PipelineStatus.BLOCKED if context.is_blocked else PipelineStatus.SUCCESS,
            success=not context.is_blocked,
            blocked=context.is_blocked,
            blocked_by=context.blocked_by,
            block_reason=context.block_reason,
            risk_score=risk_score,
            risk_level=risk_level,
            severity=max_severity(findings),
            policy_action=policy_action,
            policy_rule=policy.get("rule_triggered", ""),
            findings=findings,
            recommendations=recommendations_for(findings),
            explanation=explanation,
            warnings=list(context.warnings),
            total_execution_time_ms=total_time,
            stage_timings_ms=dict(context.stage_timings_ms),
            stage_results={k: dict(v) for k, v in context.stage_results.items()},
            metadata={"early_exit": context.blocked_by == "InputValidator"},
        )

    def _handle_fail_secure(
        self,
        context: PipelineContext,
        error: Exception,
        stage: str = "Unknown",
    ) -> PipelineResponse:
        """Fail-secure boundary: any internal failure results in a BLOCK decision."""
        total_time = context.total_elapsed_ms()
        context.fail_secure_triggered = True
        self._logger.error(
            f"Fail-Secure boundary invoked at stage '{stage}'. Execution halted safely.",
            request_id=context.request_id,
        )

        self._record_audit(
            "FAIL_SECURE",
            context.request_id,
            {
                "component": stage,
                "message": f"Fail-secure boundary invoked at stage '{stage}': {error}",
                "action": "FAIL_SECURE",
                "status": "FAIL_SECURE",
                "severity": "CRITICAL",
                "failed_stage": stage,
                "error": str(error),
            },
        )

        failed_stage = getattr(error, "stage", None) or stage
        stage_results = {k: dict(v) for k, v in context.stage_results.items()}
        if failed_stage in PIPELINE_STAGES:
            stage_results[failed_stage] = {"status": "ERROR", "error": str(error)}
        for name in PIPELINE_STAGES:
            stage_results.setdefault(name, {"status": "SKIPPED"})
        reason = (
            "Request blocked due to a framework security constraint or internal "
            f"component failure at stage '{stage}'."
        )
        return PipelineResponse(
            request_id=context.request_id,
            decision=SecurityDecision.BLOCK,
            status=PipelineStatus.FAIL_SECURE_BLOCKED,
            success=False,
            blocked=True,
            blocked_by=stage,
            block_reason=reason,
            risk_score=1.0,
            risk_level="CRITICAL",
            severity="CRITICAL",
            policy_action="BLOCK",
            policy_rule="FAIL_SECURE",
            findings=extract_findings(context.firewall_response),
            recommendations=[
                "Investigate the failing component; the engine fails closed (BLOCK) "
                "whenever a security stage cannot complete."
            ],
            explanation=f"Prompt blocked by the fail-secure boundary. {reason}",
            warnings=list(context.warnings),
            total_execution_time_ms=total_time,
            stage_timings_ms=dict(context.stage_timings_ms),
            stage_results=stage_results,
            metadata={"fail_secure": True, "failed_stage": stage, "error": str(error)},
        )


def _enum_str(value: Any) -> str:
    """Upper-case string form of an enum or plain value."""
    return str(getattr(value, "value", value)).upper()
