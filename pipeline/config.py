"""
PipelineConfig container aggregating global pipeline settings and module-specific configurations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict

from input_validator.config import InputValidatorConfig
from policy_engine.config import PolicyEngineConfig
from risk_engine.config import RiskEngineConfig


@dataclass(slots=True)
class PipelineConfig:
    """
    Central configuration container for AISecOpsPipeline.

    Attributes:
        fail_secure_default: Default fail-secure strategy if unhandled error occurs.
        strict_policy_enforcement: If True, DENY policies abort downstream execution.
        enable_audit_logging: Persist per-stage audit events via the injected AuditLogger.
        fail_secure_on_db_error: Treat audit persistence failures as fail-secure BLOCKs.
        block_on_sanitize: Map a Policy Engine SANITIZE action to BLOCK (default) because
            the decision engine has no sanitization stage; False = ALLOW with a warning.
        input_validator_config: Configuration for InputValidator module.
        risk_engine_config: Configuration for RiskEngine module.
        policy_engine_config: Configuration for PolicyEngine module.
        custom_settings: Dictionary for auxiliary pipeline settings.
    """

    fail_secure_default: bool = True
    strict_policy_enforcement: bool = True
    enable_audit_logging: bool = True
    fail_secure_on_db_error: bool = False
    # v1.1 has no prompt-rewriting stage (the Prompt Hardener was removed), so a
    # SANITIZE policy action cannot be honoured; True = fail closed and BLOCK.
    block_on_sanitize: bool = True

    input_validator_config: InputValidatorConfig = field(
        default_factory=InputValidatorConfig
    )
    risk_engine_config: RiskEngineConfig = field(default_factory=RiskEngineConfig)
    policy_engine_config: PolicyEngineConfig = field(
        default_factory=PolicyEngineConfig
    )

    custom_settings: Dict[str, Any] = field(default_factory=dict)
