"""
AISecOpsPipelineBuilder for fluent dependency injection of the four decision-engine
stages (InputValidator, PromptFirewall, RiskEngine, PolicyEngine) plus logging sinks.
"""

from __future__ import annotations

from typing import Optional

from input_validator.input_validator import InputValidator
from pipeline.config import PipelineConfig
from pipeline.logger import PipelineLogger
from pipeline.pipeline import AISecOpsPipeline
from policy_engine.engine import PolicyEngine
from risk_engine.engine import RiskEngine
from security.audit_logger import AuditLogger
from security.prompt_firewall import PromptFirewall


class AISecOpsPipelineBuilder:
    """
    Fluent builder class for instantiating AISecOpsPipeline instances.
    """

    def __init__(self) -> None:
        self._config: Optional[PipelineConfig] = None
        self._input_validator: Optional[InputValidator] = None
        self._prompt_firewall: Optional[PromptFirewall] = None
        self._risk_engine: Optional[RiskEngine] = None
        self._policy_engine: Optional[PolicyEngine] = None
        self._logger: Optional[PipelineLogger] = None
        self._audit_logger: Optional[AuditLogger] = None

    def with_config(self, config: PipelineConfig) -> AISecOpsPipelineBuilder:
        """Sets custom PipelineConfig."""
        self._config = config
        return self

    def with_input_validator(
        self, input_validator: InputValidator
    ) -> AISecOpsPipelineBuilder:
        """Injects custom InputValidator instance."""
        self._input_validator = input_validator
        return self

    def with_prompt_firewall(
        self, prompt_firewall: PromptFirewall
    ) -> AISecOpsPipelineBuilder:
        """Injects custom PromptFirewall instance."""
        self._prompt_firewall = prompt_firewall
        return self

    def with_risk_engine(self, risk_engine: RiskEngine) -> AISecOpsPipelineBuilder:
        """Injects custom RiskEngine instance."""
        self._risk_engine = risk_engine
        return self

    def with_policy_engine(self, policy_engine: PolicyEngine) -> AISecOpsPipelineBuilder:
        """Injects custom PolicyEngine instance."""
        self._policy_engine = policy_engine
        return self

    def with_logger(self, logger: PipelineLogger) -> AISecOpsPipelineBuilder:
        """Injects custom PipelineLogger instance."""
        self._logger = logger
        return self

    def with_audit_logger(self, audit_logger: AuditLogger) -> AISecOpsPipelineBuilder:
        """Injects custom AuditLogger instance."""
        self._audit_logger = audit_logger
        return self

    def build(self) -> AISecOpsPipeline:
        """Constructs and returns configured AISecOpsPipeline instance."""
        return AISecOpsPipeline(
            config=self._config,
            input_validator=self._input_validator,
            prompt_firewall=self._prompt_firewall,
            risk_engine=self._risk_engine,
            policy_engine=self._policy_engine,
            logger=self._logger,
            audit_logger=self._audit_logger,
        )
