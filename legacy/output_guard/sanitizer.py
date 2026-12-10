"""
Output Guard Redaction Engine.

Main pipeline orchestrator for evaluating, inspecting, and sanitizing LLM outputs.
"""

from __future__ import annotations

from typing import Sequence

from legacy.output_guard.config import DEFAULT_OUTPUT_GUARD_CONFIG, OutputGuardConfig
from legacy.output_guard.enums import OutputAction
from legacy.output_guard.exceptions import InvalidOutputError, OutputGuardError
from legacy.output_guard.models import OutputFinding, OutputSanitizationResult, SanitizationResult
from legacy.output_guard.sanitizers.base_sanitizer import BaseSanitizer
from legacy.output_guard.sanitizers.pii_sanitizer import PiiSanitizer
from legacy.output_guard.sanitizers.pipeline import SanitizationPipeline
from legacy.output_guard.sanitizers.prompt_leak_sanitizer import PromptLeakSanitizer
from legacy.output_guard.sanitizers.secret_sanitizer import SecretSanitizer
from legacy.output_guard.sanitizers.toxic_sanitizer import ToxicSanitizer
from legacy.output_guard.sanitizers.unsafe_output_sanitizer import UnsafeOutputSanitizer
from legacy.output_guard.utils import measure_execution_time, truncate_output

class OutputSanitizer:
    """
    Output Redaction Engine that runs configured sanitizers against LLM generated output via SanitizationPipeline.
    """

    def __init__(
        self,
        config: OutputGuardConfig | None = None,
        custom_sanitizers: Sequence[BaseSanitizer] | None = None,
    ) -> None:
        self.config = config or DEFAULT_OUTPUT_GUARD_CONFIG
        self.pipeline = SanitizationPipeline(self.config, sanitizers=custom_sanitizers)

    def sanitize(
        self,
        output: str | None,
        findings: Sequence[OutputFinding] | None = None,
    ) -> OutputSanitizationResult:
        """
        Delegates sanitization execution to SanitizationPipeline.
        """
        return self.pipeline.run(output, findings=findings)