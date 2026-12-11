"""
Output Guard Module for AI-SecOps Framework.

Responsible for checking and sanitizing LLM-generated outputs before returning them to users.
"""

from legacy.output_guard.config import OutputGuardConfig
from legacy.output_guard.enums import OutputAction
from legacy.output_guard.exceptions import OutputGuardError
from legacy.output_guard.facade import OutputGuardFacade, get_output_guard
from legacy.output_guard.models import OutputFinding, OutputSanitizationResult
from legacy.output_guard.sanitizer import OutputSanitizer

__all__ = [
    "OutputGuardFacade",
    "OutputSanitizer",
    "get_output_guard",
    "OutputGuardConfig",
    "OutputSanitizationResult",
    "OutputFinding",
    "OutputAction",
    "OutputGuardError",
]


