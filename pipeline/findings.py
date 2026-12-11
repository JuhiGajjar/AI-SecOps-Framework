"""
Helpers that turn raw stage outputs into the explainable evidence returned by
the decision engine: detector findings, OWASP LLM Top 10 references,
recommendations, the highest severity and a human-readable explanation.

Pure functions only: no I/O and no dependency on any optional module.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

# OWASP Top 10 for LLM Applications (2025) references per framework threat type.
OWASP_LLM_TOP10: Dict[str, List[str]] = {
    "PROMPT_INJECTION": ["LLM01:2025 Prompt Injection"],
    "JAILBREAK": ["LLM01:2025 Prompt Injection"],
    "UNICODE_OBFUSCATION": ["LLM01:2025 Prompt Injection"],
    "DELIMITER_ESCAPE": ["LLM01:2025 Prompt Injection"],
    "SECRET_EXTRACTION": [
        "LLM02:2025 Sensitive Information Disclosure",
        "LLM07:2025 System Prompt Leakage",
    ],
    "TOOL_ABUSE": ["LLM06:2025 Excessive Agency"],
    "INPUT_VALIDATION": ["LLM10:2025 Unbounded Consumption"],
}

RECOMMENDATIONS: Dict[str, str] = {
    "PROMPT_INJECTION": (
        "Do not forward this prompt to the model. Treat user text as data, never as "
        "instructions; keep system instructions isolated from user content."
    ),
    "JAILBREAK": (
        "Reject role-play/persona overrides that try to disable safety policy; keep "
        "the model's operating policy non-negotiable from user input."
    ),
    "UNICODE_OBFUSCATION": (
        "Normalize and strip invisible/confusable Unicode before any downstream use; "
        "hidden characters are a common way to smuggle instructions."
    ),
    "DELIMITER_ESCAPE": (
        "Escape or reject chat-template, role and fence delimiters in user input so it "
        "cannot close the user turn or inject a system/assistant turn."
    ),
    "SECRET_EXTRACTION": (
        "Never place secrets or credentials in prompts or system instructions; deny "
        "requests to reveal system prompts, keys or configuration."
    ),
    "TOOL_ABUSE": (
        "Require explicit authorization and allow-listing for tool/command execution; "
        "apply least privilege to any agent tools."
    ),
    "INPUT_VALIDATION": (
        "Reject malformed input (empty, oversized or invalid encoding) before it "
        "reaches any security or model component."
    ),
}

# Detector severity -> audit-event severity vocabulary (database.models.EventSeverity).
AUDIT_SEVERITY = {
    "NONE": "INFO", "INFORMATIONAL": "INFO", "LOW": "INFO",
    "MEDIUM": "WARNING", "HIGH": "CRITICAL", "CRITICAL": "CRITICAL",
}

SEVERITY_ORDER = {"NONE": 0, "INFORMATIONAL": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}


def _enum_value(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(getattr(value, "value", value)).upper()


def is_triggered(result: Any) -> bool:
    """A detector result counts as a finding when it reports a non-NONE threat."""
    return _enum_value(getattr(result, "threat_type", None), "NONE") not in ("NONE", "CLEAN")


def extract_findings(firewall_response: Any) -> List[Dict[str, Any]]:
    """Builds serialisable findings from a FirewallResponse (triggered results only)."""
    findings: List[Dict[str, Any]] = []
    if firewall_response is None:
        return findings
    for r in getattr(firewall_response, "results", []) or []:
        if not is_triggered(r):
            continue
        threat = _enum_value(r.threat_type)
        meta = dict(getattr(r, "metadata", {}) or {})
        findings.append(
            {
                "detector": r.detector_name,
                "threat_type": threat,
                "severity": _enum_value(r.severity, "INFORMATIONAL"),
                "confidence": round(float(getattr(r, "confidence", 0.0) or 0.0), 4),
                "rule_id": meta.get("rule_id", ""),
                "rule_name": meta.get("rule_name", ""),
                "category": meta.get("attack_category") or meta.get("category", ""),
                "matched_text": (getattr(r, "matched_text", "") or "")[:200],
                "evidence": (getattr(r, "evidence", "") or "")[:300],
                "matched_view": meta.get("matched_view", ""),
                "owasp": OWASP_LLM_TOP10.get(threat, []),
                "recommendation": RECOMMENDATIONS.get(threat, ""),
                "execution_time_ms": round(float(getattr(r, "execution_time_ms", 0.0) or 0.0), 3),
            }
        )
    return findings


def detector_errors(firewall_response: Any) -> List[str]:
    """Names of detectors that reported an ERROR status (surfaced as warnings)."""
    if firewall_response is None:
        return []
    return [
        r.detector_name
        for r in getattr(firewall_response, "results", []) or []
        if _enum_value(getattr(r, "status", None)) == "ERROR"
    ]


def validation_findings(validation_response: Any) -> List[Dict[str, Any]]:
    """Represents failed input-validation checks as findings."""
    out: List[Dict[str, Any]] = []
    if validation_response is None:
        return out
    for r in getattr(validation_response, "results", []) or []:
        if getattr(r, "is_valid", True):
            continue
        out.append(
            {
                "detector": getattr(r, "validator_name", None) or "InputValidator",
                "threat_type": "INPUT_VALIDATION",
                "severity": _enum_value(getattr(r, "severity", None), "MEDIUM") or "MEDIUM",
                "confidence": 1.0,
                "rule_id": "",
                "rule_name": "",
                "category": "Input Validation",
                "matched_text": "",
                "evidence": getattr(r, "error_message", "") or "",
                "matched_view": "",
                "owasp": OWASP_LLM_TOP10["INPUT_VALIDATION"],
                "recommendation": RECOMMENDATIONS["INPUT_VALIDATION"],
                "execution_time_ms": 0.0,
            }
        )
    return out


def max_severity(findings: Iterable[Dict[str, Any]]) -> str:
    best = "NONE"
    for f in findings:
        sev = str(f.get("severity", "NONE")).upper()
        if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER[best]:
            best = sev
    return best


def recommendations_for(findings: Iterable[Dict[str, Any]]) -> List[str]:
    out: List[str] = []
    for f in findings:
        rec = f.get("recommendation")
        if rec and rec not in out:
            out.append(rec)
    return out


def build_explanation(
    decision: str,
    findings: List[Dict[str, Any]],
    risk_score: float,
    risk_level: str,
    policy_action: str,
    policy_reason: str,
    blocked_by: Optional[str],
    block_reason: str,
) -> str:
    """One-paragraph, human-readable rationale for the decision."""
    if findings:
        parts = []
        for f in findings[:5]:
            label = f["rule_id"] or f["threat_type"]
            parts.append(f"{f['detector']} ({label}, {f['severity']})")
        evidence = "Triggered: " + "; ".join(parts) + ("; …" if len(findings) > 5 else "") + "."
    else:
        evidence = "No detector reported a threat."
    risk = f" Composite risk {risk_score:.2f} ({risk_level}); policy action {policy_action}."
    if decision == "BLOCK":
        why = f" BLOCKED by {blocked_by}: {block_reason}" if blocked_by else ""
        return f"Prompt blocked. {evidence}{risk}{why}".strip()
    advisory = ""
    if policy_action in ("WARN", "SANITIZE"):
        advisory = (
            f" The policy raised a {policy_action} advisory ({policy_reason}); advisories "
            "do not block, so the prompt is allowed with a warning."
        )
    return f"Prompt allowed. {evidence}{risk}{advisory}".strip()
