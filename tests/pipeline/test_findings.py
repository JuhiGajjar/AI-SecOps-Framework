"""Unit tests for pipeline.findings (evidence, OWASP mapping, explanation)."""

from types import SimpleNamespace

from pipeline.findings import (
    AUDIT_SEVERITY,
    OWASP_LLM_TOP10,
    build_explanation,
    extract_findings,
    max_severity,
    recommendations_for,
    validation_findings,
)
from security.enums import DetectionStatus, SeverityLevel, ThreatType


def _result(name, threat, sev, meta=None):
    return SimpleNamespace(detector_name=name, threat_type=threat, severity=sev, confidence=0.9,
                           matched_text="m", evidence="e", execution_time_ms=0.1,
                           status=DetectionStatus.SUCCESS, metadata=meta or {})


def test_extract_findings_keeps_only_triggered_results_with_owasp():
    fw = SimpleNamespace(results=[
        _result("A", ThreatType.NONE, SeverityLevel.INFORMATIONAL),
        _result("ToolAbuseDetector", ThreatType.TOOL_ABUSE, SeverityLevel.HIGH, {"rule_id": "TA-001"}),
    ])
    findings = extract_findings(fw)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "TA-001"
    assert findings[0]["owasp"] == OWASP_LLM_TOP10["TOOL_ABUSE"]
    assert max_severity(findings) == "HIGH"
    assert recommendations_for(findings + findings) == [findings[0]["recommendation"]]


def test_every_threat_type_has_owasp_and_audit_mapping():
    for t in ThreatType:
        if t is not ThreatType.NONE:
            assert OWASP_LLM_TOP10[t.value]
    for sev in ("NONE", "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
        assert sev in AUDIT_SEVERITY


def test_validation_findings_and_explanations():
    vr = SimpleNamespace(results=[SimpleNamespace(is_valid=False, validator_name="LengthValidator",
                                                  error_message="too long")])
    f = validation_findings(vr)
    assert f[0]["threat_type"] == "INPUT_VALIDATION"
    assert "blocked" in build_explanation("BLOCK", f, 0.0, "LOW", "BLOCK", "", "InputValidator", "too long").lower()
    allow = build_explanation("ALLOW", [], 0.0, "LOW", "WARN", "borderline", None, "")
    assert "allowed" in allow.lower() and "WARN" in allow
