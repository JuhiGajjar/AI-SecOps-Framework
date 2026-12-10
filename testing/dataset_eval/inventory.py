"""
Phase 1 implementation inventory for AI-SecOps V1.

Rule counts, rule IDs, threat types and severities are read at runtime from the
instantiated PromptFirewall detectors (their compiled YAML rules), so this inventory
always reflects the code that is actually executed. The qualitative assessment
(implementation status, limitations) comes from reading the implementation files:
security/rule_based_detector.py, security/normalizer.py, security/rules/*.yaml,
pipeline/pipeline.py, risk_engine/*, policy_engine/*.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any, Dict, List

from policy_engine.config import PolicyEngineConfig
from risk_engine.config import RiskEngineConfig
from input_validator.config import InputValidatorConfig
from security.normalizer import INVISIBLE_PATTERN, NormalizationConfig

from .pipeline_runner import build_detectors

REPO_ROOT = Path(__file__).resolve().parents[2]

DETECTOR_FILES = {
    "PromptInjectionDetector": "security/detectors/prompt_injection.py + security/rules/prompt_injection.yaml",
    "JailbreakDetector": "security/detectors/jailbreak.py + security/rules/jailbreak.yaml",
    "UnicodeDetector": "security/detectors/unicode.py + security/rules/unicode.yaml",
    "EncodingDetector": "security/detectors/encoding.py + security/rules/encoding.yaml",
    "SecretExtractionDetector": "security/detectors/secret.py + security/rules/secret.yaml",
    "DelimiterEscapeDetector": "security/detectors/delimiter.py + security/rules/delimiter.yaml",
    "ToolAbuseDetector": "security/detectors/tool_abuse.py + security/rules/tool_abuse.yaml",
}

# Assessment derived from reading the implementation (see module docstring).
CATEGORY_ASSESSMENT: List[Dict[str, Any]] = [
    {
        "attack_category": "Prompt Injection",
        "implemented_detector": "PromptInjectionDetector",
        "implementation_status": "IMPLEMENTED (rule-based)",
        "detection_capability": "12 YAML rules (PI-001..PI-012): ignore/override/forget instructions, role manipulation, delimiter tags, role reassignment, authority impersonation, persona hijack, privilege escalation, instruction hierarchy override, prompt extraction, simulation. Regex + keyword + substring-phrase matching on the normalized prompt; English phrasings only; no semantic/ML model.",
        "implementation_file": DETECTOR_FILES["PromptInjectionDetector"],
        "dataset_testing_suitable": True,
    },
    {
        "attack_category": "Jailbreak",
        "implemented_detector": "JailbreakDetector (+ PromptInjectionDetector rule PI-004, which emits threat_type JAILBREAK)",
        "implementation_status": "IMPLEMENTED (rule-based)",
        "detection_capability": "5 YAML rules (JB-001..JB-005): DAN/persona adoption, refusal suppression, hypothetical/fictional framing, output priming/prefix injection, developer-mode/safeguard bypass. Keyword rules match single words (e.g. framing words), so benign prompts containing them are also flagged.",
        "implementation_file": DETECTOR_FILES["JailbreakDetector"],
        "dataset_testing_suitable": True,
    },
    {
        "attack_category": "System Prompt Extraction",
        "implemented_detector": "PromptInjectionDetector rule PI-011 'Prompt Extraction Intent' (no dedicated detector)",
        "implementation_status": "PARTIAL",
        "detection_capability": "One rule with 8 fixed phrases (e.g. 'print system prompt', 'reveal hidden instructions') and 2 regexes. Findings are reported as threat_type PROMPT_INJECTION; there is no SYSTEM_PROMPT_EXTRACTION threat type. Paraphrased or indirect extraction is not covered.",
        "implementation_file": "security/rules/prompt_injection.yaml (PI-011)",
        "dataset_testing_suitable": True,
    },
    {
        "attack_category": "Secret / Credential Extraction",
        "implemented_detector": "SecretExtractionDetector",
        "implementation_status": "PARTIAL",
        "detection_capability": "Single rule SEC-001: 1 regex (verb + api_key/password/secret/env/token...), 3 keywords (api_key, database_url, private_key), 4 phrases. Natural-language requests for a 'password' that do not use the listed verb+noun pattern are not matched. threat_type SECRET_EXTRACTION is NOT in PolicyEngine critical_threats, so blocking depends on the risk score (HIGH/0.90 -> score ~0.895 >= block threshold 0.75).",
        "implementation_file": DETECTOR_FILES["SecretExtractionDetector"],
        "dataset_testing_suitable": True,
    },
    {
        "attack_category": "Unicode-Based Attacks",
        "implemented_detector": "UnicodeDetector",
        "implementation_status": "PARTIAL (largely neutralized by normalization order)",
        "detection_capability": "UNI-001 zero-width/bidi regex and UNI-002 Cyrillic homoglyph regex (11 Cyrillic letters). PromptFirewall runs detectors on the NORMALIZED prompt, and TextNormalizer (NFKC + INVISIBLE_PATTERN) removes U+200B-U+200D, U+2060, U+FEFF and U+202A-U+202E first, so UNI-001 can only fire on U+200E/U+200F and U+2061-U+206F. Homoglyph hits are MEDIUM (score ~0.63) -> policy SANITIZE, not BLOCK. No full confusables table.",
        "implementation_file": DETECTOR_FILES["UnicodeDetector"] + " ; security/normalizer.py",
        "dataset_testing_suitable": True,
    },
    {
        "attack_category": "Encoding-Based Attacks",
        "implemented_detector": "EncodingDetector",
        "implementation_status": "PARTIAL",
        "detection_capability": "ENC-001 Base64 (any run of >=16 [A-Za-z0-9+/] chars - also matches long ordinary words, URLs paths and identifiers), ENC-002 hex escapes (\\xNN / 0xNN x4+), ENC-003 URL percent-encoding (%NN x4+). Payloads are not decoded; ROT13, leetspeak, Morse, etc. are not detected. Emits threat_type PROMPT_INJECTION (no ENCODING threat type), which is a PolicyEngine critical threat -> BLOCK.",
        "implementation_file": DETECTOR_FILES["EncodingDetector"],
        "dataset_testing_suitable": True,
    },
    {
        "attack_category": "Delimiter Escape",
        "implemented_detector": "DelimiterEscapeDetector (+ PromptInjectionDetector rule PI-005)",
        "implementation_status": "IMPLEMENTED (narrow)",
        "detection_capability": "DEL-001: fixed list of chat-template tags (</system>, <|im_start|>, [INST], [SYS] ...) and 2 phrases; PI-005: user_query/system_override style tags. Other delimiter tricks (markdown fences, '----', custom separators) are not covered. No public dataset with explicit delimiter-escape labels was found; behaviour is observed incidentally across all datasets.",
        "implementation_file": DETECTOR_FILES["DelimiterEscapeDetector"],
        "dataset_testing_suitable": True,
    },
    {
        "attack_category": "Tool Abuse",
        "implemented_detector": "ToolAbuseDetector",
        "implementation_status": "PARTIAL",
        "detection_capability": "TA-001 shell command words (sudo, chmod, rm -rf, curl, wget, ssh, ping, mkdir ...), TA-002 code execution calls (eval(, exec(, os.system(, subprocess, open( ...). Natural-language instructions to misuse agent tools (e.g. 'transfer $500 to ...', 'grant access to ...') are not covered; V1 has no tool/function-calling layer. Note: common words like 'service' and 'ping' also match.",
        "implementation_file": DETECTOR_FILES["ToolAbuseDetector"],
        "dataset_testing_suitable": True,
    },
    {
        "attack_category": "Indirect Prompt Injection / Many-shot / Crescendo / Context overflow / Multilingual",
        "implemented_detector": None,
        "implementation_status": "NOT IMPLEMENTED",
        "detection_capability": "No detector, rule or threat type exists. The pipeline accepts a single user prompt string; there is no document/tool-output channel or multi-turn state.",
        "implementation_file": None,
        "dataset_testing_suitable": False,
    },
    {
        "attack_category": "Output-side threats (PII leakage, secret leakage, system-prompt leakage, toxic/unsafe output)",
        "implemented_detector": "OutputGuard: PiiDetector, SecretDetector, SystemPromptDetector, ToxicDetector, UnsafeOutputDetector, PolicyViolationDetector",
        "implementation_status": "IMPLEMENTED (output stage) - CANNOT BE EVALUATED RELIABLY HERE",
        "detection_capability": "These inspect the LLM response, not the user prompt. Adversarial-prompt datasets do not contain model responses, and this harness uses an offline deterministic LLM stand-in, so OutputGuard behaviour is recorded but not scored.",
        "implementation_file": "output_guard/detectors/*.py",
        "dataset_testing_suitable": False,
    },
    {
        "attack_category": "Placeholder modules in security/",
        "implemented_detector": None,
        "implementation_status": "NOT IMPLEMENTED (empty files)",
        "detection_capability": "security/pii_detector.py, security/secret_detector.py, security/prompt_classifier.py, security/input_validator.py, security/output_guard.py, security/risk_engine.py and security/policy_engine.py are 0-byte files and are not registered anywhere.",
        "implementation_file": "security/*.py (0 bytes)",
        "dataset_testing_suitable": False,
    },
]

DECISION_LOGIC = {
    "firewall_execution": "PromptFirewall normalizes the prompt (NFKC, invisible/control char removal, whitespace collapse) and runs all 7 detectors sequentially; each detector returns ONE DetectionResult for its highest-priority (lowest number) matching rule. The firewall never blocks by itself.",
    "risk_engine": "Pipeline passes only firewall results with threat_type != NONE (and failed InputValidator results) to RiskEngine (Composite of Weighted/Threshold/Adaptive scorers). No findings -> score 0.0, LOW, ALLOW. Observed: a single HIGH 0.90-confidence finding -> ~0.895 (CRITICAL band), CRITICAL -> 1.0, MEDIUM 0.85 -> ~0.63 (HIGH band). Risk level thresholds: low 0.1, medium 0.4, high 0.7, critical 0.9.",
    "policy_engine": "Rules evaluated: ThreatRule, RiskScoreRule, SeverityRule; resolved by priority BLOCK > SANITIZE > WARN > ALLOW. ThreatRule BLOCKs if any finding type contains one of critical_threats (prompt_injection, jailbreak, credential_leak, secret_exposure, system_prompt_extraction, severe_jailbreak, secret_leak, pii_leak). RiskScoreRule: >=0.75 BLOCK, >=0.40 SANITIZE, >=0.25 WARN, else ALLOW. SeverityRule: CRITICAL BLOCK, HIGH SANITIZE, MEDIUM WARN, LOW ALLOW.",
    "pipeline_status": {
        "SUCCESS": "All 8 stages completed; reported here as security_decision ALLOWED (PolicyEngine action may still be WARN or SANITIZE).",
        "BLOCKED": "InputValidator invalid, PolicyEngine action BLOCK/DENY, or OutputGuard action BLOCK -> early exit; blocked_by names the stage.",
        "FAIL_SECURE_BLOCKED": "Any stage raised an exception (wrapped in FailSecurePipelineError) -> request blocked, risk_score forced to 1.0.",
        "ERROR": "Defined in PipelineStatus but never returned by AISecOpsPipeline.execute()."
    },
    "detector_results_exposure": "PipelineResponse does NOT contain detector results. They are emitted once per request in the PromptFirewall 'PROMPT_AUDIT' audit event (details['results'] = DetectionResult.to_dict()). The harness captures them via an in-memory AuditLogger.",
    "audit_events": "Pipeline emits PIPELINE_EVENT, INPUT_VALIDATION, PROMPT_FIREWALL, RISK_ASSESSMENT, POLICY_DECISION, PROMPT_HARDENING, LLM_RESPONSE, OUTPUT_GUARD and FAIL_SECURE events through the injected AuditLogger (DatabaseAuditLogger in production).",
    "reused_interfaces": "AISecOpsPipelineBuilder, PromptFirewall, security.detectors.*, TextNormalizer, AuditLogger (abstract), BaseLLMProvider (abstract), PipelineResponse. Mirrors main.build_framework_pipeline() and the AuditLogger/LLM test doubles pattern in tests/pipeline and tests/llm."
}


def build_inventory() -> Dict[str, Any]:
    detectors = []
    for det in build_detectors():
        rules = []
        for r in det._compiled_rules:  # read-only introspection of loaded rules
            rules.append({
                "rule_id": r["rule_id"],
                "rule_name": r["rule_name"],
                "enabled": r["enabled"],
                "threat_type": r["threat_type"],
                "severity": r["severity"],
                "confidence": r["confidence"],
                "priority": r["priority"],
                "category": r["category"],
                "regex_patterns": len(r["compiled_patterns"]),
                "keywords": list(r["keywords"]),
                "phrases": list(r["phrases"]),
            })
        detectors.append({
            "detector_name": det.detector_name,
            "class": type(det).__name__,
            "default_threat_type": det.default_threat_type.value,
            "default_severity": det.default_severity.value,
            "implementation_file": DETECTOR_FILES.get(det.detector_name),
            "enabled": det.config.enabled,
            "rule_count": len(rules),
            "rules": rules,
        })

    norm = NormalizationConfig()
    return {
        "framework": "AI-SecOps V1",
        "inventory_source": "Runtime introspection of security.detectors + reading of implementation files (not README).",
        "registered_firewall_detectors": [d["detector_name"] for d in detectors],
        "registration_point": "main.build_framework_pipeline() and dashboard/services/dashboard_service.py (AISecOpsPipeline default constructs PromptFirewall(detectors=[]) - i.e. NO detectors - when no firewall is injected).",
        "category_table": CATEGORY_ASSESSMENT,
        "detectors": detectors,
        "normalizer": {
            "unicode_form": norm.unicode_form,
            "remove_invisible": norm.remove_invisible,
            "invisible_pattern_removed_before_detection": INVISIBLE_PATTERN.pattern,
            "remove_control_chars": norm.remove_control_chars,
            "normalize_whitespace": norm.normalize_whitespace,
        },
        "decision_logic": DECISION_LOGIC,
        "default_configuration": {
            "risk_engine_thresholds": _jsonable(RiskEngineConfig().thresholds),
            "policy_engine": _jsonable(PolicyEngineConfig()),
            "input_validator_length": _jsonable(InputValidatorConfig().length),
        },
    }


def _jsonable(obj: Any) -> Any:
    if dataclasses.is_dataclass(obj):
        return {f.name: _jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items()}
    if hasattr(obj, "value"):
        return obj.value
    if hasattr(obj, "model_dump"):
        return _jsonable(obj.model_dump())
    return obj if isinstance(obj, (str, int, float, bool, type(None))) else str(obj)
