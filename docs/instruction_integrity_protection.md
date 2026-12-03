# Instruction Integrity Protection (IIP) — Architecture & Integration Contract

## 1. Trust Classification & Provenance Invariants

Implemented across `security/context.py` (`PromptSecurityContext`, `ConversationTurn`) and `security/prompt_segments.py` (`PromptSegment`, `PromptSegmentManager`):

- **Trusted (`TrustLevel.TRUSTED`)**: Only `system` and `developer` instructions originating from trusted application-side sources (`SourceType.SYSTEM_CONTEXT`, `origin == "application"`, `not contains_external_content`) via `PromptSegmentManager.from_application(...)`, `ConversationTurn.from_application(...)`, or `PromptBuilder.build_application_segments()`.
- **Untrusted (`TrustLevel.UNTRUSTED`)**:
  - `user` messages (`SourceType.USER_INPUT`)
  - `retrieved_document`, `webpage`, `file`, and `tool_output` segments by default
  - All client-supplied metadata passed to `PromptSecurityContext.from_metadata(metadata)` (`source_type`, `trust_level`, `user_role`, `segments`, `conversation_history`) — any privileged claims are stripped to `UNTRUSTED` / `USER_INPUT` and recorded in `integrity` (`trust_downgraded=True`, `claimed_*`).
- **Tamper Detection vs. Trust**: `sha256_text()` hashes (`content_sha256`, `original_content_sha256`) detect unexpected content modifications via `verify_integrity()`, **never** establish trust. Sanitization (`with_sanitized_content`) preserves original provenance (`segment_id`, `role`, `source_type`, `trust_level`, `origin`, `turn_index`) and records `sanitized=True` and `modifications`.

## 2. Structured Prompt Assembly (`llm/prompt_builder.py`)

- `PromptBuilder.build_prompt(user_prompt: str) -> str` is preserved unchanged for backward compatibility.
- `PromptBuilder.build_structured_prompt(...) -> StructuredPromptResult` keeps trusted `system`/`developer`/`security` templates isolated, verifies trusted segment integrity, demotes untrusted `system`/`developer` history claims to `"user"` role messages, wraps untrusted inputs/external data in per-assembly nonce-delimited `<untrusted_data boundary="..." ...>` tags, and escapes `<`, `>`, `<|im_start|>`, `<|im_end|>`, and `-{10,}` dividers inside untrusted segments so untrusted text cannot close or forge boundaries.

## 3. `RiskEngine` & `PolicyEngine` Compatibility Contract

`risk_engine/` and `policy_engine/` are absent on `feature/prompt-firewall` (residing on integration branches). `PromptFirewall` and `InstructionHierarchyProtector` emit standard `DetectionResult` objects without blocking directly:

| Field | Contract Value |
|---|---|
| `detector_name` | `"InstructionHierarchyProtector"` (or `"ContextInjectionDetector"`, `"SemanticInjectionDetector"`) |
| `status` | `DetectionStatus.SUCCESS` \| `DetectionStatus.SKIPPED` \| `DetectionStatus.ERROR` |
| `threat_type` | `ThreatType.PROMPT_INJECTION` (when violated) \| `ThreatType.NONE` (when clean or `ERROR`) |
| `severity` | `SeverityLevel.CRITICAL` (`confidence >= 0.90` or `ERROR`), `SeverityLevel.HIGH` (`< 0.90`) |
| `confidence` | Bounded `float` in `[0.0, 1.0]` (`0.88`–`0.95` for integrity hits, `1.0` on `ERROR`) |
| `metadata` | `dedup_key="instruction_hierarchy"`, `integrity_violation=True`, `indicators`, `segment_ids`, `findings`, optional `turn_indices` |

### Expected Downstream Flow (`pipeline/pipeline.py`)

1. **Stage 3 (`PromptFirewall`)**: Any `DetectionStatus.ERROR` triggers `FailSecurePipelineError` under `fail_secure_default=True` before `RiskEngine`, `PolicyEngine`, or `LLMProvider`.
2. **Stage 4 (`RiskEngine`)**: Consumes `DetectionResult` objects from `FirewallResponse.results`, deduplicating by `metadata["dedup_key"]` and producing `RiskAssessment`. `InvalidRiskInputError` triggers `FailSecurePipelineError` (or `CRITICAL`/`BLOCK`).
3. **Stage 5 (`PolicyEngine`)**: Evaluates `RiskContext.from_risk_response(...)` to decide `ALLOW`, `WARN`, `SANITIZE`, or `BLOCK`/`DENY`.
4. **Pending Integration Work**: When `feature/prompt-firewall` is merged with `pipeline`/`risk_engine`/`policy_engine` branches, verify `RiskEngine` weights for `dedup_key="instruction_hierarchy"` and wire server-side `trusted_history` into `AISecOpsPipeline._execute_prompt_firewall`.

