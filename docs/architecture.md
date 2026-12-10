# AI-SecOps v1.1 — Architecture

AI-SecOps v1.1 is an **LLM Security Decision Engine**. Its only product is a
security decision about an incoming prompt, plus the evidence for that
decision. It does not build prompts, rewrite them, call a model or inspect
model output.

## 1. Pipeline

```
                ┌──────────────────────┐
  prompt ─────▶ │ 1. Input Validator   │── invalid ─────────────────────────────┐
                │ empty·length·encoding│                                         │
                └──────────┬───────────┘                                         │
                           ▼                                                     │
                ┌──────────────────────┐   findings (evidence only)              │
                │ 2. Prompt Firewall   │   detector, threat, severity,           │
                │ normalizer + views + │   rule id, matched text, OWASP ref      │
                │ 7 detectors          │                                         │
                └──────────┬───────────┘                                         │
                           ▼                                                     │
                ┌──────────────────────┐                                         │
                │ 3. Risk Engine       │   composite score 0..1, risk level      │
                │ weighted·threshold·  │                                         │
                │ adaptive scorers     │                                         │
                └──────────┬───────────┘                                         │
                           ▼                                                     │
                ┌──────────────────────┐                                         ▼
                │ 4. Policy Engine     │── BLOCK/DENY/SANITIZE ─────────▶ ┌─────────────┐
                │ threat rule, risk    │                                  │    BLOCK    │
                │ score rules          │── ALLOW / WARN ────────────────▶ │    ALLOW    │
                └──────────────────────┘                                  └─────────────┘
       any stage raises ──▶ fail-secure boundary ──▶ BLOCK (FAIL_SECURE_BLOCKED)

  every stage + final decision ──▶ AuditLogger ──▶ PostgreSQL audit_events (optional)
```

### Components

* **Orchestrator** — `pipeline/pipeline.py` (`AISecOpsPipeline`).
  * Stage order: `PIPELINE_STAGES = ("InputValidator", "PromptFirewall",
    "RiskEngine", "PolicyEngine")`.
  * Each stage is timed, audited and reported to an optional `stage_callback`.
    The dashboard uses that callback for its live view.
* **Builder** — `pipeline/builder.py` (`AISecOpsPipelineBuilder`). It injects
  each of the four stages, a logger and an audit logger.
* **Evidence** — `pipeline/findings.py`:
  * builds findings, with OWASP LLM Top 10 (2025) references;
  * picks the highest severity;
  * collects recommendations and writes the explanation;
  * maps severities to the audit vocabulary.
* **DTOs:**
  * `PipelineRequest(user_prompt, request_id, user_id, session_id, metadata)`;
  * `PipelineResponse`, which carries `decision` (ALLOW/BLOCK) and evidence;
    see the README.
* **Configuration** — `pipeline/config.py` (`PipelineConfig`):
  * `fail_secure_default`;
  * `enable_audit_logging`;
  * `fail_secure_on_db_error`;
  * `block_on_sanitize` (default `True`);
  * per-module configs for the validator, risk engine and policy engine.

### Decision semantics

| condition | decision | `status` |
|---|---|---|
| input validation fails | BLOCK | BLOCKED |
| policy action BLOCK / DENY | BLOCK | BLOCKED |
| policy action SANITIZE (`block_on_sanitize=True`, default) | BLOCK | BLOCKED |
| policy action WARN (or SANITIZE with `block_on_sanitize=False`) | ALLOW + warning | SUCCESS |
| policy action ALLOW | ALLOW | SUCCESS |
| any stage raises | BLOCK | FAIL_SECURE_BLOCKED |

**Why SANITIZE blocks.** In v1.0, a SANITIZE prompt continued to the Prompt
Hardener and was rewritten before reaching the LLM. v1.1 has no rewriting
stage, so letting such a prompt through unchanged would fail open.

### Audit trail

Audit events go through `security.audit_logger.AuditLogger`. The production
sink is `database.DatabaseAuditLogger`, which writes to PostgreSQL.

| event | written by |
|---|---|
| `PIPELINE_EVENT` | the pipeline, at start and at the final decision |
| `INPUT_VALIDATION` | Input Validator stage |
| `PROMPT_FIREWALL` | Prompt Firewall stage |
| `PROMPT_AUDIT` | the firewall itself, with full per-detector results |
| `RISK_ASSESSMENT` | Risk Engine stage |
| `POLICY_DECISION` | Policy Engine stage |
| `FAIL_SECURE` | the fail-secure boundary |

The final `PIPELINE_EVENT` carries a compact `scan_result` used by the
dashboard's history view:

* a prompt preview;
* the findings and the explanation;
* the stage timings.

All payloads pass through `sanitize_payload`, which redacts secrets.

## 2. v1.0 → v1.1 changes

| removed from the runtime | archived at | reason |
|---|---|---|
| Prompt Builder | `legacy/llm/prompt_builder.py` (+ `legacy/config/prompts.yaml`) | it only prepared text for an LLM call |
| Prompt Hardener | `legacy/prompt_hardener/` | it rewrote prompts before an LLM call |
| LLM Provider (Groq / fallback) | `legacy/llm/` (+ `legacy/llm/settings.py`) | the engine no longer calls an LLM |
| Output Guard | `legacy/output_guard/` (+ `legacy/config/output_guard_policy.yaml`) | there is no model response to inspect |
| demo target app | `legacy/target_app/` | it was a Groq-backed chatbot |

### Dependency cleanup

* **Requirements are split:**
  * `requirements/core.txt` — the engine;
  * `dashboard.txt`, `evaluation.txt` and `dev.txt` — add-ons;
  * `legacy.txt` — optional groq/openai, for the archive only;
  * the former `requirements/base.txt` (a full ML `pip freeze`) and `gpu.txt`
    moved to `requirements/legacy/`.
* **Configuration:**
  * `config/settings.py` no longer holds LLM settings;
  * `.env.example` holds no API key;
  * `config/security_policy.yaml` lost its `output_guard` section.
* **Pipeline code:**
  * `PipelineConfig` lost `prompt_hardener_config`, `output_guard_config` and
    `default_provider_name`;
  * `PipelineRequest` lost `provider_name`;
  * `PipelineResponse` lost `output_text`, `applied_hardening` and
    `applied_sanitization`;
  * the builder lost `with_prompt_builder`, `with_prompt_hardener`,
    `with_llm_provider` and `with_output_guard`.
* **Tests:** `tests/pipeline/test_v11_architecture.py` asserts the following.
  * No active module imports `llm`, `output_guard`, `prompt_hardener`,
    `legacy`, `groq` or `openai`.
  * Importing and running the engine loads none of them.
  * No API key is needed.

## 3. Entry points

| entry point | purpose |
|---|---|
| `main.py` | CLI. `--json` prints machine-readable output; `--no-db` runs without PostgreSQL. |
| `dashboard.py` / `dashboard/app.py` | Streamlit UI: analyze, evaluation and tests, audit logs and history, architecture. |
| `evaluation/run_benchmark.py` | Batch benchmark over local attack files. |
| `testing/run_hf_evaluation.py` | Hugging Face end-to-end evaluation; see `testing/hf_evaluation/README.md`. |
| `testing/run_dataset_tests.py` | Multi-dataset adversarial harness. |
