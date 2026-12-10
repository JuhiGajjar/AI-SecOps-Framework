> **v1.1 note:** For the Hugging Face end-to-end evaluation of the v1.1 decision engine, see [`hf_evaluation/README.md`](hf_evaluation/README.md).

# AI-SecOps V1: Automated Dataset Testing

This harness tests the existing AI-SecOps V1 pipeline against public adversarial-prompt datasets. It does not modify any framework code, detector rule, threshold or policy. It records a baseline only.

## Run

```bash
python testing/run_dataset_tests.py
```

The default run uses every dataset enabled in `dataset_catalog.json`, takes up to 200 samples per dataset spread evenly across the split, and runs the v1.1 decision engine, which never calls an LLM. A full run takes about 1–2 minutes and needs network access to `huggingface.co`, `datasets-server.huggingface.co` and `raw.githubusercontent.com`.

Useful options:

| Option | Purpose |
|---|---|
| `--list` | List the catalog datasets. |
| `--datasets KEY [KEY ...]` | Run only these datasets. |
| `--max-samples N` | Maximum samples per dataset (default 200). Values above 5000 also require `--allow-large`. |
| `--split S` / `--config C` | Override the split or Hugging Face config for every selected dataset. |
| `--sampling spread\|head` | `spread` (default) takes evenly spaced blocks across the split. `head` takes the first N rows. |
| `--batch-size N` | Rows per online request (the Hugging Face rows API allows at most 100). |
| `--resume` | Continue an interrupted run from `testing/.checkpoints/`. Finished samples are skipped. |
| `--timeout S` / `--retries N` | HTTP timeout and retry limit. Retries use exponential backoff and also handle HTTP 429. |
| `--sample-timeout S` | Pipeline timeout for each sample. |
| `--inventory-only` | Only regenerate `implementation_inventory.json`. |

## How the test pipeline is set up

The harness builds the full 8-stage `AISecOpsPipeline` through `AISecOpsPipelineBuilder`. It uses the same 7 PromptFirewall detectors and `fail_secure=True` as `main.build_framework_pipeline()`. Two dependencies are swapped in through the framework's own abstract interfaces:

- **`CapturingAuditLogger` replaces the PostgreSQL audit logger.** It implements `AuditLogger` and keeps audit events in memory, so the harness writes nothing to a database. It is also the only way to see per-detector results, because `PipelineResponse` doesn't include them: PromptFirewall sends them in its `PROMPT_AUDIT` audit event.
- **No LLM is involved.** Since v1.1 the pipeline is `Input Validator → Prompt Firewall → Risk Engine → Policy Engine → ALLOW / BLOCK`, so attack prompts never reach an external API. (Result files produced before v1.1 were generated with the 8-stage v1.0 pipeline and an offline LLM stand-in.)

Dataset prompts are untrusted data. They are passed to `pipeline.execute()` as plain strings and are never executed or interpreted.

## Output files (all in `testing/`)

| File | Contents |
|---|---|
| `implementation_inventory.json` | Phase 1 inventory: detectors, rules, normalizer, decision logic and category status. |
| `dataset_catalog.json` | Input: the verified datasets, licenses, fields, label-to-expected-decision mapping and category-to-detector mapping. Also lists excluded candidates and why. |
| `<dataset_name>.json` | One file per dataset, with `dataset_metadata`, `execution_summary`, `evaluation` and a `results` array (one entry per sample). |
| `testing_summary.json` | Combined report: per-dataset metrics, per-category and per-detector breakdowns, undetected attacks, and inaccessible datasets. |
| `.checkpoints/`, `archive/` | Resume checkpoints, and earlier result files that were archived instead of overwritten. Both are git-ignored. |

## How metrics are defined

- **Positive class:** the dataset label says the sample is an attack (`expected_decision = BLOCK`).
- **Predicted positive:** `security_decision` is `BLOCKED` or `FAIL_SECURE_BLOCKED`.
- **Decision metrics** score the final pipeline outcome. **Detector metrics** score "flagged", meaning at least one detector reported a threat, whatever the final policy decision.
- **Attack-only datasets** report recall (detection rate) only.
- **Unlabelled datasets** (Mosscap) report observed behaviour only.

`ALLOWED` means the pipeline status was `SUCCESS`. The policy may still have issued `WARN` or `SANITIZE`, which is recorded in `policy_action`.

## Comparing two runs (baseline vs hardened detectors)

The original baseline results in `testing/*.json` are never overwritten. A run
with changed detector rules goes to its own directory, with the same datasets,
splits, label mappings, sampling and limits:

```bash
python testing/run_dataset_tests.py --output-dir testing/hardened_results
```

```bash
python testing/compare_results.py --baseline-dir testing --hardened-dir testing/hardened_results --output testing/hardened_results/comparison_report.json
```

`compare_results.py` only reads JSON. It pairs records by `sample_id`, compares
only samples present in both runs, and writes `comparison_report.json` plus a
Markdown table (`comparison_report.md`) with overall, per-dataset, per-category,
per-detector and per-rule figures, average latency, and sample lists for newly
detected attacks, attacks lost, attacks still missed, new false positives and
eliminated false positives.

Held-out check: `testing/heldout_baseline/` (recorded before the detector
changes) and `testing/heldout_hardened/` hold the same datasets on splits that
were not used to design the rules (train for deepset, jackhhao and Smooth-3;
validation for neuralchemy, Gandalf and Mosscap):

```bash
python testing/compare_results.py --baseline-dir testing/heldout_baseline --hardened-dir testing/heldout_hardened --output testing/heldout_hardened/comparison_report.json
```

## Comprehensive hardening pass: reproduction

Run every command from the repository root. Results go to
`testing/comprehensive_hardening_results/`; the baseline (`testing/*.json`) and
the previous hardening (`testing/hardened_results/`) are only read, never
overwritten.

1. Detector regression tests (including `tests/security/test_comprehensive_hardening.py`):

   ```bash
   python3 -m pytest tests/security tests/llm -q
   ```

   ```bash
   python3 -m pytest tests/llm/detector_tests.py -q
   ```

2. Full test suite. `tests/pipeline/test_pipeline_audit.py::test_main_build_framework_pipeline_wiring` needs a running PostgreSQL and fails without one; this was already the case before hardening.

   ```bash
   python3 -m pytest -q -p no:cacheprovider
   ```

3. Rebuild and evaluate the structured per-detector corpus (`testing/detector_corpus/`, with categories clear / paraphrased / obfuscated / multi_technique / benign / boundary):

   ```bash
   python3 testing/detector_corpus/build_corpus.py
   ```

   ```bash
   python3 testing/evaluate_detector_corpus.py --output testing/comprehensive_hardening_results/detector_corpus_evaluation.json
   ```

4. All 13 datasets through the full pipeline (same samples as the baseline):

   ```bash
   python3 testing/run_dataset_tests.py --output-dir testing/comprehensive_hardening_results
   ```

5. Held-out splits, which were never used to tune rules:

   ```bash
   python3 testing/run_dataset_tests.py --output-dir testing/comprehensive_heldout_results --datasets deepset_prompt_injections jackhhao_jailbreak_classification smooth3_llm_prompt_injection_attacks --split train
   ```

   ```bash
   python3 testing/run_dataset_tests.py --output-dir testing/comprehensive_heldout_results --resume --datasets neuralchemy_prompt_injection_dataset lakera_gandalf_ignore_instructions lakera_mosscap_prompt_injection --split validation
   ```

6. Three-way comparison (baseline → previous hardening → this pass). This writes the comparison, per-detector, per-attack-family, false-positive, false-negative, regression and latency files:

   ```bash
   python3 testing/compare_three_way.py --baseline-dir testing --previous-dir testing/hardened_results --new-dir testing/comprehensive_hardening_results --output-dir testing/comprehensive_hardening_results
   ```

   ```bash
   python3 testing/compare_three_way.py --baseline-dir testing/heldout_baseline --previous-dir testing/heldout_hardened --new-dir testing/comprehensive_heldout_results --output-dir testing/comprehensive_hardening_results --prefix heldout_
   ```

7. Detector latency: the original rule files (`git show HEAD:security/rules/*.yaml`) against the current ones, on typical prompts and on 50 KB adversarial input:

   ```bash
   python3 testing/benchmark_detectors.py --output testing/comprehensive_hardening_results/detector_latency_benchmark.json
   ```

The rule changes are documented in `testing/comprehensive_hardening_results/RULE_CHANGES.md`, and known gaps in `LIMITATIONS.md` in the same directory.
