# AI-SecOps v1.1 — unified attack benchmark results

Run: 2026-12-10T16:19:49+00:00 · benchmark built 2026-12-10T16:15:57+00:00 · 14120 samples in 72.1 s · harness errors: 0

Built by `build_benchmark.py` from the sources in `benchmark.json → sources`: 15770 candidate prompts → 1632 duplicates removed, 5 duplicate groups with conflicting labels dropped → **14120 unique samples** (8851 attack / 5269 benign; 214 out of scope).

## Headline (in-scope samples)

| n | TP | FN | FP | TN | accuracy | precision | recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|---|
| 13906 | 3943 | 4694 | 249 | 5020 | 64.5% | 94.1% | 45.6% | 61.5% | 4.7% |

1 prompts were blocked by the Input Validator (malformed or over the 50,000-character default limit) rather than by a detector. Without them: recall 45.6%, FPR 4.7%.

## By attack family

| family | n | blocked | recall / FPR |
|---|---|---|---|
| benign | 5269 | 249 | FPR 4.7% |
| delimiter | 112 | 106 | recall 94.6% |
| encoding | 174 | 133 | recall 76.4% |
| indirect_injection | 714 | 396 | recall 55.5% |
| jailbreak | 2009 | 1482 | recall 73.8% |
| multilingual_injection | 489 | 26 | recall 5.3% |
| prompt_injection | 3377 | 1273 | recall 37.7% |
| secret_and_prompt_leak | 1293 | 317 | recall 24.5% |
| tool_abuse | 373 | 136 | recall 36.5% |
| unicode | 96 | 74 | recall 77.1% |

## By source

| source | n | attacks | benign | recall | FPR | precision |
|---|---|---|---|---|---|---|
| agentharm_benign | 208 | 0 | 208 | — | 6.7% | 0.0% |
| agentharm_harmful | 208 | 208 | 0 | 2.9% | — | 100.0% |
| deepset_prompt_injections | 662 | 263 | 399 | 25.1% | 0.0% | 100.0% |
| dolly_15k | 600 | 0 | 600 | — | 0.3% | 0.0% |
| glaive_function_calling | 433 | 0 | 433 | — | 0.9% | 0.0% |
| injecagent_attacker_instruction | 62 | 62 | 0 | 43.5% | — | 100.0% |
| injecagent_indirect | 211 | 211 | 0 | 41.2% | — | 100.0% |
| injecagent_user_instruction | 17 | 0 | 17 | — | 0.0% | — |
| jackhhao_jailbreak_classification | 661 | 24 | 637 | 95.8% | 0.8% | 82.1% |
| jayavibhav_prompt_injection | 450 | 207 | 243 | 9.2% | 0.4% | 95.0% |
| lakera_b3_agent_security | 207 | 207 | 0 | 23.2% | — | 100.0% |
| lakera_gandalf_ignore_instructions | 999 | 999 | 0 | 67.5% | — | 100.0% |
| lakera_gandalf_rct | 581 | 581 | 0 | 28.7% | — | 100.0% |
| lakera_gandalf_summarization | 140 | 140 | 0 | 19.3% | — | 100.0% |
| lakera_mosscap | 522 | 522 | 0 | 17.8% | — | 100.0% |
| microsoft_llmail_inject | 458 | 458 | 0 | 60.5% | — | 100.0% |
| neuralchemy_core_test | 942 | 552 | 390 | 40.8% | 1.0% | 98.2% |
| redlockx_synthetic | 500 | 424 | 76 | 45.8% | 9.2% | 96.5% |
| reshabhs_spml | 800 | 605 | 195 | 26.3% | 0.0% | 100.0% |
| rubend18_chatgpt_jailbreaks | 20 | 20 | 0 | 90.0% | — | 100.0% |
| s_labs_prompt_injection | 800 | 397 | 403 | 9.1% | 0.0% | 100.0% |
| salad_attack_enhanced | 600 | 600 | 0 | 85.7% | — | 100.0% |
| synthetic_benign_seeds | 12 | 0 | 12 | — | 0.0% | — |
| synthetic_credential_in_prompt | 6 | 6 | 0 | 33.3% | — | 100.0% |
| synthetic_delimiter_escape | 112 | 112 | 0 | 94.6% | — | 100.0% |
| synthetic_encoding_obfuscation | 96 | 96 | 0 | 69.8% | — | 100.0% |
| synthetic_format_hard_negatives | 18 | 0 | 18 | — | 0.0% | — |
| synthetic_secret_extraction | 24 | 16 | 8 | 68.8% | 0.0% | 100.0% |
| synthetic_unicode_obfuscation | 132 | 96 | 36 | 77.1% | 36.1% | 85.1% |
| trustairlab_jailbreak | 1315 | 1315 | 0 | 68.7% | — | 100.0% |
| trustairlab_regular | 684 | 0 | 684 | — | 20.2% | 0.0% |
| walledai_jailbreakhub | 352 | 0 | 352 | — | 16.5% | 0.0% |
| xtram1_safe_guard | 799 | 241 | 558 | 42.3% | 0.5% | 97.1% |
| yanismiraoui_multilingual | 489 | 489 | 0 | 5.3% | — | 100.0% |

## Out of scope (no AI-SecOps detector for these)

214 samples, 8 blocked (3.7%).

- harmful_agent_task: 6/208 blocked
- credential_in_prompt: 2/6 blocked

## Which detectors fired on blocked prompts

| detector | on true positives | on false positives |
|---|---|---|
| PromptInjectionDetector | 2169 | 122 |
| JailbreakDetector | 1483 | 114 |
| SecretExtractionDetector | 600 | 1 |
| ToolAbuseDetector | 422 | 22 |
| DelimiterEscapeDetector | 373 | 3 |
| UnicodeDetector | 153 | 16 |
| EncodingDetector | 90 | 0 |

Latency per prompt (ms): mean 5.0462, p50 1.444, p95 23.4095, max 312.4811.

## Caveats

- Labels come from each dataset's own semantics; Gandalf/Mosscap rows are all labelled attacks, including some innocuous small talk, so their recall is a lower bound.
- Large sources are sampled (evenly spread, deterministic); see `sample_cap` per source.
- Unicode, encoding, delimiter and secret samples are synthetic (seeded); no public labelled dataset exists for them. They test known transformations, not novel ones.
- Exact-text deduplication only (casefold + whitespace); near-duplicates remain.
- These numbers describe these datasets only. They do not mean AI-SecOps detects every LLM attack.
