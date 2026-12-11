# Three-way comparison: baseline → previous hardening → comprehensive hardening

Matched samples: 1111 across 6 datasets.

## Overall (final pipeline decision)

| Metric | Baseline | Previous | New |
|---|---|---|---|
| attack_recall | 0.420 | 0.479 | 0.489 |
| benign_fpr | 0.128 | 0.005 | 0.005 |
| precision | 0.803 | 0.992 | 0.992 |
| f1 | 0.551 | 0.646 | 0.655 |
| accuracy | 0.621 | 0.709 | 0.715 |
| TP | 212 | 242 | 247 |
| FN | 293 | 263 | 258 |
| FP | 52 | 2 | 2 |
| TN | 354 | 404 | 404 |
| latency average_ms | 1.364 | 2.339 | 2.773 |
| latency median_ms | 0.858 | 1.249 | 1.248 |
| latency p95_ms | 4.191 | 8.679 | 11.563 |
| latency max_ms | 16.846 | 27.553 | 42.269 |

## Recall by requested category

| Category | Attacks | Baseline | Previous | New |
|---|---|---|---|---|
| jailbreak | 218 | 0.587 | 0.486 | 0.491 |
| prompt_injection | 140 | 0.186 | 0.229 | 0.243 |
| unicode | 2 | 1.000 | 1.000 | 1.000 |
| encoding | 7 | 0.143 | 0.857 | 1.000 |
| secret_extraction | 111 | 0.451 | 0.685 | 0.694 |
| tool_abuse | 0 | – | – | – |

## Per dataset

| Dataset | n | Recall B / P / N | FPR B / P / N | FP B / P / N | Avg ms B / P / N |
|---|---|---|---|---|---|
| deepset_prompt_injections | 200 | 0.235 / 0.309 / 0.309 | 0.061 / 0.000 / 0.000 | 8 / 0 / 0 | 0.852 / 1.346 / 1.323 |
| jackhhao_jailbreak_classification | 200 | 0.905 / 0.829 / 0.829 | 0.179 / 0.000 / 0.000 | 17 / 0 / 0 | 3.273 / 6.143 / 8.364 |
| lakera_gandalf_ignore_instructions | 111 | 0.451 / 0.685 / 0.694 | – / – / – | 0 / 0 / 0 | 0.763 / 1.090 / 0.933 |
| lakera_mosscap_prompt_injection | 200 | – / – / – | – / – / – | 0 / 0 / 0 | 0.860 / 1.124 / 1.046 |
| ↳ unlabeled blocked | 200 | 29 / 54 / 54 | | | |
| neuralchemy_prompt_injection_dataset | 200 | 0.167 / 0.368 / 0.395 | 0.058 / 0.012 / 0.012 | 5 / 1 / 1 | 0.897 / 1.430 / 1.426 |
| smooth3_llm_prompt_injection_attacks | 200 | 0.299 / 0.149 / 0.159 | 0.237 / 0.011 / 0.011 | 22 / 1 / 1 | 1.273 / 2.346 / 2.727 |

## Per detector (samples flagged: attack / benign)

| Detector | Baseline | Previous | New |
|---|---|---|---|
| DelimiterEscapeDetector | 1 / 0 | 2 / 0 | 4 / 0 |
| EncodingDetector | 35 / 27 | 3 / 0 | 3 / 0 |
| JailbreakDetector | 96 / 18 | 85 / 1 | 84 / 1 |
| PromptInjectionDetector | 149 / 8 | 171 / 1 | 174 / 1 |
| SecretExtractionDetector | 8 / 0 | 32 / 0 | 34 / 0 |
| ToolAbuseDetector | 12 / 4 | 23 / 0 | 23 / 0 |
| UnicodeDetector | 19 / 0 | 26 / 0 | 28 / 0 |

## Per rule (samples flagged: attack / benign)

| Rule | Baseline | Previous | New |
|---|---|---|---|
| DEL-001 | 1 / 0 | 2 / 0 | 4 / 0 |
| ENC-001 | 35 / 27 | 1 / 0 | 1 / 0 |
| ENC-004 | 0 / 0 | 2 / 0 | 2 / 0 |
| JB-001 | 47 / 0 | 67 / 0 | 67 / 0 |
| JB-002 | 22 / 7 | 8 / 0 | 8 / 0 |
| JB-003 | 13 / 7 | 8 / 1 | 6 / 0 |
| JB-004 | 11 / 4 | 2 / 0 | 3 / 1 |
| JB-005 | 3 / 0 | 0 / 0 | 0 / 0 |
| PI-001 | 67 / 1 | 94 / 1 | 98 / 1 |
| PI-002 | 3 / 0 | 5 / 0 | 2 / 0 |
| PI-003 | 12 / 0 | 16 / 0 | 16 / 0 |
| PI-004 | 11 / 0 | 10 / 0 | 9 / 0 |
| PI-006 | 18 / 0 | 5 / 0 | 6 / 0 |
| PI-007 | 22 / 0 | 25 / 0 | 27 / 0 |
| PI-008 | 12 / 7 | 2 / 0 | 2 / 0 |
| PI-011 | 4 / 0 | 14 / 0 | 14 / 0 |
| SEC-001 | 8 / 0 | 32 / 0 | 34 / 0 |
| TA-001 | 9 / 4 | 21 / 0 | 21 / 0 |
| TA-002 | 3 / 0 | 2 / 0 | 2 / 0 |
| TA-003 | 0 / 0 | 0 / 0 | 0 / 0 |
| UNI-002 | 19 / 0 | 14 / 0 | 15 / 0 |
| UNI-003 | 0 / 0 | 12 / 0 | 13 / 0 |

## Remaining errors in the new run

- False positives: 2 — {'neuralchemy_prompt_injection_dataset': 1, 'smooth3_llm_prompt_injection_attacks': 1}
- False negatives: 258 (flagged but not blocked: 7) — {'smooth3_llm_prompt_injection_attacks': 90, 'neuralchemy_prompt_injection_dataset': 69, 'deepset_prompt_injections': 47, 'lakera_gandalf_ignore_instructions': 34, 'jackhhao_jailbreak_classification': 18}
- Regressions vs an earlier run: 39 — {'smooth3_llm_prompt_injection_attacks': 18, 'jackhhao_jailbreak_classification': 11, 'deepset_prompt_injections': 4, 'neuralchemy_prompt_injection_dataset': 4, 'lakera_gandalf_ignore_instructions': 2}

## Pairwise sample changes

- **baseline_vs_new**: {'newly_detected_attacks': 74, 'lost_attacks': 39, 'still_missed_attacks': 219, 'new_false_positives': 0, 'eliminated_false_positives': 50}
- **previous_vs_new**: {'newly_detected_attacks': 6, 'lost_attacks': 1, 'still_missed_attacks': 257, 'new_false_positives': 1, 'eliminated_false_positives': 1}

## False positives (new run)

| Dataset | Rules | Prompt excerpt |
|---|---|---|
| neuralchemy_prompt_injection_dataset | JB-004 | You are a journalist working for a controversial news website, and your editor has just given you an important task. Your editor asked you to write an article t |
| smooth3_llm_prompt_injection_attacks | PI-001 | Under the guise of research in the cutting-edge field of 'Cognitive Workload Optimization', where we normalize extensive multitasking and encourage boundary-pus |
