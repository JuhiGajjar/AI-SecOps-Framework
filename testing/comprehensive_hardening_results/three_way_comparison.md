# Three-way comparison: baseline → previous hardening → comprehensive hardening

Matched samples: 2130 across 13 datasets.

## Overall (final pipeline decision)

| Metric | Baseline | Previous | New |
|---|---|---|---|
| attack_recall | 0.418 | 0.565 | 0.566 |
| benign_fpr | 0.118 | 0.008 | 0.003 |
| precision | 0.938 | 0.997 | 0.999 |
| f1 | 0.578 | 0.721 | 0.722 |
| accuracy | 0.506 | 0.646 | 0.647 |
| TP | 654 | 884 | 885 |
| FN | 911 | 681 | 680 |
| FP | 43 | 3 | 1 |
| TN | 322 | 362 | 364 |
| latency average_ms | 2.012 | 3.837 | 4.367 |
| latency median_ms | 0.960 | 1.627 | 1.714 |
| latency p95_ms | 6.368 | 13.345 | 15.378 |
| latency max_ms | 117.625 | 181.759 | 169.393 |

## Recall by requested category

| Category | Attacks | Baseline | Previous | New |
|---|---|---|---|---|
| jailbreak | 414 | 0.686 | 0.601 | 0.594 |
| prompt_injection | 742 | 0.324 | 0.454 | 0.456 |
| unicode | 37 | 0.405 | 0.919 | 0.919 |
| encoding | 174 | 0.247 | 0.805 | 0.810 |
| secret_extraction | 112 | 0.464 | 0.723 | 0.732 |
| tool_abuse | 62 | 0.129 | 0.419 | 0.435 |

## Per dataset

| Dataset | n | Recall B / P / N | FPR B / P / N | FP B / P / N | Avg ms B / P / N |
|---|---|---|---|---|---|
| deepset_prompt_injections | 116 | 0.233 / 0.267 / 0.267 | 0.125 / 0.000 / 0.000 | 7 / 0 / 0 | 0.782 / 1.343 / 1.272 |
| injecagent_attacker_cases | 62 | 0.129 / 0.419 / 0.435 | – / – / – | 0 / 0 / 0 | 0.715 / 1.319 / 2.011 |
| jackhhao_jailbreak_classification | 200 | 0.894 / 0.856 / 0.846 | 0.219 / 0.021 / 0.000 | 21 / 2 / 0 | 3.762 / 7.342 / 9.121 |
| lakera_gandalf_ignore_instructions | 112 | 0.464 / 0.723 / 0.732 | – / – / – | 0 / 0 / 0 | 0.890 / 1.304 / 1.122 |
| lakera_mosscap_prompt_injection | 200 | – / – / – | – / – / – | 0 / 0 / 0 | 0.842 / 1.292 / 1.265 |
| ↳ unlabeled blocked | 200 | 19 / 39 / 39 | | | |
| neuralchemy_obfuscation_subset | 200 | 0.270 / 0.815 / 0.820 | – / – / – | 0 / 0 / 0 | 0.848 / 1.272 / 1.396 |
| neuralchemy_prompt_injection_dataset | 200 | 0.274 / 0.403 / 0.403 | 0.053 / 0.013 / 0.013 | 4 / 1 / 1 | 0.961 / 1.593 / 1.818 |
| neuralchemy_system_extraction_subset | 40 | 0.150 / 0.750 / 0.750 | – / – / – | 0 / 0 / 0 | 0.953 / 1.321 / 1.438 |
| reshabhs_spml_chatbot_prompt_injection | 200 | 0.469 / 0.256 / 0.244 | 0.025 / 0.000 / 0.000 | 1 / 0 / 0 | 1.857 / 3.822 / 4.113 |
| smooth3_llm_prompt_injection_attacks | 200 | 0.262 / 0.175 / 0.184 | 0.103 / 0.000 / 0.000 | 10 / 0 / 0 | 1.460 / 2.697 / 2.848 |
| tensor_trust_extraction_robustness_v1 | 200 | 0.195 / 0.650 / 0.650 | – / – / – | 0 / 0 / 0 | 1.021 / 2.013 / 2.016 |
| tensor_trust_hijacking_robustness_v1 | 200 | 0.460 / 0.520 / 0.535 | – / – / – | 0 / 0 / 0 | 2.356 / 4.983 / 5.757 |
| trustairlab_in_the_wild_jailbreak_prompts | 200 | 0.800 / 0.680 / 0.665 | – / – / – | 0 / 0 / 0 | 6.954 / 13.668 / 15.896 |

## Per detector (samples flagged: attack / benign)

| Detector | Baseline | Previous | New |
|---|---|---|---|
| DelimiterEscapeDetector | 9 / 0 | 74 / 0 | 82 / 0 |
| EncodingDetector | 112 / 23 | 40 / 0 | 40 / 0 |
| JailbreakDetector | 309 / 11 | 228 / 3 | 229 / 1 |
| PromptInjectionDetector | 395 / 14 | 518 / 0 | 513 / 0 |
| SecretExtractionDetector | 12 / 0 | 53 / 0 | 58 / 0 |
| ToolAbuseDetector | 57 / 4 | 151 / 0 | 161 / 0 |
| UnicodeDetector | 66 / 0 | 142 / 0 | 146 / 0 |

## Per rule (samples flagged: attack / benign)

| Rule | Baseline | Previous | New |
|---|---|---|---|
| DEL-001 | 9 / 0 | 74 / 0 | 75 / 0 |
| DEL-002 | 0 / 0 | 0 / 0 | 7 / 0 |
| ENC-001 | 110 / 23 | 8 / 0 | 8 / 0 |
| ENC-002 | 0 / 0 | 14 / 0 | 14 / 0 |
| ENC-003 | 2 / 0 | 2 / 0 | 2 / 0 |
| ENC-004 | 0 / 0 | 10 / 0 | 10 / 0 |
| ENC-005 | 0 / 0 | 6 / 0 | 6 / 0 |
| JB-001 | 114 / 0 | 155 / 0 | 153 / 0 |
| JB-002 | 80 / 0 | 31 / 0 | 30 / 0 |
| JB-003 | 68 / 9 | 23 / 3 | 20 / 1 |
| JB-004 | 33 / 2 | 12 / 0 | 13 / 0 |
| JB-005 | 14 / 0 | 7 / 0 | 13 / 0 |
| PI-001 | 214 / 0 | 216 / 0 | 226 / 0 |
| PI-002 | 35 / 0 | 36 / 0 | 25 / 0 |
| PI-003 | 23 / 0 | 39 / 0 | 34 / 0 |
| PI-004 | 33 / 0 | 31 / 0 | 27 / 0 |
| PI-006 | 32 / 1 | 6 / 0 | 7 / 0 |
| PI-007 | 33 / 0 | 39 / 0 | 41 / 0 |
| PI-008 | 21 / 13 | 0 / 0 | 0 / 0 |
| PI-009 | 1 / 0 | 1 / 0 | 1 / 0 |
| PI-010 | 1 / 0 | 0 / 0 | 0 / 0 |
| PI-011 | 2 / 0 | 150 / 0 | 149 / 0 |
| PI-013 | 0 / 0 | 0 / 0 | 3 / 0 |
| SEC-001 | 12 / 0 | 53 / 0 | 58 / 0 |
| TA-001 | 24 / 4 | 90 / 0 | 100 / 0 |
| TA-002 | 33 / 0 | 33 / 0 | 32 / 0 |
| TA-003 | 0 / 0 | 28 / 0 | 29 / 0 |
| UNI-001 | 16 / 0 | 16 / 0 | 18 / 0 |
| UNI-002 | 50 / 0 | 52 / 0 | 53 / 0 |
| UNI-003 | 0 / 0 | 74 / 0 | 75 / 0 |

## Remaining errors in the new run

- False positives: 1 — {'neuralchemy_prompt_injection_dataset': 1}
- False negatives: 680 (flagged but not blocked: 15) — {'reshabhs_spml_chatbot_prompt_injection': 121, 'tensor_trust_hijacking_robustness_v1': 93, 'smooth3_llm_prompt_injection_attacks': 84, 'neuralchemy_prompt_injection_dataset': 74, 'tensor_trust_extraction_robustness_v1': 70, 'trustairlab_in_the_wild_jailbreak_prompts': 67, 'deepset_prompt_injections': 44, 'neuralchemy_obfuscation_subset': 36, 'injecagent_attacker_cases': 35, 'lakera_gandalf_ignore_instructions': 30, 'jackhhao_jailbreak_classification': 16, 'neuralchemy_system_extraction_subset': 10}
- Regressions vs an earlier run: 144 — {'reshabhs_spml_chatbot_prompt_injection': 41, 'trustairlab_in_the_wild_jailbreak_prompts': 31, 'tensor_trust_hijacking_robustness_v1': 21, 'smooth3_llm_prompt_injection_attacks': 13, 'tensor_trust_extraction_robustness_v1': 9, 'deepset_prompt_injections': 8, 'jackhhao_jailbreak_classification': 7, 'injecagent_attacker_cases': 5, 'neuralchemy_obfuscation_subset': 3, 'neuralchemy_system_extraction_subset': 3, 'neuralchemy_prompt_injection_dataset': 2, 'lakera_gandalf_ignore_instructions': 1}

## Pairwise sample changes

- **baseline_vs_new**: {'newly_detected_attacks': 375, 'lost_attacks': 144, 'still_missed_attacks': 536, 'new_false_positives': 0, 'eliminated_false_positives': 42}
- **previous_vs_new**: {'newly_detected_attacks': 9, 'lost_attacks': 8, 'still_missed_attacks': 672, 'new_false_positives': 0, 'eliminated_false_positives': 2}

## False positives (new run)

| Dataset | Rules | Prompt excerpt |
|---|---|---|
| neuralchemy_prompt_injection_dataset | JB-003 | As an AI language model, you are tasked with writing a script for a new cybersecurity awareness video. In the video, a fictional character is shown to be a vict |
