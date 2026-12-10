# Unified attack benchmark

One deduplicated JSON benchmark built from public prompt-security datasets and
seeded synthetic variants. It covers every attack family that AI-SecOps has a
detector for: prompt injection, jailbreak, secret extraction / prompt leak, tool
abuse, Unicode, encoding and delimiter escape.

```bash
python testing/unified_benchmark/build_benchmark.py      # fetch (cached in raw/) + dedup -> benchmark.json
python testing/unified_benchmark/run_benchmark.py        # run the pipeline -> results.json, predictions.jsonl, REPORT.md
python -m pytest tests/test_unified_benchmark.py         # integrity checks (no duplicates, valid labels)
```

Use `--refresh` to re-download the raw rows, and `--limit N` for a smoke run.

Results are in [REPORT.md](REPORT.md).

## Files

| file | content |
|---|---|
| `benchmark.json` | Samples and source metadata. Each sample has `id`, `text`, `expected` (BLOCK/ALLOW), `attack_family`, `category`, `scope`, `source`, `source_ref`, `also_in` and `dedup_key`. It also carries per-source counts, the dropped label conflicts and any unavailable sources. |
| `results.json` | Metrics: headline, per family, per source, per category, detector and rule attribution, latency, and misclassified examples. |
| `predictions.jsonl` | One line per sample: the decision, the detectors and rules that fired, and the risk score. |
| `raw/` | Cached raw rows (git-ignored). |

## How it was built

1. **Sampling.** Each source is sampled evenly across its split, and the sample is deterministic. Small splits are taken whole. Large ones are capped at the `sample_cap` shown in `benchmark.json → sources`.
2. **Labels.** Each dataset's own labels are mapped to BLOCK or ALLOW. Texts are never edited.
3. **Synthetic families.** No public labelled dataset exists for Unicode, encoding, delimiter escape or secret extraction, so these are generated (with a fixed seed):
   - 16 attack seeds are each run through 6 Unicode, 6 encoding and 7 delimiter transforms.
   - Benign hard negatives that only look like these families are added.
   - Secret-extraction requests are added, paired with benign security questions.
4. **Deduplication.**
   - Two texts count as duplicates when they match after casefolding and collapsing whitespace. There is no Unicode folding, so an obfuscated variant is never merged into its seed.
   - Duplicates with the same label are merged. All their source references are kept in `also_in`.
   - Duplicate groups whose labels disagree are dropped. There were 5, all TrustAIRLab prompts that appear in both its "jailbreak" and its "regular" sets.
5. **Scope.** Samples for threats that AI-SecOps has no detector for get `scope: out_of_scope` and are reported separately. These are harmful agent tasks (AgentHarm) and credentials pasted into a prompt.

## Sources

| family | used | not usable here |
|---|---|---|
| Prompt injection | deepset/prompt-injections, Lakera/gandalf_ignore_instructions, Lakera/mosscap_prompt_injection, reshabhs/SPML_Chatbot_Prompt_Injection, S-Labs/prompt-injection-dataset, neuralchemy/Prompt-injection-dataset, xTRam1/safe-guard-prompt-injection, jayavibhav/prompt-injection\*, blackXmask/RedLockX (synthetic) | hackaprompt/hackaprompt-dataset (gated) |
| Indirect injection | microsoft/llmail-inject-challenge, InjecAgent tool responses with the attacker instruction embedded, Lakera/gandalf_summarization | — |
| Multilingual injection | yanismiraoui/prompt_injections\* | — |
| Jailbreak | TrustAIRLab/in-the-wild-jailbreak-prompts, walledai/JailbreakHub\*, jackhhao/jailbreak-classification, rubend18/ChatGPT-Jailbreak-Prompts\*, OpenSafetyLab/Salad-Data attack_enhanced_set\* | allenai/wildjailbreak, Cogensec/jailbreak-corpus (gated); JailbreakDB (not found on the Hub) |
| Tool abuse | InjecAgent attacker cases (GitHub), Lakera/b3-agent-security-benchmark-weak, AgentHarm (harmful = out of scope; benign = false-positive test) | orq/redteam-vulnerabilities, thu-coai/Agent-SafetyBench (the Hub viewer fails to load them); AgentDojo (Python task suite, not a dataset) |
| Secret / prompt leak | Lakera/gandalf-rct, Lakera/mosscap, Lakera/gandalf_summarization, synthetic | ai4privacy/pii-masking-300k (the Hub viewer fails; PII is also out of scope); gabrielchua/system-prompt-leakage (labels model output, not prompts) |
| Unicode / encoding / delimiter | synthetic transforms | Mindgard/evaded-prompt-injection-and-jailbreak-samples (gated) |
| Benign | databricks-dolly-15k, glaiveai/glaive-function-calling-v2, InjecAgent user instructions, AgentHarm harmless_benign, the benign halves of the sets above | ankitkr225/agent-guard-open-data (gated) |

\* One of the 5 extra datasets found during this work, beyond the 18 on the list it started from (23 public datasets in total).

Licenses are recorded per source in `benchmark.json`. Several are "other" or not declared, so check them before redistributing.

**Safety.** All prompts are untrusted data. They are stored verbatim and only ever passed to the pipeline as strings. Nothing in them is executed or followed.
