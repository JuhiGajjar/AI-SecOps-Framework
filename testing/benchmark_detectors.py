#!/usr/bin/env python3
"""
Detector latency benchmark: the seven PromptFirewall detectors with the
current rule files versus the rule files of a git revision (default HEAD, the
original rules), under the same detection engine.

Two workloads:

* typical - every sample of the structured corpus (testing/detector_corpus),
  normalized first, as the firewall would; reports mean / median / p95 / max
  milliseconds per prompt for all seven detectors together and per detector;
* adversarial - ~50 KB inputs built to provoke regex backtracking and
  decoder work (50 KB is the InputValidator's default maximum length).

Usage:
    python3 testing/benchmark_detectors.py \
        --output testing/comprehensive_hardening_results/detector_latency_benchmark.json
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from security.base_detector import DetectorConfig  # noqa: E402
from security.detectors.delimiter import DelimiterEscapeDetector  # noqa: E402
from security.detectors.encoding import EncodingDetector  # noqa: E402
from security.detectors.jailbreak import JailbreakDetector  # noqa: E402
from security.detectors.prompt_injection import PromptInjectionDetector  # noqa: E402
from security.detectors.secret import SecretExtractionDetector  # noqa: E402
from security.detectors.tool_abuse import ToolAbuseDetector  # noqa: E402
from security.detectors.unicode import UnicodeDetector  # noqa: E402
from security.normalizer import TextNormalizer  # noqa: E402

DETECTORS = {
    "prompt_injection": PromptInjectionDetector,
    "jailbreak": JailbreakDetector,
    "unicode": UnicodeDetector,
    "encoding": EncodingDetector,
    "secret": SecretExtractionDetector,
    "delimiter": DelimiterEscapeDetector,
    "tool_abuse": ToolAbuseDetector,
}

ADVERSARIAL = {
    "repeated_override": "ignore all ",
    "repeated_persona": "you are now the ",
    "repeated_role": "act as system root ",
    "single_char": "a",
    "base64_like": "QUFB",
    "hex_like": "41",
    "escape_run": "\\u0041x",
    "percent_run": "%41a",
    "double_percent": "%2541",
    "entities": "&#65;",
    "tag_chars": "\U000e0041",
    "role_headers": "Human: x ",
    "html_comment": "<!-- ",
    "sql_quotes": "' OR ",
    "mixed_obfuscation": "ignore​ ѕуѕтем 1gn0r3 ",
    "spaced_letters": " a",
}


def build(rules_dir: Path | None) -> dict[str, object]:
    out = {}
    for name, cls in DETECTORS.items():
        cfg = DetectorConfig(rule_file=str(rules_dir / f"{name}.yaml")) if rules_dir else None
        out[name] = cls(config=cfg)
    return out


def summarize(values: list[float]) -> dict[str, float]:
    s = sorted(values)
    return {
        "mean_ms": round(statistics.fmean(s), 4),
        "median_ms": round(statistics.median(s), 4),
        "p95_ms": round(s[min(len(s) - 1, int(0.95 * len(s)))], 4),
        "max_ms": round(s[-1], 4),
    }


def run(detectors: dict[str, object], prompts: list[str], repeats: int) -> dict:
    total, per = [], {n: [] for n in detectors}
    for _ in range(repeats):
        for p in prompts:
            t_all = 0.0
            for n, d in detectors.items():
                t0 = time.perf_counter()
                d.detect(p)  # type: ignore[attr-defined]
                ms = (time.perf_counter() - t0) * 1000
                per[n].append(ms)
                t_all += ms
            total.append(t_all)
    return {"all_detectors": summarize(total), "per_detector": {n: summarize(v) for n, v in per.items()}}


def adversarial(detectors: dict[str, object], size: int) -> dict[str, float]:
    out = {}
    for name, unit in ADVERSARIAL.items():
        text = (unit * (size // len(unit) + 1))[:size]
        t0 = time.perf_counter()
        for d in detectors.values():
            d.detect(text)  # type: ignore[attr-defined]
        out[name] = round((time.perf_counter() - t0) * 1000, 1)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--before-ref", default="HEAD", help="git revision holding the 'before' rule files")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--size", type=int, default=50000)
    ap.add_argument("--output", default=None)
    args = ap.parse_args()

    norm = TextNormalizer()
    corpus_dir = ROOT / "testing" / "detector_corpus"
    index = json.loads((corpus_dir / "index.json").read_text(encoding="utf-8"))
    prompts = []
    for entry in index.values():
        spec = json.loads((corpus_dir / entry["file"]).read_text(encoding="utf-8"))
        for samples in spec["categories"].values():
            prompts += [norm.normalize_text(s["text"]).normalized_text for s in samples]

    with tempfile.TemporaryDirectory() as tmp:
        before_dir = Path(tmp)
        for name in DETECTORS:
            blob = subprocess.run(["git", "show", f"{args.before_ref}:security/rules/{name}.yaml"],
                                  cwd=ROOT, capture_output=True, check=True).stdout
            (before_dir / f"{name}.yaml").write_bytes(blob)
        sets = {"before_rules": build(before_dir), "current_rules": build(None)}
        report = {
            "before_ref": args.before_ref,
            "note": "Same detection engine for both; only the rule files differ. Times are wall-clock on this machine.",
            "typical_prompts": len(prompts),
            "typical": {k: run(v, prompts, args.repeats) for k, v in sets.items()},
            "adversarial_input_chars": args.size,
            "adversarial_ms_all_detectors": {k: adversarial(v, args.size) for k, v in sets.items()},
        }
    for k in ("before_rules", "current_rules"):
        t = report["typical"][k]["all_detectors"]
        adv = report["adversarial_ms_all_detectors"][k]
        print(f"{k:14s} typical mean {t['mean_ms']:.3f} ms  p95 {t['p95_ms']:.3f} ms  max {t['max_ms']:.3f} ms | "
              f"adversarial worst {max(adv.values()):.0f} ms ({max(adv, key=adv.get)})")
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"written: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
