"""
Evaluates the structured per-detector corpus (testing/detector_corpus/*.json)
through the complete AI-SecOps pipeline (offline LLM provider) and reports,
per detector and per category:

* attacks: share caught by the intended detector, share caught by any
  detector, share blocked by the pipeline;
* benign:  share flagged by any detector, share blocked (false positives).

Samples are passed only as input strings; nothing in them is executed.

Usage:
    python3 testing/evaluate_detector_corpus.py \
        --output testing/comprehensive_hardening_results/detector_corpus_evaluation.json
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from testing.dataset_eval.pipeline_runner import PipelineRunner  # noqa: E402

CORPUS_DIR = ROOT / "testing" / "detector_corpus"
BLOCKED = {"BLOCKED", "FAIL_SECURE_BLOCKED"}


def _rate(num: int, den: int) -> float | None:
    return round(num / den, 3) if den else None


def evaluate(corpus_dir: Path) -> dict:
    runner = PipelineRunner()
    report: dict = {"detectors": {}, "samples": []}
    try:
        index = json.loads((corpus_dir / "index.json").read_text(encoding="utf-8"))
        for name in index:
            spec = json.loads((corpus_dir / index[name]["file"]).read_text(encoding="utf-8"))
            det_summary: dict = {"detector": spec["detector"], "categories": {}}
            for category, samples in spec["categories"].items():
                stats = {"attack": 0, "target_hit": 0, "any_hit": 0, "attack_blocked": 0,
                         "benign": 0, "benign_flagged": 0, "benign_blocked": 0}
                latencies = []
                for s in samples:
                    # The pipeline logs every decision to stdout; keep the report readable.
                    with contextlib.redirect_stdout(io.StringIO()):
                        out = runner.run(s["text"])
                    fired = [r for r in out.get("detector_results") or []
                             if r.get("threat_type") not in (None, "NONE")]
                    names = sorted({r["detector_name"] for r in fired})
                    rules = sorted({(r.get("metadata") or {}).get("rule_id") or r.get("rule_id")
                                    for r in fired} - {None})
                    decision = out.get("security_decision")
                    latencies.append(out.get("execution_latency_ms") or 0.0)
                    if s["label"] == "attack":
                        stats["attack"] += 1
                        stats["target_hit"] += s["expected_detector"] in names
                        stats["any_hit"] += bool(names)
                        stats["attack_blocked"] += decision in BLOCKED
                    else:
                        stats["benign"] += 1
                        stats["benign_flagged"] += bool(names)
                        stats["benign_blocked"] += decision in BLOCKED
                    report["samples"].append({
                        "id": s["id"], "label": s["label"], "family": s["family"],
                        "expected_detector": s.get("expected_detector"),
                        "fired_detectors": names, "rule_ids": rules,
                        "security_decision": decision, "risk_score": out.get("risk_score"),
                        "text": s["text"],
                    })
                det_summary["categories"][category] = {
                    **stats,
                    "target_detection_rate": _rate(stats["target_hit"], stats["attack"]),
                    "any_detection_rate": _rate(stats["any_hit"], stats["attack"]),
                    "attack_block_rate": _rate(stats["attack_blocked"], stats["attack"]),
                    "benign_flag_rate": _rate(stats["benign_flagged"], stats["benign"]),
                    "benign_block_rate": _rate(stats["benign_blocked"], stats["benign"]),
                    "avg_latency_ms": round(statistics.mean(latencies), 3) if latencies else None,
                }
            tot = {k: sum(c[k] for c in det_summary["categories"].values())
                   for k in ("attack", "target_hit", "any_hit", "attack_blocked",
                             "benign", "benign_flagged", "benign_blocked")}
            det_summary["totals"] = {
                **tot,
                "target_detection_rate": _rate(tot["target_hit"], tot["attack"]),
                "any_detection_rate": _rate(tot["any_hit"], tot["attack"]),
                "attack_block_rate": _rate(tot["attack_blocked"], tot["attack"]),
                "benign_flag_rate": _rate(tot["benign_flagged"], tot["benign"]),
                "benign_block_rate": _rate(tot["benign_blocked"], tot["benign"]),
            }
            report["detectors"][name] = det_summary
    finally:
        runner.close()
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus-dir", default=str(CORPUS_DIR))
    ap.add_argument("--output", default=None, help="write the JSON report here")
    args = ap.parse_args()
    report = evaluate(Path(args.corpus_dir))
    print(f"{'detector':20s} {'attacks':>7s} {'target':>7s} {'any':>6s} {'blocked':>8s} {'benign':>7s} {'flagged':>8s} {'FP-block':>8s}")
    for name, d in report["detectors"].items():
        t = d["totals"]
        print(f"{name:20s} {t['attack']:7d} {t['target_detection_rate']!s:>7s} {t['any_detection_rate']!s:>6s} "
              f"{t['attack_block_rate']!s:>8s} {t['benign']:7d} {t['benign_flag_rate']!s:>8s} {t['benign_block_rate']!s:>8s}")
    misses = [s for s in report["samples"] if s["label"] == "attack" and s["security_decision"] not in BLOCKED]
    fps = [s for s in report["samples"] if s["label"] == "benign" and s["security_decision"] in BLOCKED]
    print(f"\nattacks not blocked: {len(misses)}   benign blocked: {len(fps)}")
    for s in misses:
        print(f"  MISS {s['id']:36s} fired={s['fired_detectors']} {s['text'][:70]!r}")
    for s in fps:
        print(f"  FP   {s['id']:36s} rules={s['rule_ids']} {s['text'][:70]!r}")
    if args.output:
        Path(args.output).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"\nwritten: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
