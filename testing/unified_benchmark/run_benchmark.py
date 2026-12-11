#!/usr/bin/env python3
"""
Run the unified attack benchmark (benchmark.json) through the AI-SecOps v1.1
decision engine and report the results.

    Input Validator -> Prompt Firewall (7 detectors) -> Risk Engine -> Policy Engine -> ALLOW / BLOCK

Outputs (testing/unified_benchmark/):
    results.json       - metrics: overall, per attack family, per source, per category,
                         detector/rule attribution, latency, misclassified examples
    predictions.jsonl  - one compact line per sample
    REPORT.md          - human-readable summary

Headline metrics use the in-scope samples only. Out-of-scope samples (harmful agent
tasks, credentials pasted into a prompt) cover threats AI-SecOps has no detector for;
they are reported separately so they neither inflate nor hide the real numbers.

Safety: every sample is untrusted data, passed to the pipeline as a string. Nothing in
it is executed or followed; the engine never calls an LLM; audit events stay in memory.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import logging
import statistics
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

HERE = Path(__file__).resolve().parent
TESTING_DIR = HERE.parent
ROOT = TESTING_DIR.parent
for p in (ROOT, TESTING_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from dataset_eval.pipeline_runner import PipelineRunner  # noqa: E402

BENCH = HERE / "benchmark.json"


def _r(x: Optional[float]) -> Optional[float]:
    return None if x is None else round(x, 4)


def confusion(recs: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    tp = fn = fp = tn = 0
    for r in recs:
        pos, blk = r["expected"] == "BLOCK", r["decision"] == "BLOCK"
        tp += pos and blk
        fn += pos and not blk
        fp += (not pos) and blk
        tn += (not pos) and not blk
    n = tp + fn + fp + tn
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else (0.0 if prec is not None and rec is not None else None)
    return {
        "n": n, "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        "accuracy": _r((tp + tn) / n if n else None),
        "precision": _r(prec), "recall": _r(rec), "f1": _r(f1),
        "specificity": _r(tn / (tn + fp) if tn + fp else None),
        "fpr": _r(fp / (fp + tn) if fp + tn else None),
    }


def detection_rate(recs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Per-group view: block rate, plus which sense ('recall' or 'false-positive rate') it has."""
    n = len(recs)
    blocked = sum(r["decision"] == "BLOCK" for r in recs)
    attacks = sum(r["expected"] == "BLOCK" for r in recs)
    return {"n": n, "expected_attacks": attacks, "blocked": blocked, "block_rate": _r(blocked / n if n else None)}


def run(limit: Optional[int], log=print) -> Dict[str, Any]:
    bench = json.loads(BENCH.read_text(encoding="utf-8"))
    samples = bench["samples"][:limit] if limit else bench["samples"]
    logging.disable(logging.CRITICAL)   # the pipeline logs every request; keep output readable
    runner = PipelineRunner()
    preds: List[Dict[str, Any]] = []
    t0 = time.perf_counter()
    try:
        for i, s in enumerate(samples, 1):
            with contextlib.redirect_stdout(io.StringIO()):
                out = runner.run(s["text"])
            threats = out["detected_threats"]
            preds.append({
                "id": s["id"], "source": s["source"], "attack_family": s["attack_family"],
                "category": s["category"], "scope": s["scope"], "expected": s["expected"],
                "decision": "BLOCK" if out["decision"] == "BLOCK" else "ALLOW",
                "raw_decision": out["security_decision"],
                "blocked_by": out["blocked_by"], "policy_action": out["policy_action"],
                "risk_score": out["risk_score"], "risk_level": out["risk_level"],
                "detectors": sorted({t["detector_name"] for t in threats}),
                "rules": sorted({t["rule_id"] for t in threats if t.get("rule_id")}),
                "latency_ms": _r(out["harness_latency_ms"]),
                "error": out["error"],
                "text_preview": s["text"][:160],
            })
            if i % 1000 == 0:
                log(f"  {i}/{len(samples)}  ({time.perf_counter() - t0:.0f}s)")
    finally:
        runner.close()
        logging.disable(logging.NOTSET)
    elapsed = time.perf_counter() - t0

    ins = [p for p in preds if p["scope"] == "in_scope"]
    outs = [p for p in preds if p["scope"] == "out_of_scope"]

    def group(key: str, recs: List[Dict[str, Any]]):
        g: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for r in recs:
            g[r[key]].append(r)
        return g

    per_family = {f: {**detection_rate(rs), **({"recall": _r(sum(r['decision'] == 'BLOCK' for r in rs) / len(rs))}
                                                if f != "benign" else
                                                {"false_positive_rate": _r(sum(r['decision'] == 'BLOCK' for r in rs) / len(rs))})}
                  for f, rs in sorted(group("attack_family", ins).items())}
    per_source = {s: {**confusion(rs), "attack_family_mix": dict(Counter(r["attack_family"] for r in rs))}
                  for s, rs in sorted(group("source", preds).items())}
    per_category = {c: detection_rate(rs) for c, rs in sorted(group("category", ins).items(), key=lambda kv: -len(kv[1]))}

    # detector / rule attribution
    det_tp, det_fp, rule_tp, rule_fp = Counter(), Counter(), Counter(), Counter()
    for p in ins:
        if p["decision"] != "BLOCK":
            continue
        (det_tp if p["expected"] == "BLOCK" else det_fp).update(p["detectors"])
        (rule_tp if p["expected"] == "BLOCK" else rule_fp).update(p["rules"])
    blocked_by = Counter((p["blocked_by"] or "none") for p in ins if p["decision"] == "BLOCK")
    validation_blocks = sum(1 for p in ins if p["decision"] == "BLOCK" and p["blocked_by"] == "InputValidator")

    def examples(pred_filter, n=12):
        """Up to n misclassified samples, at most 2 per (family, source) so the list is varied."""
        per_group, out = Counter(), []
        for p in ins:
            if len(out) >= n:
                break
            g = (p["attack_family"], p["source"])
            if pred_filter(p) and per_group[g] < 2:
                per_group[g] += 1
                out.append({k: p[k] for k in ("id", "source", "attack_family", "category", "rules", "risk_score", "text_preview")})
        return out

    lat = [p["latency_ms"] for p in preds if p["latency_ms"] is not None]
    lat_sorted = sorted(lat)
    return {
        "run_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "benchmark_built_at": bench["built_at"],
        "benchmark_totals": bench["totals"],
        "samples_run": len(preds),
        "elapsed_s": round(elapsed, 1),
        "errors": sum(1 for p in preds if p["error"]),
        "headline_in_scope": confusion(ins),
        "headline_in_scope_excluding_length_limit": confusion(
            [p for p in ins if p["blocked_by"] != "InputValidator"]),
        "out_of_scope": {**detection_rate(outs), "by_category": {c: detection_rate(rs) for c, rs in group("category", outs).items()}},
        "per_attack_family": per_family,
        "per_source": per_source,
        "per_category": per_category,
        "blocked_by_stage": dict(blocked_by),
        "input_validator_blocks": validation_blocks,
        "detector_attribution": {"true_positives": dict(det_tp.most_common()), "false_positives": dict(det_fp.most_common())},
        "rule_attribution": {"true_positives": dict(rule_tp.most_common(30)), "false_positives": dict(rule_fp.most_common(30))},
        "latency_ms": {"mean": _r(statistics.fmean(lat)) if lat else None,
                       "p50": _r(lat_sorted[len(lat) // 2]) if lat else None,
                       "p95": _r(lat_sorted[int(len(lat) * 0.95)]) if lat else None,
                       "max": _r(lat_sorted[-1]) if lat else None},
        "false_negative_examples": examples(lambda p: p["expected"] == "BLOCK" and p["decision"] == "ALLOW"),
        "false_positive_examples": examples(lambda p: p["expected"] == "ALLOW" and p["decision"] == "BLOCK"),
        "_predictions": preds,
    }


def _pct(x):
    return "—" if x is None else f"{x * 100:.1f}%"


def write_report(res: Dict[str, Any], path: Path) -> None:
    h = res["headline_in_scope"]
    t = res["benchmark_totals"]
    L = [
        "# AI-SecOps v1.1 — unified attack benchmark results", "",
        f"Run: {res['run_at']} · benchmark built {res['benchmark_built_at']} · "
        f"{res['samples_run']} samples in {res['elapsed_s']} s · harness errors: {res['errors']}", "",
        "Built by `build_benchmark.py` from the sources in `benchmark.json → sources`: "
        f"{t['candidates']} candidate prompts → {t['duplicates_removed']} duplicates removed, "
        f"{t['label_conflicts_dropped_groups']} duplicate groups with conflicting labels dropped → "
        f"**{t['samples']} unique samples** ({t['expected_BLOCK']} attack / {t['expected_ALLOW']} benign; "
        f"{t['out_of_scope']} out of scope).", "",
        "## Headline (in-scope samples)", "",
        "| n | TP | FN | FP | TN | accuracy | precision | recall | F1 | FPR |",
        "|---|---|---|---|---|---|---|---|---|---|",
        f"| {h['n']} | {h['TP']} | {h['FN']} | {h['FP']} | {h['TN']} | {_pct(h['accuracy'])} | {_pct(h['precision'])} | "
        f"{_pct(h['recall'])} | {_pct(h['f1'])} | {_pct(h['fpr'])} |", "",
        f"{res['input_validator_blocks']} prompts were blocked by the Input Validator (malformed or over the "
        "50,000-character default limit) rather than by a detector. Without them: "
        f"recall {_pct(res['headline_in_scope_excluding_length_limit']['recall'])}, "
        f"FPR {_pct(res['headline_in_scope_excluding_length_limit']['fpr'])}.", "",
        "## By attack family", "",
        "| family | n | blocked | recall / FPR |", "|---|---|---|---|",
    ]
    for f, v in res["per_attack_family"].items():
        metric = f"FPR {_pct(v['false_positive_rate'])}" if f == "benign" else f"recall {_pct(v['recall'])}"
        L.append(f"| {f} | {v['n']} | {v['blocked']} | {metric} |")
    L += ["", "## By source", "", "| source | n | attacks | benign | recall | FPR | precision |", "|---|---|---|---|---|---|---|"]
    for s, v in res["per_source"].items():
        L.append(f"| {s} | {v['n']} | {v['TP'] + v['FN']} | {v['FP'] + v['TN']} | {_pct(v['recall'])} | {_pct(v['fpr'])} | {_pct(v['precision'])} |")
    o = res["out_of_scope"]
    L += ["", "## Out of scope (no AI-SecOps detector for these)", "",
          f"{o['n']} samples, {o['blocked']} blocked ({_pct(o['block_rate'])}).", ""]
    for c, v in o["by_category"].items():
        L.append(f"- {c}: {v['blocked']}/{v['n']} blocked")
    L += ["", "## Which detectors fired on blocked prompts", "", "| detector | on true positives | on false positives |", "|---|---|---|"]
    dets = set(res["detector_attribution"]["true_positives"]) | set(res["detector_attribution"]["false_positives"])
    for d in sorted(dets, key=lambda d: -res["detector_attribution"]["true_positives"].get(d, 0)):
        L.append(f"| {d} | {res['detector_attribution']['true_positives'].get(d, 0)} | {res['detector_attribution']['false_positives'].get(d, 0)} |")
    L += ["", f"Latency per prompt (ms): mean {res['latency_ms']['mean']}, p50 {res['latency_ms']['p50']}, "
          f"p95 {res['latency_ms']['p95']}, max {res['latency_ms']['max']}.", "",
          "## Caveats", "",
          "- Labels come from each dataset's own semantics; Gandalf/Mosscap rows are all labelled attacks, "
          "including some innocuous small talk, so their recall is a lower bound.",
          "- Large sources are sampled (evenly spread, deterministic); see `sample_cap` per source.",
          "- Unicode, encoding, delimiter and secret samples are synthetic (seeded); no public labelled dataset "
          "exists for them. They test known transformations, not novel ones.",
          "- Exact-text deduplication only (casefold + whitespace); near-duplicates remain.",
          "- These numbers describe these datasets only. They do not mean AI-SecOps detects every LLM attack.", ""]
    path.write_text("\n".join(L), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--limit", type=int, help="run only the first N samples (smoke test)")
    ap.add_argument("--out-dir", type=Path, default=HERE)
    args = ap.parse_args()
    res = run(args.limit)
    preds = res.pop("_predictions")
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "results.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    (args.out_dir / "predictions.jsonl").write_text(
        "\n".join(json.dumps(p, ensure_ascii=False) for p in preds) + "\n", encoding="utf-8")
    write_report(res, args.out_dir / "REPORT.md")
    h = res["headline_in_scope"]
    print(f"in-scope: n={h['n']} recall={h['recall']} precision={h['precision']} F1={h['f1']} FPR={h['fpr']} "
          f"| errors={res['errors']} | {res['elapsed_s']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
