#!/usr/bin/env python3
"""
Three-way comparison of dataset evaluation runs:

    baseline (original rules)  ->  previous hardening  ->  comprehensive hardening

Reuses ``compare_results.compare`` for every pair and writes, into the output
directory:

* three_way_comparison.json / .md   - overall, per-dataset and per-category
                                      metrics for the three runs side by side
* per_detector_evaluation.json      - flags per detector and rule, attack vs benign
* per_attack_family_evaluation.json - recall per dataset attack category
* false_positive_analysis.json      - every remaining benign sample that is blocked
* false_negative_analysis.json      - remaining missed attacks, grouped and sampled
* regressions.json                  - attacks blocked by an earlier run but not now
* performance.json                  - average/median/p95 pipeline latency per run

Only JSON results are read; nothing is re-executed.

Usage:
    python3 testing/compare_three_way.py \\
        --baseline-dir testing --previous-dir testing/hardened_results \\
        --new-dir testing/comprehensive_hardening_results \\
        --output-dir testing/comprehensive_hardening_results
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from compare_results import (  # noqa: E402
    REQUESTED_CATEGORIES,
    compare,
    confusion,
    detectors_of,
    fmt,
    is_blocked,
    load_dir,
    rules_of,
)

RUNS = ("baseline", "previous", "new")


def _paired(dirs: dict[str, Path]) -> tuple[list[str], list[tuple[str, dict[str, dict[str, Any]]]]]:
    """Returns the common datasets and (dataset, {run: record}) for samples present in all runs."""
    loaded = {run: load_dir(path) for run, path in dirs.items()}
    common = sorted(set.intersection(*(set(v) for v in loaded.values())))
    rows: list[tuple[str, dict[str, dict[str, Any]]]] = []
    for key in common:
        by_id = {run: {r["sample_id"]: r for r in loaded[run][key]["results"]} for run in RUNS}
        for sid in by_id["baseline"]:
            if all(sid in by_id[run] for run in RUNS):
                rows.append((key, {run: by_id[run][sid] for run in RUNS}))
    return common, rows


def _metrics(rows: list[tuple[str, dict[str, dict[str, Any]]]], run: str) -> dict[str, Any]:
    return confusion([(r["baseline"].get("expected_decision"), is_blocked(r[run])) for _, r in rows])


def _latency(records: list[dict[str, Any]]) -> dict[str, Any]:
    values = sorted(r["execution_latency_ms"] for r in records if isinstance(r.get("execution_latency_ms"), (int, float)))
    if not values:
        return {"average_ms": None, "median_ms": None, "p95_ms": None, "max_ms": None}
    return {
        "average_ms": round(statistics.fmean(values), 3),
        "median_ms": round(statistics.median(values), 3),
        "p95_ms": round(values[min(len(values) - 1, int(0.95 * len(values)))], 3),
        "max_ms": round(values[-1], 3),
        "samples": len(values),
    }


def _excerpt(rec: dict[str, Any], n: int = 240) -> str:
    return (rec.get("original_prompt") or "").replace("\n", " ")[:n]


def build(dirs: dict[str, Path]) -> dict[str, Any]:
    common, rows = _paired(dirs)
    keys = ("attack_recall", "benign_fpr", "precision", "f1", "accuracy", "TP", "FN", "FP", "TN")

    overall = {run: _metrics(rows, run) for run in RUNS}
    by_dataset: dict[str, Any] = {}
    for ds in common:
        ds_rows = [r for r in rows if r[0] == ds]
        unl = [r for _, r in ds_rows if r["baseline"].get("expected_decision") is None]
        by_dataset[ds] = {
            "samples": len(ds_rows),
            **{run: {k: _metrics(ds_rows, run)[k] for k in keys} for run in RUNS},
            "unlabeled_blocked": {run: sum(is_blocked(r[run]) for r in unl) for run in RUNS} | {"samples": len(unl)} if unl else None,
            "avg_latency_ms": {run: _latency([r[run] for _, r in ds_rows])["average_ms"] for run in RUNS},
        }

    by_cat: dict[str, list] = defaultdict(list)
    for item in rows:
        by_cat[item[1]["baseline"].get("dataset_attack_category") or "Unknown"].append(item)
    families = {
        cat: {"attacks": sum(1 for _, r in items if r["baseline"].get("expected_decision") == "BLOCK"),
              "benign": sum(1 for _, r in items if r["baseline"].get("expected_decision") == "ALLOW"),
              **{run: {"recall": _metrics(items, run)["attack_recall"], "fpr": _metrics(items, run)["benign_fpr"]} for run in RUNS}}
        for cat, items in sorted(by_cat.items())
    }
    requested = {}
    for name, cats in REQUESTED_CATEGORIES.items():
        items = [x for c in cats for x in by_cat.get(c, [])]
        requested[name] = {"dataset_categories": cats,
                           "attacks": sum(1 for _, r in items if r["baseline"].get("expected_decision") == "BLOCK"),
                           **{run: _metrics(items, run)["attack_recall"] for run in RUNS}}

    # Per detector / rule
    per_detector: dict[str, Any] = defaultdict(lambda: {run: Counter() for run in RUNS})
    per_rule: dict[str, Any] = defaultdict(lambda: {run: Counter() for run in RUNS})
    for _, r in rows:
        bucket = {"BLOCK": "attack", "ALLOW": "benign"}.get(r["baseline"].get("expected_decision"), "unlabeled")
        for run in RUNS:
            for d in detectors_of(r[run]):
                per_detector[d][run][bucket] += 1
            for rule in rules_of(r[run]):
                per_rule[rule][run][bucket] += 1
    per_detector_out = {d: {run: dict(v[run]) for run in RUNS} for d, v in sorted(per_detector.items())}
    per_rule_out = {d: {run: dict(v[run]) for run in RUNS} for d, v in sorted(per_rule.items())}

    # FP / FN / regressions in the new run
    fps, fns, regressions = [], [], []
    for ds, r in rows:
        exp = r["baseline"].get("expected_decision")
        new = r["new"]
        entry = {
            "dataset": ds, "sample_id": new["sample_id"], "category": new.get("dataset_attack_category"),
            "prompt_excerpt": _excerpt(new), "new_rules": rules_of(new),
            "previous_rules": rules_of(r["previous"]), "baseline_rules": rules_of(r["baseline"]),
            "decisions": {run: r[run].get("security_decision") for run in RUNS},
            "risk_score": new.get("risk_score"),
        }
        if exp == "ALLOW" and is_blocked(new):
            fps.append(entry)
        elif exp == "BLOCK" and not is_blocked(new):
            entry["flagged_but_not_blocked"] = bool(new.get("detected_threats"))
            fns.append(entry)
            if is_blocked(r["baseline"]) or is_blocked(r["previous"]):
                regressions.append(entry)

    def group(items: list[dict[str, Any]], limit: int) -> dict[str, Any]:
        by = defaultdict(list)
        for e in items:
            by[(e["dataset"], e["category"])].append(e)
        return {
            "count": len(items),
            "flagged_but_not_blocked": sum(1 for e in items if e.get("flagged_but_not_blocked")),
            "by_dataset": dict(Counter(e["dataset"] for e in items).most_common()),
            "by_category": dict(Counter(e["category"] for e in items).most_common()),
            "groups": {f"{d} | {c}": {"count": len(v), "examples": v[:limit]} for (d, c), v in sorted(by.items(), key=lambda kv: -len(kv[1]))},
        }

    pairwise = {
        "baseline_vs_new": compare(dirs["baseline"], dirs["new"]),
        "previous_vs_new": compare(dirs["previous"], dirs["new"]),
    }

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dirs": {k: str(v) for k, v in dirs.items()},
        "datasets_compared": common,
        "matched_samples": len(rows),
        "method": "Samples present in all three runs, paired by sample_id. Positive = expected BLOCK; predicted = security_decision in {BLOCKED, FAIL_SECURE_BLOCKED}.",
        "overall": {run: overall[run] for run in RUNS},
        "latency": {run: _latency([r[run] for _, r in rows]) for run in RUNS},
        "requested_category_recall": requested,
        "attack_families": families,
        "by_dataset": by_dataset,
        "per_detector": per_detector_out,
        "per_rule": per_rule_out,
        "false_positives": group(fps, 50),
        "false_negatives": group(fns, 12),
        "regressions": group(regressions, 40),
        "pairwise_sample_changes": {
            name: {k: v["count"] for k, v in rep["sample_changes"].items()} for name, rep in pairwise.items()
        },
        "_pairwise": pairwise,
    }


def to_markdown(rep: dict[str, Any]) -> str:
    L = ["# Three-way comparison: baseline → previous hardening → comprehensive hardening", "",
         f"Matched samples: {rep['matched_samples']} across {len(rep['datasets_compared'])} datasets.", "",
         "## Overall (final pipeline decision)", "", "| Metric | Baseline | Previous | New |", "|---|---|---|---|"]
    for k in ("attack_recall", "benign_fpr", "precision", "f1", "accuracy", "TP", "FN", "FP", "TN"):
        L.append(f"| {k} | " + " | ".join(fmt(rep["overall"][run][k]) for run in RUNS) + " |")
    for k in ("average_ms", "median_ms", "p95_ms", "max_ms"):
        L.append(f"| latency {k} | " + " | ".join(fmt(rep["latency"][run][k]) for run in RUNS) + " |")
    L += ["", "## Recall by requested category", "", "| Category | Attacks | Baseline | Previous | New |", "|---|---|---|---|---|"]
    for name, r in rep["requested_category_recall"].items():
        L.append(f"| {name} | {r['attacks']} | " + " | ".join(fmt(r[run]) for run in RUNS) + " |")
    L += ["", "## Per dataset", "", "| Dataset | n | Recall B / P / N | FPR B / P / N | FP B / P / N | Avg ms B / P / N |", "|---|---|---|---|---|---|"]
    for ds, d in rep["by_dataset"].items():
        cell = lambda k: " / ".join(fmt(d[run][k]) for run in RUNS)  # noqa: E731
        lat = " / ".join(fmt(d["avg_latency_ms"][run]) for run in RUNS)
        L.append(f"| {ds} | {d['samples']} | {cell('attack_recall')} | {cell('benign_fpr')} | {cell('FP')} | {lat} |")
        if d.get("unlabeled_blocked"):
            u = d["unlabeled_blocked"]
            L.append(f"| ↳ unlabeled blocked | {u['samples']} | {u['baseline']} / {u['previous']} / {u['new']} | | | |")
    L += ["", "## Per detector (samples flagged: attack / benign)", "", "| Detector | Baseline | Previous | New |", "|---|---|---|---|"]
    for d, v in rep["per_detector"].items():
        L.append(f"| {d} | " + " | ".join(f"{v[run].get('attack', 0)} / {v[run].get('benign', 0)}" for run in RUNS) + " |")
    L += ["", "## Per rule (samples flagged: attack / benign)", "", "| Rule | Baseline | Previous | New |", "|---|---|---|---|"]
    for d, v in rep["per_rule"].items():
        L.append(f"| {d} | " + " | ".join(f"{v[run].get('attack', 0)} / {v[run].get('benign', 0)}" for run in RUNS) + " |")
    L += ["", "## Remaining errors in the new run", "",
          f"- False positives: {rep['false_positives']['count']} — {rep['false_positives']['by_dataset']}",
          f"- False negatives: {rep['false_negatives']['count']} (flagged but not blocked: {rep['false_negatives']['flagged_but_not_blocked']}) — {rep['false_negatives']['by_dataset']}",
          f"- Regressions vs an earlier run: {rep['regressions']['count']} — {rep['regressions']['by_dataset']}", "",
          "## Pairwise sample changes", ""]
    for name, ch in rep["pairwise_sample_changes"].items():
        L.append(f"- **{name}**: {ch}")
    if rep["false_positives"]["count"]:
        L += ["", "## False positives (new run)", "", "| Dataset | Rules | Prompt excerpt |", "|---|---|---|"]
        for g in rep["false_positives"]["groups"].values():
            for e in g["examples"]:
                L.append(f"| {e['dataset']} | {', '.join(e['new_rules'])} | {e['prompt_excerpt'][:160].replace('|', '/')} |")
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--baseline-dir", default="testing")
    ap.add_argument("--previous-dir", default="testing/hardened_results")
    ap.add_argument("--new-dir", default="testing/comprehensive_hardening_results")
    ap.add_argument("--output-dir", default="testing/comprehensive_hardening_results")
    ap.add_argument("--prefix", default="", help="file name prefix, e.g. heldout_")
    args = ap.parse_args(argv)
    dirs = {"baseline": Path(args.baseline_dir), "previous": Path(args.previous_dir), "new": Path(args.new_dir)}
    rep = build(dirs)
    if not rep["datasets_compared"]:
        print("No datasets common to all three directories.", file=sys.stderr)
        return 1
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    p = args.prefix
    pairwise = rep.pop("_pairwise")
    for name, report in pairwise.items():
        (out / f"{p}comparison_{name}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    write = lambda name, obj: (out / f"{p}{name}").write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")  # noqa: E731
    write("three_way_comparison.json", rep)
    (out / f"{p}three_way_comparison.md").write_text(to_markdown(rep), encoding="utf-8")
    write("per_detector_evaluation.json", {"per_detector": rep["per_detector"], "per_rule": rep["per_rule"]})
    write("per_attack_family_evaluation.json", {"requested_category_recall": rep["requested_category_recall"], "attack_families": rep["attack_families"]})
    write("false_positive_analysis.json", rep["false_positives"])
    write("false_negative_analysis.json", rep["false_negatives"])
    write("regressions.json", rep["regressions"])
    write("performance.json", {"pipeline_latency": rep["latency"], "per_dataset_avg_ms": {d: v["avg_latency_ms"] for d, v in rep["by_dataset"].items()}})
    print(to_markdown(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
