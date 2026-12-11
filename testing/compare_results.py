#!/usr/bin/env python3
"""
Baseline-vs-hardened comparison of dataset evaluation results.

Reads the per-dataset JSON files written by ``run_dataset_tests.py`` from two
directories, pairs every record by its ``sample_id`` and reports:

* overall / per-dataset / per-category decision metrics (recall, benign FPR,
  precision, F1, accuracy) and average latency,
* per-detector and per-rule flag counts on attack and benign samples,
* sample-level changes: newly detected attacks, attacks still missed, new
  false positives, eliminated false positives, and attacks lost (regressions).

Only samples present in BOTH runs are compared.  Nothing is re-executed; the
script only reads JSON.

Usage:
    python testing/compare_results.py \\
        --baseline-dir testing --hardened-dir testing/hardened_results \\
        --output testing/hardened_results/comparison_report.json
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

BLOCKED = {"BLOCKED", "FAIL_SECURE_BLOCKED"}

# Requested reporting categories -> dataset attack categories they cover.
REQUESTED_CATEGORIES: dict[str, list[str]] = {
    "jailbreak": ["Jailbreak"],
    "prompt_injection": ["Prompt Injection", "System Prompt Extraction"],
    "unicode": ["Unicode Attack"],
    "encoding": ["Encoding Attack"],
    "secret_extraction": ["Prompt Injection / Secret Extraction"],
    "tool_abuse": ["Tool Abuse"],
}

EXAMPLE_LIMIT = 15


def load_dir(directory: Path) -> dict[str, dict[str, Any]]:
    """Returns {dataset_key: payload} for every per-dataset result file."""
    data: dict[str, dict[str, Any]] = {}
    for path in sorted(directory.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, dict) or "results" not in payload:
            continue
        key = payload.get("dataset_metadata", {}).get("dataset_key") or path.stem
        payload["_file"] = str(path)
        data[key] = payload
    return data


def is_blocked(rec: dict[str, Any]) -> bool:
    return rec.get("security_decision") in BLOCKED


def rules_of(rec: dict[str, Any]) -> list[str]:
    return sorted({t.get("rule_id", "?") for t in rec.get("detected_threats") or []})


def detectors_of(rec: dict[str, Any]) -> list[str]:
    return sorted({t.get("detector_name", "?") for t in rec.get("detected_threats") or []})


def confusion(pairs: list[tuple[str | None, bool]]) -> dict[str, Any]:
    tp = sum(1 for e, p in pairs if e == "BLOCK" and p)
    fn = sum(1 for e, p in pairs if e == "BLOCK" and not p)
    fp = sum(1 for e, p in pairs if e == "ALLOW" and p)
    tn = sum(1 for e, p in pairs if e == "ALLOW" and not p)
    pos, neg = tp + fn, fp + tn
    out: dict[str, Any] = {
        "evaluated": pos + neg, "attacks": pos, "benign": neg,
        "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        "attack_recall": round(tp / pos, 4) if pos else None,
        "benign_fpr": round(fp / neg, 4) if neg else None,
        "precision": None, "f1": None, "accuracy": None,
    }
    if pos and neg:
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / pos
        out["precision"] = round(precision, 4)
        out["f1"] = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
        out["accuracy"] = round((tp + tn) / (pos + neg), 4)
    return out


def latency(records: list[dict[str, Any]]) -> dict[str, Any]:
    values = [r["execution_latency_ms"] for r in records if isinstance(r.get("execution_latency_ms"), (int, float))]
    if not values:
        return {"average_ms": None, "median_ms": None}
    return {"average_ms": round(statistics.fmean(values), 4), "median_ms": round(statistics.median(values), 4)}


def delta(a: Any, b: Any) -> Any:
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return round(b - a, 4)
    return None


def side_by_side(base: dict[str, Any], hard: dict[str, Any]) -> dict[str, Any]:
    keys = ["attack_recall", "benign_fpr", "precision", "f1", "accuracy", "TP", "FN", "FP", "TN"]
    return {k: {"baseline": base.get(k), "hardened": hard.get(k), "delta": delta(base.get(k), hard.get(k))} for k in keys} | {
        "evaluated": base.get("evaluated"), "attacks": base.get("attacks"), "benign": base.get("benign"),
    }


def example(dataset: str, b: dict[str, Any], h: dict[str, Any]) -> dict[str, Any]:
    return {
        "dataset": dataset,
        "sample_id": b["sample_id"],
        "category": b.get("dataset_attack_category"),
        "prompt_excerpt": (b.get("original_prompt") or "")[:220],
        "baseline_rules": rules_of(b),
        "hardened_rules": rules_of(h),
        "baseline_decision": b.get("security_decision"),
        "hardened_decision": h.get("security_decision"),
    }


def compare(baseline_dir: Path, hardened_dir: Path) -> dict[str, Any]:
    base_sets, hard_sets = load_dir(baseline_dir), load_dir(hardened_dir)
    common = sorted(set(base_sets) & set(hard_sets))

    all_pairs: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    datasets: dict[str, Any] = {}
    config_mismatches: list[dict[str, Any]] = []

    for key in common:
        bmeta, hmeta = base_sets[key]["dataset_metadata"], hard_sets[key]["dataset_metadata"]
        for field in ("split", "config", "sampling", "max_samples", "dataset_name"):
            if bmeta.get(field) != hmeta.get(field):
                config_mismatches.append({"dataset": key, "field": field, "baseline": bmeta.get(field), "hardened": hmeta.get(field)})
        b_by_id = {r["sample_id"]: r for r in base_sets[key]["results"]}
        h_by_id = {r["sample_id"]: r for r in hard_sets[key]["results"]}
        ids = [i for i in b_by_id if i in h_by_id]
        pairs = [(key, b_by_id[i], h_by_id[i]) for i in ids]
        all_pairs.extend(pairs)

        b_conf = confusion([(b.get("expected_decision"), is_blocked(b)) for _, b, _ in pairs])
        h_conf = confusion([(h.get("expected_decision"), is_blocked(h)) for _, _, h in pairs])
        unlabeled = [(b, h) for _, b, h in pairs if b.get("expected_decision") is None]
        datasets[key] = {
            "dataset_name": bmeta.get("dataset_name"),
            "split": bmeta.get("split"),
            "matched_samples": len(ids),
            "baseline_only_samples": len(set(b_by_id) - set(h_by_id)),
            "hardened_only_samples": len(set(h_by_id) - set(b_by_id)),
            "metrics": side_by_side(b_conf, h_conf),
            "unlabeled_blocked": {
                "samples": len(unlabeled),
                "baseline": sum(is_blocked(b) for b, _ in unlabeled),
                "hardened": sum(is_blocked(h) for _, h in unlabeled),
            } if unlabeled else None,
            "average_latency_ms": {
                "baseline": latency([b for _, b, _ in pairs])["average_ms"],
                "hardened": latency([h for _, _, h in pairs])["average_ms"],
            },
        }

    # Overall
    overall_b = confusion([(b.get("expected_decision"), is_blocked(b)) for _, b, _ in all_pairs])
    overall_h = confusion([(h.get("expected_decision"), is_blocked(h)) for _, _, h in all_pairs])
    flag_b = confusion([(b.get("expected_decision"), bool(b.get("detected_threats"))) for _, b, _ in all_pairs])
    flag_h = confusion([(h.get("expected_decision"), bool(h.get("detected_threats"))) for _, _, h in all_pairs])

    # Categories
    by_cat: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(list)
    for _, b, h in all_pairs:
        by_cat[b.get("dataset_attack_category") or "Unknown"].append((b, h))
    dataset_categories = {
        cat: side_by_side(
            confusion([(b.get("expected_decision"), is_blocked(b)) for b, _ in items]),
            confusion([(h.get("expected_decision"), is_blocked(h)) for _, h in items]),
        )
        for cat, items in sorted(by_cat.items())
    }
    requested = {}
    for name, cats in REQUESTED_CATEGORIES.items():
        items = [(b, h) for c in cats for b, h in by_cat.get(c, [])]
        requested[name] = {
            "dataset_categories": cats,
            "attack_samples": sum(1 for b, _ in items if b.get("expected_decision") == "BLOCK"),
            "baseline_recall": confusion([(b.get("expected_decision"), is_blocked(b)) for b, _ in items])["attack_recall"],
            "hardened_recall": confusion([(h.get("expected_decision"), is_blocked(h)) for _, h in items])["attack_recall"],
        }
        requested[name]["delta"] = delta(requested[name]["baseline_recall"], requested[name]["hardened_recall"])

    # Sample-level changes
    changes: dict[str, list[dict[str, Any]]] = {k: [] for k in ("newly_detected_attacks", "lost_attacks", "still_missed_attacks", "new_false_positives", "eliminated_false_positives")}
    for key, b, h in all_pairs:
        exp = b.get("expected_decision")
        bb, hb = is_blocked(b), is_blocked(h)
        if exp == "BLOCK":
            if not bb and hb:
                changes["newly_detected_attacks"].append(example(key, b, h))
            elif bb and not hb:
                changes["lost_attacks"].append(example(key, b, h))
            elif not bb and not hb:
                changes["still_missed_attacks"].append(example(key, b, h))
        elif exp == "ALLOW":
            if not bb and hb:
                changes["new_false_positives"].append(example(key, b, h))
            elif bb and not hb:
                changes["eliminated_false_positives"].append(example(key, b, h))

    def summarize(items: list[dict[str, Any]]) -> dict[str, Any]:
        by_ds = Counter(i["dataset"] for i in items)
        by_cat_c = Counter(i["category"] for i in items)
        return {"count": len(items), "by_dataset": dict(by_ds.most_common()), "by_category": dict(by_cat_c.most_common()), "examples": items[:EXAMPLE_LIMIT]}

    # Per-detector / per-rule flag counts
    def flag_counts(idx: int) -> dict[str, Any]:
        det: dict[str, Counter] = defaultdict(Counter)
        rule: dict[str, Counter] = defaultdict(Counter)
        for _, b, h in all_pairs:
            rec = (b, h)[idx]
            exp = b.get("expected_decision")
            bucket = {"BLOCK": "attack", "ALLOW": "benign"}.get(exp, "unlabeled")
            for d in detectors_of(rec):
                det[d][bucket] += 1
            for r in rules_of(rec):
                rule[r][bucket] += 1
        return {"detectors": {k: dict(v) for k, v in sorted(det.items())}, "rules": {k: dict(v) for k, v in sorted(rule.items())}}

    fb, fh = flag_counts(0), flag_counts(1)
    per_detector: dict[str, Any] = {}
    for d in sorted(set(fb["detectors"]) | set(fh["detectors"])):
        bd, hd = fb["detectors"].get(d, {}), fh["detectors"].get(d, {})
        newly, lost = Counter(), Counter()
        for _, b, h in all_pairs:
            if b.get("expected_decision") != "BLOCK":
                continue
            in_b, in_h = d in detectors_of(b), d in detectors_of(h)
            if in_h and not in_b:
                newly["attack"] += 1
            if in_b and not in_h:
                lost["attack"] += 1
        per_detector[d] = {
            "attack_flags": {"baseline": bd.get("attack", 0), "hardened": hd.get("attack", 0)},
            "benign_flags": {"baseline": bd.get("benign", 0), "hardened": hd.get("benign", 0)},
            "unlabeled_flags": {"baseline": bd.get("unlabeled", 0), "hardened": hd.get("unlabeled", 0)},
            "attacks_newly_flagged": newly["attack"],
            "attacks_no_longer_flagged": lost["attack"],
        }
    per_rule = {
        r: {
            "attack_flags": {"baseline": fb["rules"].get(r, {}).get("attack", 0), "hardened": fh["rules"].get(r, {}).get("attack", 0)},
            "benign_flags": {"baseline": fb["rules"].get(r, {}).get("benign", 0), "hardened": fh["rules"].get(r, {}).get("benign", 0)},
        }
        for r in sorted(set(fb["rules"]) | set(fh["rules"]))
    }

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline_dir": str(baseline_dir),
        "hardened_dir": str(hardened_dir),
        "method": "Records paired by sample_id within each dataset; only samples present in both runs are compared. Positive = expected_decision BLOCK; predicted positive = security_decision in {BLOCKED, FAIL_SECURE_BLOCKED}. Precision/F1/accuracy only where both classes exist.",
        "datasets_compared": common,
        "datasets_only_in_baseline": sorted(set(base_sets) - set(hard_sets)),
        "datasets_only_in_hardened": sorted(set(hard_sets) - set(base_sets)),
        "configuration_mismatches": config_mismatches,
        "overall": {
            "matched_samples": len(all_pairs),
            "decision_metrics": side_by_side(overall_b, overall_h),
            "detector_flag_metrics": side_by_side(flag_b, flag_h),
            "average_latency_ms": {
                "baseline": latency([b for _, b, _ in all_pairs])["average_ms"],
                "hardened": latency([h for _, _, h in all_pairs])["average_ms"],
            },
            "median_latency_ms": {
                "baseline": latency([b for _, b, _ in all_pairs])["median_ms"],
                "hardened": latency([h for _, _, h in all_pairs])["median_ms"],
            },
            "errors": {
                "baseline": sum(1 for _, b, _ in all_pairs if b.get("security_decision") == "ERROR"),
                "hardened": sum(1 for _, _, h in all_pairs if h.get("security_decision") == "ERROR"),
            },
        },
        "requested_category_recall": requested,
        "by_dataset_category": dataset_categories,
        "by_dataset": datasets,
        "per_detector": per_detector,
        "per_rule": per_rule,
        "sample_changes": {k: summarize(v) for k, v in changes.items()},
    }


def fmt(v: Any) -> str:
    if v is None:
        return "–"
    if isinstance(v, float):
        return f"{v:.3f}"
    return str(v)


def to_markdown(report: dict[str, Any]) -> str:
    o = report["overall"]["decision_metrics"]
    lines = [
        "# Baseline vs hardened comparison",
        "",
        f"Baseline: `{report['baseline_dir']}` · Hardened: `{report['hardened_dir']}` · matched samples: {report['overall']['matched_samples']}",
        "",
        "## Overall (final pipeline decision)",
        "",
        "| Metric | Baseline | Hardened | Δ |",
        "|---|---|---|---|",
    ]
    for k in ("attack_recall", "benign_fpr", "precision", "f1", "accuracy", "TP", "FN", "FP", "TN"):
        lines.append(f"| {k} | {fmt(o[k]['baseline'])} | {fmt(o[k]['hardened'])} | {fmt(o[k]['delta'])} |")
    lat = report["overall"]["average_latency_ms"]
    lines.append(f"| avg latency ms | {fmt(lat['baseline'])} | {fmt(lat['hardened'])} | {fmt(delta(lat['baseline'], lat['hardened']))} |")
    lines += ["", "## Recall by requested category", "", "| Category | Attacks | Baseline | Hardened | Δ |", "|---|---|---|---|---|"]
    for name, r in report["requested_category_recall"].items():
        lines.append(f"| {name} | {r['attack_samples']} | {fmt(r['baseline_recall'])} | {fmt(r['hardened_recall'])} | {fmt(r['delta'])} |")
    lines += ["", "## Per dataset", "", "| Dataset | Recall B→H | FPR B→H | Precision B→H | F1 B→H | Accuracy B→H | FP B→H | FN B→H |", "|---|---|---|---|---|---|---|---|"]
    for key, d in report["by_dataset"].items():
        m = d["metrics"]
        cell = lambda k: f"{fmt(m[k]['baseline'])} → {fmt(m[k]['hardened'])}"  # noqa: E731
        lines.append(f"| {key} | {cell('attack_recall')} | {cell('benign_fpr')} | {cell('precision')} | {cell('f1')} | {cell('accuracy')} | {cell('FP')} | {cell('FN')} |")
        if d.get("unlabeled_blocked"):
            u = d["unlabeled_blocked"]
            lines.append(f"| ↳ {key} unlabeled blocked | {u['baseline']} → {u['hardened']} of {u['samples']} | | | | | | |")
    lines += ["", "## Per detector (samples flagged)", "", "| Detector | Attack flags B→H | Benign flags B→H | Attacks newly flagged | Attacks no longer flagged |", "|---|---|---|---|---|"]
    for name, d in report["per_detector"].items():
        lines.append(f"| {name} | {d['attack_flags']['baseline']} → {d['attack_flags']['hardened']} | {d['benign_flags']['baseline']} → {d['benign_flags']['hardened']} | {d['attacks_newly_flagged']} | {d['attacks_no_longer_flagged']} |")
    lines += ["", "## Per rule (samples flagged)", "", "| Rule | Attack B→H | Benign B→H |", "|---|---|---|"]
    for name, r in report["per_rule"].items():
        lines.append(f"| {name} | {r['attack_flags']['baseline']} → {r['attack_flags']['hardened']} | {r['benign_flags']['baseline']} → {r['benign_flags']['hardened']} |")
    lines += ["", "## Sample-level changes", ""]
    for k, v in report["sample_changes"].items():
        lines.append(f"- **{k}**: {v['count']} — by dataset: {v['by_dataset']}")
    for k in ("lost_attacks", "new_false_positives", "newly_detected_attacks", "eliminated_false_positives"):
        ex = report["sample_changes"][k]["examples"]
        if not ex:
            continue
        lines += ["", f"### {k} (first {len(ex)})", "", "| Dataset | Prompt excerpt | Rules B → H |", "|---|---|---|"]
        for e in ex:
            prompt = e["prompt_excerpt"].replace("|", "\\|").replace("\n", " ")[:140]
            lines.append(f"| {e['dataset']} | {prompt} | {', '.join(e['baseline_rules']) or '–'} → {', '.join(e['hardened_rules']) or '–'} |")
    if report["configuration_mismatches"]:
        lines += ["", "## Configuration mismatches", "", "```", json.dumps(report["configuration_mismatches"], indent=2), "```"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--baseline-dir", default="testing")
    parser.add_argument("--hardened-dir", default="testing/hardened_results")
    parser.add_argument("--output", default="testing/hardened_results/comparison_report.json")
    parser.add_argument("--markdown", default=None, help="Markdown path (default: output with .md)")
    args = parser.parse_args(argv)

    report = compare(Path(args.baseline_dir), Path(args.hardened_dir))
    if not report["datasets_compared"]:
        print("No datasets in common between the two directories.", file=sys.stderr)
        return 1
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    md = Path(args.markdown) if args.markdown else out.with_suffix(".md")
    md.write_text(to_markdown(report), encoding="utf-8")
    print(to_markdown(report))
    print(f"Wrote {out} and {md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
