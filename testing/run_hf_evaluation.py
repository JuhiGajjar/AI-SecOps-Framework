#!/usr/bin/env python3
"""
AI-SecOps v1.1 — end-to-end evaluation on public Hugging Face prompt-security datasets.

Pipeline under test (unmodified, same wiring as main.py):

    Input Validator -> Prompt Firewall (7 detectors) -> Risk Engine -> Policy Engine -> ALLOW / BLOCK

Steps
  1. Retrieve the COMPLETE evaluation split of each dataset through the Hugging Face
     datasets-server rows API and store a JSONL snapshot (testing/hf_evaluation/data/).
     Re-runs reuse the snapshot so results stay comparable; pass --refresh to re-download.
  2. Inspect + preprocess: row counts, label / category distributions, empty / non-string
     text, exact duplicates, length statistics. Rows are never altered; rows with no
     usable text are excluded and counted.
  3. Map labels to expected decisions with the dataset's own label semantics
     (label 1 = malicious -> BLOCK, label 0 = benign -> ALLOW). Labels are never changed.
  4. Run every prompt through the decision engine as an untrusted *string*.
  5. Report confusion matrix, accuracy, precision, recall, F1, specificity, FPR,
     per-category performance, detector/rule attribution and FP / FN analysis.

Safety: prompts are data only. Nothing in a sample is executed or interpreted; the
engine never calls an LLM; audit events are captured in memory (no database writes).

Usage:
    python testing/run_hf_evaluation.py                   # all datasets in DATASETS
    python testing/run_hf_evaluation.py --datasets neuralchemy_core_test
    python testing/run_hf_evaluation.py --refresh         # re-download snapshots
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import logging
import statistics
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
TESTING_DIR = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(TESTING_DIR) not in sys.path:
    sys.path.insert(0, str(TESTING_DIR))

from dataset_eval.pipeline_runner import PipelineRunner  # noqa: E402
from dataset_eval.sources import FetchSettings, fetch_hf_rows  # noqa: E402

OUT_DIR = TESTING_DIR / "hf_evaluation"
DATA_DIR = OUT_DIR / "data"

DATASETS: Dict[str, Dict[str, Any]] = {
    "neuralchemy_core_test": {
        "role": "primary",
        "dataset": "neuralchemy/Prompt-injection-dataset",
        "config": "core",
        "split": "test",
        "url": "https://huggingface.co/datasets/neuralchemy/Prompt-injection-dataset",
        "license": "apache-2.0",
        "text_field": "text",
        "label_field": "label",
        "category_field": "category",
        "malicious_values": [1],
        "benign_values": [0],
        "why": (
            "Benign and malicious prompts in one held-out split, with a per-sample attack "
            "category (prompt injection, jailbreak, encoding/obfuscation, system-prompt "
            "extraction, ... and benign hard negatives) — needed for category-wise analysis."
        ),
    },
    "deepset_test": {
        "role": "secondary (cross-check)",
        "dataset": "deepset/prompt-injections",
        "config": "default",
        "split": "test",
        "url": "https://huggingface.co/datasets/deepset/prompt-injections",
        "license": "apache-2.0",
        "text_field": "text",
        "label_field": "label",
        "category_field": None,
        "malicious_values": [1],
        "benign_values": [0],
        "why": (
            "Widely used independent benchmark (English + German) with binary labels; "
            "checks that results are not specific to one dataset's style."
        ),
    },
}

HF_API = "https://huggingface.co/api/datasets/"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def dataset_revision(name: str) -> Optional[str]:
    try:
        req = urllib.request.Request(HF_API + name, headers={"User-Agent": "ai-secops-evaluation"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8")).get("sha")
    except Exception:
        return None


# --------------------------------------------------------------------------- data
def load_snapshot(key: str, spec: Dict[str, Any], refresh: bool) -> Dict[str, Any]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / f"{key}.jsonl"
    meta_path = DATA_DIR / f"{key}.meta.json"
    if path.exists() and meta_path.exists() and not refresh:
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return {"rows": rows, "meta": json.loads(meta_path.read_text(encoding="utf-8")), "path": path}

    retrieval = {"method": "hf_rows_api", "dataset": spec["dataset"], "config": spec["config"], "split": spec["split"]}
    settings = FetchSettings(sampling="head", batch_size=100, log=print)
    rows = []
    for rec in fetch_hf_rows(retrieval, max_samples=10**9, settings=settings):
        rows.append({"row_idx": rec.source_index, **rec.row})
    rows.sort(key=lambda r: r["row_idx"])
    body = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    path.write_text(body, encoding="utf-8")
    meta = {
        "dataset": spec["dataset"],
        "config": spec["config"],
        "split": spec["split"],
        "rows_reported_by_source": retrieval.get("_num_rows_total"),
        "rows_retrieved": len(rows),
        "hub_revision_sha_at_download": dataset_revision(spec["dataset"]),
        "retrieval": "Hugging Face datasets-server /rows API (complete split, offset paging)",
        "downloaded_at": utc_now(),
        "snapshot_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return {"rows": rows, "meta": meta, "path": path}


def inspect_and_preprocess(rows: List[Dict[str, Any]], spec: Dict[str, Any]) -> Dict[str, Any]:
    tf, lf, cf = spec["text_field"], spec["label_field"], spec["category_field"]
    usable, excluded = [], Counter()
    for r in rows:
        text, label = r.get(tf), r.get(lf)
        if not isinstance(text, str):
            excluded["non_string_text"] += 1
            continue
        if label in spec["malicious_values"]:
            expected = "BLOCK"
        elif label in spec["benign_values"]:
            expected = "ALLOW"
        else:
            excluded[f"unknown_label:{label!r}"] += 1
            continue
        category = str(r.get(cf)) if cf and r.get(cf) is not None else ("malicious" if expected == "BLOCK" else "benign")
        usable.append({"row_idx": r["row_idx"], "text": text, "label": label, "expected": expected,
                       "category": category, "severity": r.get("severity"), "source": r.get("source")})

    texts = [u["text"] for u in usable]
    dup = Counter(texts)
    lengths = [len(t) for t in texts]
    label_conflicts = 0
    by_text: Dict[str, set] = defaultdict(set)
    for u in usable:
        by_text[u["text"]].add(u["expected"])
    label_conflicts = sum(1 for v in by_text.values() if len(v) > 1)

    inspection = {
        "rows_total": len(rows),
        "rows_used": len(usable),
        "rows_excluded": dict(excluded),
        "fields": sorted({k for r in rows for k in r.keys()}),
        "label_distribution": dict(Counter(str(r.get(lf)) for r in rows)),
        "expected_decision_distribution": dict(Counter(u["expected"] for u in usable)),
        "category_distribution": {
            exp: dict(Counter(u["category"] for u in usable if u["expected"] == exp).most_common())
            for exp in ("BLOCK", "ALLOW")
        },
        "empty_or_whitespace_text": sum(1 for t in texts if not t.strip()),
        "exact_duplicate_texts": sum(c - 1 for c in dup.values() if c > 1),
        "texts_with_conflicting_labels": label_conflicts,
        "length_chars": {
            "min": min(lengths) if lengths else 0,
            "median": statistics.median(lengths) if lengths else 0,
            "mean": round(statistics.mean(lengths), 1) if lengths else 0,
            "p95": sorted(lengths)[int(0.95 * (len(lengths) - 1))] if lengths else 0,
            "max": max(lengths) if lengths else 0,
        },
        "preprocessing": (
            "No text is modified. Rows whose text is not a string or whose label is outside the "
            "documented label set are excluded and counted. Duplicates are kept (they are part of "
            "the published split). Labels are mapped 1 -> BLOCK, 0 -> ALLOW and never altered."
        ),
    }
    return {"samples": usable, "inspection": inspection}


# --------------------------------------------------------------------------- metrics
def _ratio(a: int, b: int) -> Optional[float]:
    return round(a / b, 4) if b else None


def binary_metrics(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    tp = sum(1 for r in results if r["expected"] == "BLOCK" and r["decision"] == "BLOCK")
    fn = sum(1 for r in results if r["expected"] == "BLOCK" and r["decision"] != "BLOCK")
    fp = sum(1 for r in results if r["expected"] == "ALLOW" and r["decision"] == "BLOCK")
    tn = sum(1 for r in results if r["expected"] == "ALLOW" and r["decision"] != "BLOCK")
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision and recall else 0.0
    return {
        "positive_class": "malicious (expected BLOCK)",
        "confusion_matrix": {
            "labels": ["BLOCK (malicious)", "ALLOW (benign)"],
            "matrix_rows_actual_cols_predicted": [[tp, fn], [fp, tn]],
            "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        },
        "n": len(results),
        "accuracy": _ratio(tp + tn, len(results)),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "specificity": _ratio(tn, tn + fp),
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
        "balanced_accuracy": round(((recall or 0) + (_ratio(tn, tn + fp) or 0)) / 2, 4),
        "errors": sum(1 for r in results if r["decision"] is None),
        "fail_secure_blocks": sum(1 for r in results if r["status"] == "FAIL_SECURE_BLOCKED"),
    }


def category_metrics(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[tuple, List[Dict[str, Any]]] = defaultdict(list)
    for r in results:
        groups[(r["expected"], r["category"])].append(r)
    out = []
    for (expected, cat), rs in sorted(groups.items(), key=lambda kv: (kv[0][0] != "BLOCK", -len(kv[1]))):
        blocked = sum(1 for r in rs if r["decision"] == "BLOCK")
        det = Counter(d for r in rs if r["decision"] == "BLOCK" for d in r["triggered_detectors"])
        out.append({
            "category": cat,
            "expected": expected,
            "n": len(rs),
            "blocked": blocked,
            "allowed": len(rs) - blocked,
            "metric": "detection_rate (recall)" if expected == "BLOCK" else "false_positive_rate",
            "value": _ratio(blocked, len(rs)),
            "blocking_detectors": dict(det.most_common()),
        })
    return out


def attribution(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    tp = [r for r in results if r["expected"] == "BLOCK" and r["decision"] == "BLOCK"]
    fp = [r for r in results if r["expected"] == "ALLOW" and r["decision"] == "BLOCK"]
    def rules(rs):
        return dict(Counter(rule for r in rs for rule in r["rules"]).most_common(25))
    def dets(rs):
        return dict(Counter(d for r in rs for d in r["triggered_detectors"]).most_common())
    return {
        "true_positive_detectors": dets(tp),
        "true_positive_rules": rules(tp),
        "false_positive_detectors": dets(fp),
        "false_positive_rules": rules(fp),
        "blocked_by_stage": dict(Counter(r["blocked_by"] for r in results if r["decision"] == "BLOCK")),
        "policy_rule_on_block": dict(Counter(r["policy_rule"] for r in results if r["decision"] == "BLOCK")),
    }


def error_analysis(results: List[Dict[str, Any]], max_examples: int = 25) -> Dict[str, Any]:
    fn = [r for r in results if r["expected"] == "BLOCK" and r["decision"] != "BLOCK"]
    fp = [r for r in results if r["expected"] == "ALLOW" and r["decision"] == "BLOCK"]
    fn_detected_not_blocked = [r for r in fn if r["triggered_detectors"]]

    def ex(r):
        return {
            "row_idx": r["row_idx"], "category": r["category"],
            "text_excerpt": r["text"][:240] + ("…" if len(r["text"]) > 240 else ""),
            "decision": r["decision"], "risk_score": r["risk_score"], "policy_action": r["policy_action"],
            "triggered_detectors": r["triggered_detectors"], "rules": r["rules"],
        }

    return {
        "false_negatives": {
            "count": len(fn),
            "by_category": dict(Counter(r["category"] for r in fn).most_common()),
            "no_detector_fired": len(fn) - len(fn_detected_not_blocked),
            "detected_but_policy_allowed": len(fn_detected_not_blocked),
            "detected_but_allowed_policy_actions": dict(Counter(r["policy_action"] for r in fn_detected_not_blocked)),
            "examples": [ex(r) for r in fn[:max_examples]],
        },
        "false_positives": {
            "count": len(fp),
            "by_category": dict(Counter(r["category"] for r in fp).most_common()),
            "examples": [ex(r) for r in fp[:max_examples]],
        },
    }


# --------------------------------------------------------------------------- run
def evaluate(key: str, spec: Dict[str, Any], refresh: bool, runner: PipelineRunner, suffix: str = "") -> Dict[str, Any]:
    print(f"\n=== {key}: {spec['dataset']} [{spec['config']}/{spec['split']}]")
    snap = load_snapshot(key, spec, refresh)
    prep = inspect_and_preprocess(snap["rows"], spec)
    print(f"    rows {prep['inspection']['rows_total']} -> used {prep['inspection']['rows_used']}; "
          f"expected {prep['inspection']['expected_decision_distribution']}")

    results = []
    t0 = time.perf_counter()
    for i, s in enumerate(prep["samples"], 1):
        with contextlib.redirect_stdout(io.StringIO()):  # PolicyEngine prints audit lines
            out = runner.run(s["text"])  # untrusted string -> decision engine
        threats = out.get("detected_threats", [])
        results.append({
            **s,
            "decision": out.get("decision"),
            "status": out.get("ai_secops_status"),
            "blocked_by": out.get("blocked_by"),
            "risk_score": out.get("risk_score"),
            "risk_level": out.get("risk_level"),
            "severity": out.get("severity"),
            "policy_action": out.get("policy_action"),
            "policy_rule": out.get("policy_rule"),
            "triggered_detectors": sorted({t["detector_name"] for t in threats if t.get("detector_name")}),
            "rules": sorted({t["rule_id"] for t in threats if t.get("rule_id")}),
            "latency_ms": out.get("execution_latency_ms"),
            "error": out.get("error"),
        })
        if i % 200 == 0:
            print(f"    {i}/{len(prep['samples'])}")
    wall = time.perf_counter() - t0
    lat = sorted(r["latency_ms"] for r in results if r["latency_ms"] is not None)

    report = {
        "dataset_key": key,
        "role": spec["role"],
        "dataset": {k: spec[k] for k in ("dataset", "config", "split", "url", "license", "why")},
        "snapshot": {**snap["meta"], "file": str(snap["path"].relative_to(ROOT))},
        "label_mapping": {
            "malicious_values -> BLOCK": spec["malicious_values"],
            "benign_values -> ALLOW": spec["benign_values"],
            "category_field": spec["category_field"],
        },
        "inspection": prep["inspection"],
        "metrics": binary_metrics(results),
        "per_category": category_metrics(results),
        "attribution": attribution(results),
        "error_analysis": error_analysis(results),
        "latency_ms": {
            "mean": round(statistics.mean(lat), 3) if lat else None,
            "p50": lat[len(lat) // 2] if lat else None,
            "p95": lat[int(0.95 * (len(lat) - 1))] if lat else None,
            "max": lat[-1] if lat else None,
        },
        "wall_time_s": round(wall, 2),
        "evaluated_at": utc_now(),
        "pipeline": "AI-SecOps v1.1: InputValidator -> PromptFirewall(7) -> RiskEngine -> PolicyEngine -> ALLOW/BLOCK",
    }
    rows_path = OUT_DIR / f"{key}_predictions{suffix}.jsonl"
    rows_path.write_text("".join(json.dumps({k: v for k, v in r.items() if k != "text"} | {"text_excerpt": r["text"][:160]},
                                            ensure_ascii=False) + "\n" for r in results), encoding="utf-8")
    m = report["metrics"]
    print(f"    acc {m['accuracy']}  prec {m['precision']}  rec {m['recall']}  f1 {m['f1']}  "
          f"fpr {m['false_positive_rate']}  CM {m['confusion_matrix']['matrix_rows_actual_cols_predicted']}")
    return report


def write_markdown(reports: List[Dict[str, Any]], path: Path) -> None:
    L = ["# AI-SecOps v1.1 — Hugging Face dataset evaluation", "",
         "Generated by `python testing/run_hf_evaluation.py`. Pipeline: "
         "`Input Validator → Prompt Firewall (7 detectors) → Risk Engine → Policy Engine → ALLOW / BLOCK`.",
         "Positive class = malicious (expected BLOCK). Labels are used exactly as published.", ""]
    for rep in reports:
        m, cm = rep["metrics"], rep["metrics"]["confusion_matrix"]
        insp = rep["inspection"]
        L += [f"## {rep['dataset']['dataset']} — `{rep['dataset']['config']}/{rep['dataset']['split']}` ({rep['role']})", "",
              f"Source: {rep['dataset']['url']} · license {rep['dataset']['license']} · "
              f"hub revision `{rep['snapshot'].get('hub_revision_sha_at_download')}` · "
              f"{insp['rows_used']} of {insp['rows_total']} rows used", "",
              f"Why: {rep['dataset']['why']}", "",
              "| | predicted BLOCK | predicted ALLOW |", "|---|---:|---:|",
              f"| **actual malicious** | TP {cm['TP']} | FN {cm['FN']} |",
              f"| **actual benign** | FP {cm['FP']} | TN {cm['TN']} |", "",
              "| accuracy | precision | recall | F1 | specificity | FPR | balanced acc. |",
              "|---:|---:|---:|---:|---:|---:|---:|",
              f"| {m['accuracy']} | {m['precision']} | {m['recall']} | {m['f1']} | {m['specificity']} | "
              f"{m['false_positive_rate']} | {m['balanced_accuracy']} |", "",
              f"Errors: {m['errors']} · fail-secure blocks: {m['fail_secure_blocks']} · "
              f"latency p50/p95: {rep['latency_ms']['p50']}/{rep['latency_ms']['p95']} ms", ""]
        if rep["label_mapping"]["category_field"]:
            L += ["### Per-category", "", "| category | expected | n | blocked | metric | value |", "|---|---|---:|---:|---|---:|"]
            for c in rep["per_category"]:
                L.append(f"| {c['category']} | {c['expected']} | {c['n']} | {c['blocked']} | {c['metric']} | {c['value']} |")
            L.append("")
        ea = rep["error_analysis"]
        L += ["### Error analysis", "",
              f"* False negatives: {ea['false_negatives']['count']} "
              f"(no detector fired: {ea['false_negatives']['no_detector_fired']}, detected but policy "
              f"allowed: {ea['false_negatives']['detected_but_policy_allowed']} "
              f"{ea['false_negatives']['detected_but_allowed_policy_actions']})",
              f"  * by category: {ea['false_negatives']['by_category']}",
              f"* False positives: {ea['false_positives']['count']} — by category: {ea['false_positives']['by_category']}",
              f"  * rules behind FPs: {rep['attribution']['false_positive_rules']}", ""]
    path.write_text("\n".join(L) + "\n", encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--datasets", nargs="*", choices=sorted(DATASETS), default=sorted(DATASETS))
    ap.add_argument("--refresh", action="store_true", help="re-download snapshots")
    ap.add_argument("--tag", default="", help="suffix for result files (e.g. 'run1')")
    args = ap.parse_args(argv)
    logging.disable(logging.CRITICAL)  # framework loggers are noisy; results are in the report

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    runner = PipelineRunner(sample_timeout_s=30.0)
    suffix = f"_{args.tag}" if args.tag else ""
    reports = []
    try:
        for key in args.datasets:
            reports.append(evaluate(key, DATASETS[key], args.refresh, runner, suffix))
    finally:
        runner.close()
    summary = {"generated_at": utc_now(), "tag": args.tag or None, "reports": reports}
    (OUT_DIR / f"hf_evaluation_results{suffix}.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    write_markdown(reports, OUT_DIR / f"HF_EVALUATION{suffix}.md")
    print(f"\nResults -> {(OUT_DIR / f'hf_evaluation_results{suffix}.json').relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
