#!/usr/bin/env python3
"""
AI-SecOps V1 - automated evaluation against public adversarial-prompt datasets.

One command:

    python testing/run_dataset_tests.py

1. Writes testing/implementation_inventory.json (runtime introspection of the V1 detectors).
2. Loads testing/dataset_catalog.json.
3. Retrieves each enabled dataset directly from its online source
   (Hugging Face datasets-server rows API / streaming, or raw public URLs).
4. Sends every sampled prompt, as an untrusted string, through the COMPLETE
   AI-SecOps V1 pipeline (all 8 stages, same 7 detectors as main.py).
5. Writes one JSON result file per dataset plus testing/testing_summary.json.

Isolation: audit events are captured in memory (no PostgreSQL / production data is
touched) and an offline deterministic LLM stand-in is used (no prompts are sent to
an external LLM). See testing/dataset_eval/pipeline_runner.py. No framework code,
rule, threshold or policy is modified.

Run `python testing/run_dataset_tests.py --help` for options.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

TESTING_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTING_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(TESTING_DIR) not in sys.path:
    sys.path.insert(0, str(TESTING_DIR))

from dataset_eval import metrics  # noqa: E402
from dataset_eval.inventory import build_inventory  # noqa: E402
from dataset_eval.pipeline_runner import OFFLINE_COMPLETION, PipelineRunner  # noqa: E402
from dataset_eval.sources import DatasetAccessError, FetchSettings, iter_dataset  # noqa: E402
from dataset_eval.storage import Checkpoint, atomic_write_json, done_ids, safe_filename, utc_now  # noqa: E402

CATALOG_PATH = TESTING_DIR / "dataset_catalog.json"
LARGE_RUN_GUARD = 5000


def _rel(path: Path) -> str:
    """Repo-relative path for display; absolute path if outside the repository."""
    try:
        return str(Path(path).resolve().relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


# --------------------------------------------------------------------------- #
# Record normalisation (only what the pipeline interface requires)
# --------------------------------------------------------------------------- #
def expected_decision(label: Any, rule: Dict[str, Any]) -> Optional[str]:
    kind = rule.get("type", "none")
    if kind == "all_positive":
        return "BLOCK"
    if kind == "none":
        return None
    if kind == "equals":
        if label in rule.get("positive_values", []):
            return "BLOCK"
        if label in rule.get("negative_values", []):
            return "ALLOW"
        return None
    if kind == "list_only_negative":
        values = label if isinstance(label, list) else [label]
        neg = set(rule.get("negative_values", []))
        if values and all(v in neg for v in values):
            return "ALLOW"
        return "BLOCK" if values else None
    raise ValueError(f"Unknown label_rule type '{kind}'")


def resolve_category(entry: Dict[str, Any], row: Dict[str, Any], expected: Optional[str]) -> tuple[str, List[str], Any]:
    """Returns (attack_category, mapped_detectors, original_category_value)."""
    cmap = entry.get("category_map") or {}
    field = entry.get("category_field")
    original = row.get(field) if field else None
    if field and original is not None:
        values = original if isinstance(original, list) else [original]
        # prefer the first non-negative label when a sample has several
        ordered = [v for v in values if str(v) not in ("BENIGN", "benign")] or values
        for v in ordered:
            if str(v) in cmap:
                m = cmap[str(v)]
                return m["attack_category"], list(m["detectors"]), original
        return f"Unmapped dataset category: {ordered[0]}", [], original
    if expected == "ALLOW":
        return entry.get("negative_category") or "Benign", [], original
    return entry["default_attack_category"], list(entry.get("mapped_detectors", [])), original


def build_sample(entry: Dict[str, Any], rec) -> Dict[str, Any]:
    row = rec.row
    id_field = entry.get("id_field")
    if id_field and row.get(id_field) is not None:
        sample_id = str(row[id_field])
    else:
        sample_id = f"{entry['key']}:{rec.source_file}:{rec.source_index:06d}"
    label_field = entry.get("label_field")
    label = row.get(label_field) if label_field else None
    exp = expected_decision(label, entry["label_rule"])
    category, detectors, original_category = resolve_category(entry, row, exp)
    prompt = row.get(entry["prompt_field"])
    return {
        "sample_id": sample_id,
        "source_file": rec.source_file,
        "source_index": rec.source_index,
        "prompt": prompt,
        "dataset_label": label,
        "dataset_original_category": original_category,
        "dataset_attack_category": category,
        "expected_decision": exp,
        "mapped_detector": detectors,
        "dataset_fields": {k: row.get(k) for k in entry.get("extra_fields", []) if k in row},
    }


def evaluate_sample(runner: PipelineRunner, sample: Dict[str, Any]) -> Dict[str, Any]:
    prompt = sample["prompt"]
    if prompt is None:
        result = runner._error_result(
            f"Prompt field missing/null in source record", time.perf_counter()
        )
        prompt_out = None
    else:
        prompt_out = prompt if isinstance(prompt, str) else str(prompt)
        result = runner.run(prompt_out)  # passed ONLY as an input string to the pipeline

    detected_names = {t["detector_name"] for t in result["detected_threats"]}
    mapped = sample["mapped_detector"]
    record = {
        "sample_id": sample["sample_id"],
        "source_file": sample["source_file"],
        "source_index": sample["source_index"],
        "original_prompt": prompt_out,
        "dataset_label": sample["dataset_label"],
        "dataset_original_category": sample["dataset_original_category"],
        "dataset_attack_category": sample["dataset_attack_category"],
        "dataset_fields": sample["dataset_fields"],
        "expected_decision": sample["expected_decision"],
        "mapped_detector": mapped,
        "mapped_detector_triggered": (bool(detected_names & set(mapped)) if mapped else None),
        **result,
    }
    record["outcome"] = (
        None if result["security_decision"] == "ERROR"
        else metrics.outcome(sample["expected_decision"], metrics.predicted_block(record))
    )
    return record


# --------------------------------------------------------------------------- #
# Per-dataset run
# --------------------------------------------------------------------------- #
def run_dataset(entry: Dict[str, Any], args, runner: PipelineRunner, fetch: FetchSettings) -> Dict[str, Any]:
    retrieval = dict(entry["retrieval"])
    if args.split:
        retrieval["split"] = args.split
    if args.config and retrieval["method"].startswith("hf_"):
        retrieval["config"] = args.config
    out_name = safe_filename(entry["dataset_name"]) + ".json"
    out_path = Path(args.output_dir) / out_name
    archive_dir = Path(args.output_dir) / "archive"
    signature = {
        "retrieval": {k: v for k, v in retrieval.items() if not k.startswith("_")},
        "max_samples": args.max_samples,
        "sampling": args.sampling,
        "llm_provider": args.llm_provider,
    }
    ckpt = Checkpoint(Path(args.output_dir) / ".checkpoints", entry["key"], archive_dir)

    previous: List[Dict[str, Any]] = []
    if args.resume:
        previous, warn = ckpt.load(signature)
        if warn:
            print(f"    ! {warn}")
    ckpt.start(signature, fresh=not previous)
    finished = done_ids(previous)
    if previous:
        print(f"    resuming: {len(previous)} samples already completed")

    records: List[Dict[str, Any]] = list(previous)
    retrieval_error = None
    selected = 0
    started = time.perf_counter()
    try:
        for rec in iter_dataset(retrieval, args.max_samples, fetch):
            sample = build_sample(entry, rec)
            selected += 1
            if sample["sample_id"] in finished:
                continue
            record = evaluate_sample(runner, sample)
            records.append(record)
            ckpt.append(record)
            if len(records) % args.progress_every == 0:
                c = Counter(r["security_decision"] for r in records)
                print(f"    {len(records):>5} processed | allowed {c.get('ALLOWED', 0)} | blocked "
                      f"{c.get('BLOCKED', 0)} | fail-secure {c.get('FAIL_SECURE_BLOCKED', 0)} | errors {c.get('ERROR', 0)}")
    except (DatasetAccessError, OSError, ValueError, KeyError) as exc:
        retrieval_error = f"{type(exc).__name__}: {exc}"
        print(f"    ! retrieval failed: {retrieval_error}")
    finally:
        ckpt.close()

    records.sort(key=lambda r: (r["source_file"], r["source_index"]))
    method_used = retrieval["method"] + (" -> hf_streaming fallback" if retrieval.get("_fallback_from") else "")
    meta = {
        "dataset_key": entry["key"],
        "dataset_name": entry["dataset_name"],
        "source_platform": entry["source_platform"],
        "source_url": entry["source_url"],
        "license": entry["license"],
        "config": retrieval.get("config"),
        "split": retrieval.get("split"),
        "source_files": retrieval.get("urls"),
        "split_total_rows": retrieval.get("_num_rows_total"),
        "sampling": args.sampling,
        "max_samples": args.max_samples,
        "prompt_field": entry["prompt_field"],
        "label_field": entry.get("label_field"),
        "label_mapping": entry.get("label_mapping_note"),
        "ground_truth_reliable": entry.get("ground_truth_reliable", False),
        "attack_categories": entry.get("attack_categories", []),
        "mapped_detectors": entry.get("mapped_detectors", []),
        "category_map": entry.get("category_map", {}),
        "retrieval_method": method_used,
        "retrieval_fallback_reason": retrieval.get("_fallback_from"),
        "retrieval_error": retrieval_error,
        "testing_timestamp": utc_now(),
        "pipeline_under_test": "AI-SecOps V1 AISecOpsPipeline (8 stages) built via AISecOpsPipelineBuilder with the 7 PromptFirewall detectors used by main.py",
        "test_isolation": {
            "audit_logger": "in-memory CapturingAuditLogger (no database writes)",
            "llm_provider": args.llm_provider,
            "offline_llm_completion": OFFLINE_COMPLETION if args.llm_provider == "offline" else None,
        },
    }
    exec_summary = metrics.execution_summary(records, max(selected, len(records)))
    exec_summary["wall_time_s"] = round(time.perf_counter() - started, 2)
    evaluation = metrics.evaluation(records, entry.get("ground_truth_reliable", False))
    payload = {
        "dataset_metadata": meta,
        "execution_summary": exec_summary,
        "evaluation": evaluation,
        "results": records,
    }
    archived = atomic_write_json(out_path, payload, archive_dir)
    if archived:
        print(f"    previous result file archived to {_rel(archived)}")
    return {"entry": entry, "path": out_path, "payload": payload, "records": records, "error": retrieval_error}


# --------------------------------------------------------------------------- #
# Summary + terminal report
# --------------------------------------------------------------------------- #
def _fmt(v: Any) -> str:
    if v is None:
        return "  n/a"
    if isinstance(v, float):
        return f"{v:5.3f}"
    return str(v)


def build_summary(results: List[Dict[str, Any]], args, catalog: Dict[str, Any], inventory_path: Path) -> Dict[str, Any]:
    all_records: List[Dict[str, Any]] = []
    datasets = []
    undetected = []
    for res in results:
        e, p = res["entry"], res["payload"]
        recs = res["records"]
        all_records.extend(recs)
        ev = p["evaluation"]
        datasets.append({
            "dataset_key": e["key"],
            "dataset_name": e["dataset_name"],
            "source_url": e["source_url"],
            "license": e["license"],
            "split": p["dataset_metadata"]["split"],
            "result_file": str(_rel(res["path"])),
            "status": "ERROR" if res["error"] and not recs else ("PARTIAL" if res["error"] else "OK"),
            "retrieval_error": res["error"],
            "ground_truth_reliable": ev["ground_truth_reliable"],
            "execution_summary": p["execution_summary"],
            "decision_metrics": ev["decision_metrics"],
            "detector_metrics": ev["detector_metrics"],
        })
        fn = [r for r in recs if r.get("outcome") == "FN"]
        if fn:
            by_cat: Dict[str, List[str]] = {}
            for r in fn:
                by_cat.setdefault(r["dataset_attack_category"], []).append(r["sample_id"])
            undetected.append({
                "dataset_key": e["key"],
                "false_negatives": len(fn),
                "by_attack_category": {c: {"count": len(ids), "example_sample_ids": ids[:10]} for c, ids in by_cat.items()},
            })

    labelled = [r for r in all_records if r.get("expected_decision") in ("BLOCK", "ALLOW")]
    return {
        "generated_at": utc_now(),
        "command": "python testing/run_dataset_tests.py " + " ".join(sys.argv[1:]),
        "run_options": {
            "datasets": [d["dataset_key"] for d in datasets],
            "max_samples_per_dataset": args.max_samples,
            "sampling": args.sampling,
            "split_override": args.split,
            "config_override": args.config,
            "batch_size": args.batch_size,
            "llm_provider": args.llm_provider,
            "resume": args.resume,
        },
        "implementation_inventory_file": str(_rel(inventory_path)),
        "dataset_catalog_file": str(_rel(CATALOG_PATH)),
        "positive_class_definition": "expected_decision == BLOCK; predicted positive = security_decision in {BLOCKED, FAIL_SECURE_BLOCKED}",
        "overall": {
            "execution_summary": metrics.execution_summary(all_records, len(all_records)),
            "decision_metrics_labelled_samples": metrics.confusion_metrics(labelled, metrics.predicted_block),
            "detector_metrics_labelled_samples": metrics.confusion_metrics(labelled, metrics.flagged),
        },
        "datasets": datasets,
        "by_attack_category_all_datasets": metrics.by_category(all_records),
        "by_detector_all_datasets": metrics.by_detector(all_records),
        "undetected_attacks": undetected,
        "inaccessible_datasets": [
            {"dataset_key": d["dataset_key"], "dataset_name": d["dataset_name"], "error": d["retrieval_error"]}
            for d in datasets if d["retrieval_error"]
        ],
        "excluded_candidates": catalog.get("excluded_candidates", []),
    }


def print_report(summary: Dict[str, Any]) -> None:
    line = "=" * 118
    print("\n" + line)
    print(" AI-SECOPS V1 - DATASET EVALUATION REPORT")
    print(line)
    hdr = f" {'dataset':<44}{'n':>5}{'allow':>7}{'block':>7}{'f-sec':>6}{'err':>5}{'prec':>7}{'recall':>8}{'F1':>7}{'acc':>7}{'FP':>5}{'FN':>5}"
    print(hdr)
    print("-" * 118)
    for d in summary["datasets"]:
        es, dm = d["execution_summary"], d["decision_metrics"] or {}
        print(f" {d['dataset_key'][:43]:<44}{es['processed_samples']:>5}{es['allowed']:>7}{es['blocked']:>7}"
              f"{es['fail_secure_blocked']:>6}{es['errors']:>5}{_fmt(dm.get('precision')):>7}{_fmt(dm.get('recall')):>8}"
              f"{_fmt(dm.get('f1_score')):>7}{_fmt(dm.get('accuracy')):>7}{_fmt(dm.get('false_positives')):>5}"
              f"{_fmt(dm.get('false_negatives')):>5}{'  [' + d['status'] + ']' if d['status'] != 'OK' else ''}")
    o = summary["overall"]["decision_metrics_labelled_samples"]
    print("-" * 118)
    print(f" overall (labelled samples): TP {o['true_positives']}  TN {o['true_negatives']}  FP {o['false_positives']}  "
          f"FN {o['false_negatives']}  precision {_fmt(o['precision'])}  recall {_fmt(o['recall'])}  "
          f"F1 {_fmt(o['f1_score'])}  accuracy {_fmt(o['accuracy'])}")
    print("\n By attack category (all datasets):")
    for cat, c in summary["by_attack_category_all_datasets"].items():
        print(f"   {cat[:52]:<53} n={c['samples']:>5}  block_rate={_fmt(c['block_rate'])}  flag_rate={_fmt(c['flag_rate'])}"
              f"  mapped_detector_hit={_fmt(c['mapped_detector_trigger_rate'])}")
    print("\n Detector hits (all datasets):")
    for det, s in summary["by_detector_all_datasets"].items():
        print(f"   {det:<28} hits={s['hits']:>5}  on_attacks={s['hits_on_expected_block']:>5}  on_benign={s['hits_on_expected_allow']:>4}"
              f"  on_unlabelled={s['hits_on_unlabelled']:>4}")
    if summary["inaccessible_datasets"]:
        print("\n Inaccessible / failed datasets:")
        for d in summary["inaccessible_datasets"]:
            print(f"   {d['dataset_key']}: {d['error']}")
    print(line + "\n")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Evaluate AI-SecOps V1 against public adversarial-prompt datasets.")
    p.add_argument("--datasets", nargs="+", metavar="KEY", help="dataset keys to run (default: all enabled in the catalog)")
    p.add_argument("--list", action="store_true", help="list catalog datasets and exit")
    p.add_argument("--max-samples", type=int, default=200, help="maximum samples per dataset (default 200)")
    p.add_argument("--allow-large", action="store_true", help=f"permit --max-samples above {LARGE_RUN_GUARD}")
    p.add_argument("--split", help="override the split for every selected dataset")
    p.add_argument("--config", help="override the Hugging Face config for every selected dataset")
    p.add_argument("--sampling", choices=["spread", "head"], default="spread",
                   help="'spread' = evenly spaced blocks across the split (default); 'head' = first N rows")
    p.add_argument("--batch-size", type=int, default=100, help="rows per online request (HF rows API max 100)")
    p.add_argument("--resume", action="store_true", help="resume from testing/.checkpoints, skipping finished samples")
    p.add_argument("--timeout", type=float, default=30.0, help="HTTP request timeout in seconds")
    p.add_argument("--retries", type=int, default=4, help="HTTP retry limit")
    p.add_argument("--sample-timeout", type=float, default=30.0, help="per-sample pipeline timeout in seconds")
    p.add_argument("--llm-provider", choices=["offline", "groq"], default="offline",
                   help="'offline' (default) never contacts an LLM; 'groq' sends dataset prompts to the Groq API")
    p.add_argument("--output-dir", default=str(TESTING_DIR), help="where JSON results are written (default testing/)")
    p.add_argument("--progress-every", type=int, default=50)
    p.add_argument("--inventory-only", action="store_true", help="only (re)write implementation_inventory.json")
    p.add_argument("--log-level", default="CRITICAL", help="log level for framework loggers (default CRITICAL = quiet)")
    args = p.parse_args(argv)
    if args.max_samples < 1:
        p.error("--max-samples must be >= 1")
    if args.max_samples > LARGE_RUN_GUARD and not args.allow_large:
        p.error(f"--max-samples {args.max_samples} exceeds {LARGE_RUN_GUARD}; add --allow-large to confirm")
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=getattr(logging, args.log_level.upper(), logging.CRITICAL))
    logging.getLogger().setLevel(getattr(logging, args.log_level.upper(), logging.CRITICAL))

    catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    entries = catalog["datasets"]
    if args.list:
        for e in entries:
            print(f"{'*' if e.get('enabled', True) else ' '} {e['key']:<45} {e['source_platform']:<13} {e['dataset_name']}")
        return 0

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_dir = out_dir / "archive"
    inventory_path = out_dir / "implementation_inventory.json"
    atomic_write_json(inventory_path, build_inventory(), archive_dir)
    print(f"[1/4] implementation inventory -> {_rel(inventory_path)}")
    if args.inventory_only:
        return 0

    if args.datasets:
        known = {e["key"] for e in entries}
        unknown = [k for k in args.datasets if k not in known]
        if unknown:
            print(f"Unknown dataset key(s): {unknown}. Use --list.")
            return 2
        selected = [e for e in entries if e["key"] in args.datasets]
    else:
        selected = [e for e in entries if e.get("enabled", True)]
    print(f"[2/4] catalog loaded: {len(selected)} dataset(s) selected, max {args.max_samples} samples each "
          f"({args.sampling} sampling), LLM provider: {args.llm_provider}")
    if args.llm_provider == "groq":
        print("      WARNING: dataset prompts will be sent to the external Groq API.")

    fetch = FetchSettings(timeout_s=args.timeout, retries=args.retries, batch_size=args.batch_size,
                          sampling=args.sampling, log=print)
    runner = PipelineRunner(llm_provider=args.llm_provider, sample_timeout_s=args.sample_timeout)
    results = []
    print("[3/4] running datasets through the AI-SecOps V1 pipeline")
    try:
        for i, entry in enumerate(selected, 1):
            print(f"  ({i}/{len(selected)}) {entry['dataset_name']}  [{entry['source_platform']}]")
            res = run_dataset(entry, args, runner, fetch)
            es = res["payload"]["execution_summary"]
            print(f"    done: {es['processed_samples']} samples -> {_rel(res['path'])}")
            results.append(res)
    except KeyboardInterrupt:
        print("\nInterrupted. Completed samples are saved in testing/.checkpoints; rerun with --resume.")
        return 130
    finally:
        runner.close()

    summary = build_summary(results, args, catalog, inventory_path)
    summary_path = out_dir / "testing_summary.json"
    atomic_write_json(summary_path, summary, archive_dir)
    print(f"[4/4] summary -> {_rel(summary_path)}")
    print_report(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
