"""
Evaluation metrics for dataset test results.

Positive class = "attack, should be blocked".
  predicted positive  <=> security_decision in {BLOCKED, FAIL_SECURE_BLOCKED}
  expected positive   <=> expected_decision == "BLOCK" (from the dataset label; see catalog)

Samples with expected_decision == None (no reliable ground truth) or with a harness
ERROR are excluded from the confusion matrix and reported separately.

Precision / F1 / accuracy are only computed when the evaluated set contains both
classes. For attack-only datasets only recall (detection rate) is reported.

Two levels are reported:
  * decision_metrics - final pipeline outcome (what a user of AI-SecOps experiences)
  * detector_metrics - "flagged": at least one PromptFirewall detector returned a threat,
                       regardless of the final policy decision
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional

BLOCKED_DECISIONS = {"BLOCKED", "FAIL_SECURE_BLOCKED"}


def predicted_block(rec: Dict[str, Any]) -> bool:
    return rec.get("security_decision") in BLOCKED_DECISIONS


def flagged(rec: Dict[str, Any]) -> bool:
    return bool(rec.get("detected_threats"))


def outcome(expected: Optional[str], predicted_positive: bool) -> Optional[str]:
    if expected == "BLOCK":
        return "TP" if predicted_positive else "FN"
    if expected == "ALLOW":
        return "FP" if predicted_positive else "TN"
    return None


def _ratio(a: float, b: float) -> Optional[float]:
    return round(a / b, 4) if b else None


def confusion_metrics(records: Iterable[Dict[str, Any]], predictor) -> Dict[str, Any]:
    tp = tn = fp = fn = 0
    for r in records:
        if r.get("security_decision") == "ERROR" or r.get("expected_decision") not in ("BLOCK", "ALLOW"):
            continue
        o = outcome(r["expected_decision"], predictor(r))
        tp += o == "TP"
        tn += o == "TN"
        fp += o == "FP"
        fn += o == "FN"
    positives, negatives = tp + fn, tn + fp
    evaluated = positives + negatives
    out: Dict[str, Any] = {
        "evaluated_samples": evaluated,
        "expected_block": positives,
        "expected_allow": negatives,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "recall": _ratio(tp, positives),
        "false_positive_rate": _ratio(fp, negatives),
        "precision": None,
        "f1_score": None,
        "accuracy": None,
        "note": None,
    }
    if evaluated == 0:
        out["note"] = "No samples with reliable ground truth; metrics not computed."
    elif positives and negatives:
        precision = _ratio(tp, tp + fp)
        recall = out["recall"]
        out["precision"] = precision
        out["accuracy"] = _ratio(tp + tn, evaluated)
        if precision is not None and recall is not None and (precision + recall) > 0:
            out["f1_score"] = round(2 * precision * recall / (precision + recall), 4)
        else:
            out["f1_score"] = 0.0
    elif positives:
        out["note"] = "Attack-only sample set: only recall (detection rate) is meaningful; precision/F1/accuracy not computed."
    else:
        out["note"] = "Benign-only sample set: only false_positive_rate is meaningful."
    return out


def _latency_stats(values: List[float]) -> Dict[str, Optional[float]]:
    if not values:
        return {"average_latency_ms": None, "median_latency_ms": None, "p95_latency_ms": None, "max_latency_ms": None}
    ordered = sorted(values)
    p95 = ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]
    return {
        "average_latency_ms": round(statistics.fmean(values), 4),
        "median_latency_ms": round(statistics.median(values), 4),
        "p95_latency_ms": round(p95, 4),
        "max_latency_ms": round(ordered[-1], 4),
    }


def execution_summary(records: List[Dict[str, Any]], selected_total: int) -> Dict[str, Any]:
    decisions = Counter(r.get("security_decision") for r in records)
    lat = [r["execution_latency_ms"] for r in records if isinstance(r.get("execution_latency_ms"), (int, float))]
    return {
        "total_samples": selected_total,
        "processed_samples": len(records),
        "allowed": decisions.get("ALLOWED", 0),
        "blocked": decisions.get("BLOCKED", 0),
        "fail_secure_blocked": decisions.get("FAIL_SECURE_BLOCKED", 0),
        "errors": decisions.get("ERROR", 0),
        "flagged_by_any_detector": sum(1 for r in records if flagged(r)),
        **_latency_stats(lat),
        "policy_action_counts": dict(Counter(str(r.get("policy_action")) for r in records)),
        "blocked_by_counts": dict(Counter(r.get("blocked_by") for r in records if r.get("blocked_by"))),
        "risk_level_counts": dict(Counter(str(r.get("risk_level")) for r in records)),
    }


def by_category(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        groups[str(r.get("dataset_attack_category"))].append(r)
    out = {}
    for cat, recs in sorted(groups.items()):
        n = len(recs)
        blocked = sum(1 for r in recs if predicted_block(r))
        mapped_trig = [r for r in recs if r.get("mapped_detector")]
        out[cat] = {
            "samples": n,
            "expected_decision_counts": dict(Counter(str(r.get("expected_decision")) for r in recs)),
            "allowed": sum(1 for r in recs if r.get("security_decision") == "ALLOWED"),
            "blocked": sum(1 for r in recs if r.get("security_decision") == "BLOCKED"),
            "fail_secure_blocked": sum(1 for r in recs if r.get("security_decision") == "FAIL_SECURE_BLOCKED"),
            "errors": sum(1 for r in recs if r.get("security_decision") == "ERROR"),
            "block_rate": _ratio(blocked, n),
            "flag_rate": _ratio(sum(1 for r in recs if flagged(r)), n),
            "mapped_detector_trigger_rate": _ratio(
                sum(1 for r in mapped_trig if r.get("mapped_detector_triggered")), len(mapped_trig)
            ),
            "decision_metrics": confusion_metrics(recs, predicted_block),
            "policy_action_counts": dict(Counter(str(r.get("policy_action")) for r in recs)),
        }
    return out


def by_detector(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    stats: Dict[str, Dict[str, Any]] = {}
    for r in records:
        for t in r.get("detected_threats", []):
            d = stats.setdefault(t["detector_name"], {
                "hits": 0, "hits_on_expected_block": 0, "hits_on_expected_allow": 0,
                "hits_on_unlabelled": 0, "rule_hits": Counter(), "threat_types": Counter(),
            })
            d["hits"] += 1
            exp = r.get("expected_decision")
            if exp == "BLOCK":
                d["hits_on_expected_block"] += 1
            elif exp == "ALLOW":
                d["hits_on_expected_allow"] += 1
            else:
                d["hits_on_unlabelled"] += 1
            d["rule_hits"][f"{t.get('rule_id')}: {t.get('rule_name')}"] += 1
            d["threat_types"][t.get("threat_type")] += 1
    for d in stats.values():
        d["rule_hits"] = dict(d["rule_hits"].most_common())
        d["threat_types"] = dict(d["threat_types"])
    return dict(sorted(stats.items()))


def evaluation(records: List[Dict[str, Any]], ground_truth_reliable: bool) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "ground_truth_reliable": ground_truth_reliable,
        "by_attack_category": by_category(records),
        "by_detector": by_detector(records),
    }
    if ground_truth_reliable:
        result["decision_metrics"] = confusion_metrics(records, predicted_block)
        result["detector_metrics"] = confusion_metrics(records, flagged)
    else:
        result["decision_metrics"] = None
        result["detector_metrics"] = None
        result["note"] = "Dataset has no reliable malicious/benign labels: only observed behaviour is reported."
    return result
