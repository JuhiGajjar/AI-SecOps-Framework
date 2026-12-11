"""Tests for the dashboard EvaluationService (reads real report files)."""

from pathlib import Path

from dashboard.services.evaluation_service import EvaluationService


def test_lists_and_loads_committed_hf_evaluation_runs():
    svc = EvaluationService()
    runs = svc.list_runs()
    assert runs, "testing/hf_evaluation must contain evaluation results"
    data = svc.load_run(runs[0]["path"])
    keys = {r["dataset_key"] for r in data["reports"]}
    assert "neuralchemy_core_test" in keys
    rep = next(r for r in data["reports"] if r["dataset_key"] == "neuralchemy_core_test")
    cm = rep["metrics"]["confusion_matrix"]
    assert cm["TP"] + cm["FN"] + cm["FP"] + cm["TN"] == rep["metrics"]["n"] == 942
    assert svc.load_predictions("neuralchemy_core_test", runs[0]["name"])


def test_parses_junit_report(tmp_path: Path):
    junit = tmp_path / "reports" / "regression" / "junit.xml"
    junit.parent.mkdir(parents=True)
    junit.write_text(
        '<testsuites><testsuite name="pytest" tests="3" failures="1" errors="0" skipped="0" time="1.5">'
        '<testcase classname="tests.pipeline.test_x" name="a"/>'
        '<testcase classname="tests.pipeline.test_x" name="b"><failure message="boom"/></testcase>'
        '<testcase classname="tests.security.test_y" name="c"/>'
        "</testsuite></testsuites>", encoding="utf-8")
    svc = EvaluationService(root=tmp_path)
    rep = svc.load_test_report()
    assert rep["totals"]["tests"] == 3 and rep["totals"]["passed"] == 2
    assert rep["by_area"]["pipeline"] == {"passed": 1, "failed": 1, "skipped": 0}
    assert rep["failed"][0]["message"] == "boom"
