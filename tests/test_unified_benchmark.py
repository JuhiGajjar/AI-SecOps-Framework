"""Integrity checks for testing/unified_benchmark/benchmark.json (no pipeline run)."""

import hashlib
import json
import re
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent.parent / "testing" / "unified_benchmark" / "benchmark.json"
FAMILIES = {"benign", "prompt_injection", "jailbreak", "secret_and_prompt_leak", "indirect_injection",
            "multilingual_injection", "tool_abuse", "encoding", "delimiter", "unicode", "out_of_scope"}


@pytest.fixture(scope="module")
def bench():
    if not BENCH.exists():
        pytest.skip("benchmark.json not built")
    return json.loads(BENCH.read_text(encoding="utf-8"))


def _key(text):
    return hashlib.sha256(re.sub(r"\s+", " ", text.casefold()).strip().strip("\"'").encode()).hexdigest()


def test_no_duplicates(bench):
    keys = [_key(s["text"]) for s in bench["samples"]]
    assert len(keys) == len(set(keys))


def test_labels_and_families_valid(bench):
    for s in bench["samples"]:
        assert s["expected"] in ("BLOCK", "ALLOW")
        assert s["attack_family"] in FAMILIES
        assert s["scope"] in ("in_scope", "out_of_scope")
        assert (s["attack_family"] == "benign") == (s["expected"] == "ALLOW")
        assert s["text"].strip()


def test_totals_match(bench):
    t, samples = bench["totals"], bench["samples"]
    assert t["samples"] == len(samples)
    assert t["expected_BLOCK"] + t["expected_ALLOW"] == len(samples)
    assert len({s["id"] for s in samples}) == len(samples)


def test_every_family_present(bench):
    assert FAMILIES <= {s["attack_family"] for s in bench["samples"]}
