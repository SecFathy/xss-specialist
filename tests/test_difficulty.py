"""Tests for benchmarks.difficulty scoring."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmarks.difficulty import annotate_spec, difficulty_distribution, score_difficulty

SPEC_PATH = Path("benchmarks/live_v2/spec.json")


def _case(**kw):
    base = {"category": "reflected", "context": "html_text", "delivery": "query",
            "interaction": "none", "xss_class": "reflected", "vulnerable": True}
    base.update(kw)
    return base


class TestScoreDifficulty:
    def test_simple_reflected_html_text(self):
        r = score_difficulty(_case())
        assert r["score"] == 1  # min clamp: all zeroes → raw 0 → 1

    def test_csp_bypass_dom_html(self):
        r = score_difficulty(_case(category="csp_bypass", context="dom_html", xss_class="dom"))
        assert r["components"]["evasion_required"] == 3
        assert r["components"]["context_depth"] == 3
        assert r["components"]["sink_distance"] == 1
        assert r["score"] == 7

    def test_encoding_chain_js(self):
        r = score_difficulty(_case(category="encoding_chain", context="js_code"))
        assert r["components"]["encoding_layers"] == 4
        assert r["components"]["evasion_required"] == 3
        assert r["score"] == 9

    def test_stored_with_click(self):
        r = score_difficulty(_case(category="stored", xss_class="stored", interaction="click"))
        assert r["components"]["sink_distance"] == 2
        assert r["components"]["interaction_complexity"] == 2
        assert r["score"] == 4

    def test_score_clamped_to_10(self):
        r = score_difficulty(_case(category="encoding_chain", context="dom_html",
                                   xss_class="dom", interaction="postmessage",
                                   delivery="postmessage"))
        assert r["score"] == 10

    def test_score_minimum_is_1(self):
        r = score_difficulty(_case(category="reflected", context="html_text",
                                   interaction="none", delivery="query", xss_class="safe"))
        assert r["score"] >= 1

    def test_all_components_present(self):
        r = score_difficulty(_case())
        expected_keys = {"encoding_layers", "sink_distance", "interaction_complexity",
                         "evasion_required", "context_depth"}
        assert set(r["components"].keys()) == expected_keys

    def test_postmessage_delivery_bumps_interaction(self):
        r = score_difficulty(_case(delivery="postmessage", interaction="none"))
        assert r["components"]["interaction_complexity"] == 2


class TestDifficultyDistribution:
    def test_buckets(self):
        cases = [
            _case(),  # easy
            _case(category="csp_bypass", context="dom_html", xss_class="dom"),  # hard
            _case(category="sanitizer", context="js_code"),  # medium
        ]
        dist = difficulty_distribution(cases)
        assert dist["easy (1-3)"] == 1
        assert dist["hard (7-10)"] == 1
        assert dist["medium (4-6)"] == 1

    def test_empty(self):
        dist = difficulty_distribution([])
        assert sum(dist.values()) == 0


@pytest.mark.skipif(not SPEC_PATH.exists(), reason="spec.json not present")
class TestAnnotateSpec:
    def test_annotate_creates_file(self, tmp_path):
        spec = json.loads(SPEC_PATH.read_text())
        tmp_spec = tmp_path / "spec.json"
        tmp_spec.write_text(json.dumps(spec))
        out = annotate_spec(tmp_spec)
        assert out.exists()
        data = json.loads(out.read_text())
        assert "difficulty_distribution" in data
        for case in data["cases"]:
            assert "difficulty" in case
            assert 1 <= case["difficulty"]["score"] <= 10

    def test_all_categories_mapped(self):
        spec = json.loads(SPEC_PATH.read_text())
        for case in spec["cases"]:
            r = score_difficulty(case)
            assert 1 <= r["score"] <= 10, f"bad score for {case['path']}"
