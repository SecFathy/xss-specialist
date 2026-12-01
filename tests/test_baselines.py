"""Tests for the baseline comparison harness scoring logic."""
from __future__ import annotations

import subprocess
from unittest.mock import patch

from benchmarks.baselines import (
    _agg, _score, BaselineScanner, comparison_table, ZAPBaseline, NucleiBaseline, DalfoxBaseline,
)


# ---------------------------------------------------------------------------
# Mock scanner for deterministic testing
# ---------------------------------------------------------------------------

class PerfectScanner(BaselineScanner):
    """Returns the ground truth — perfect precision/recall."""
    name = "perfect"

    def __init__(self, cases: list[dict]):
        self._lookup = {c["path"]: c["vulnerable"] for c in cases}

    def scan(self, url: str, param: str) -> dict:
        from urllib.parse import urlparse
        path = urlparse(url).path
        return {"vulnerable": self._lookup.get(path, False),
                "details": "mock", "raw": None}


class AlwaysVulnScanner(BaselineScanner):
    """Marks everything as vulnerable — high recall, terrible FPR."""
    name = "always_vuln"

    def scan(self, url: str, param: str) -> dict:
        return {"vulnerable": True, "details": "always", "raw": None}


class NeverVulnScanner(BaselineScanner):
    """Marks nothing as vulnerable — zero FPs, zero recall."""
    name = "never_vuln"

    def scan(self, url: str, param: str) -> dict:
        return {"vulnerable": False, "details": "never", "raw": None}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

MOCK_CASES = [
    {"path": "/a", "vulnerable": True, "context": "html_text", "xss_class": "reflected", "category": "reflected", "delivery": "query", "interaction": "none"},
    {"path": "/b", "vulnerable": True, "context": "js_code", "xss_class": "dom", "category": "dom", "delivery": "hash", "interaction": "none"},
    {"path": "/c", "vulnerable": False, "context": "html_text", "xss_class": "safe", "category": "reflected", "delivery": "query", "interaction": "none"},
    {"path": "/d", "vulnerable": False, "context": "html_attr", "xss_class": "safe", "category": "fp_torture", "delivery": "query", "interaction": "none"},
    {"path": "/e", "vulnerable": True, "context": "html_text", "xss_class": "reflected", "category": "sanitizer_nearmiss", "delivery": "query", "interaction": "none"},
]


def _make_rows(scanner, cases):
    rows = []
    for c in cases:
        url = f"http://127.0.0.1:8098{c['path']}"
        if c["delivery"] == "query":
            url += "?q=test"
        result = scanner.scan(url, "q")
        rows.append({
            "path": c["path"],
            "predicted_positive": result["vulnerable"],
            "gt_vulnerable": c["vulnerable"],
            "context": c["context"],
            "xss_class": c["xss_class"],
            "category": c["category"],
            "details": result["details"],
        })
    return rows


# ---------------------------------------------------------------------------
# agg() tests
# ---------------------------------------------------------------------------

class TestAgg:
    def test_perfect(self):
        rows = _make_rows(PerfectScanner(MOCK_CASES), MOCK_CASES)
        result = _agg(rows)
        assert result["tp"] == 3
        assert result["tn"] == 2
        assert result["fp"] == 0
        assert result["fn"] == 0
        assert result["precision"] == 1.0
        assert result["recall"] == 1.0
        assert result["fpr"] == 0.0

    def test_always_vuln(self):
        rows = _make_rows(AlwaysVulnScanner(), MOCK_CASES)
        result = _agg(rows)
        assert result["tp"] == 3
        assert result["fp"] == 2
        assert result["fn"] == 0
        assert result["tn"] == 0
        assert result["recall"] == 1.0
        assert result["fpr"] == 1.0

    def test_never_vuln(self):
        rows = _make_rows(NeverVulnScanner(), MOCK_CASES)
        result = _agg(rows)
        assert result["tp"] == 0
        assert result["fp"] == 0
        assert result["fn"] == 3
        assert result["tn"] == 2
        assert result["recall"] == 0.0
        assert result["fpr"] == 0.0

    def test_empty(self):
        result = _agg([])
        assert result["n"] == 0
        assert result["precision"] is None
        assert result["recall"] is None


# ---------------------------------------------------------------------------
# _score() tests
# ---------------------------------------------------------------------------

class TestScore:
    def test_perfect_score(self):
        rows = _make_rows(PerfectScanner(MOCK_CASES), MOCK_CASES)
        metrics = _score(rows, MOCK_CASES)
        assert metrics["overall"]["precision"] == 1.0
        assert metrics["overall"]["recall"] == 1.0
        assert metrics["overall"]["nearmiss_leakage"] == 0.0

    def test_always_vuln_nearmiss(self):
        rows = _make_rows(AlwaysVulnScanner(), MOCK_CASES)
        metrics = _score(rows, MOCK_CASES)
        assert metrics["overall"]["nearmiss_leakage"] == 0.0

    def test_never_vuln_nearmiss(self):
        rows = _make_rows(NeverVulnScanner(), MOCK_CASES)
        metrics = _score(rows, MOCK_CASES)
        assert metrics["overall"]["nearmiss_leakage"] == 1.0

    def test_by_category_keys(self):
        rows = _make_rows(PerfectScanner(MOCK_CASES), MOCK_CASES)
        metrics = _score(rows, MOCK_CASES)
        assert "reflected" in metrics["by_category"]
        assert "dom" in metrics["by_category"]
        assert "fp_torture" in metrics["by_category"]
        assert "sanitizer_nearmiss" in metrics["by_category"]

    def test_by_context_keys(self):
        rows = _make_rows(PerfectScanner(MOCK_CASES), MOCK_CASES)
        metrics = _score(rows, MOCK_CASES)
        assert "html_text" in metrics["by_context"]
        assert "js_code" in metrics["by_context"]
        assert "html_attr" in metrics["by_context"]


# ---------------------------------------------------------------------------
# comparison_table() tests
# ---------------------------------------------------------------------------

class TestComparisonTable:
    def test_format(self):
        our = {
            "overall": {"precision": 0.987, "recall": 0.994, "fpr": 0.029,
                        "fnr": 0.006, "nearmiss_leakage": 0.0},
            "n": 225, "runtime_s": 611.0,
        }
        baseline = {
            "nuclei": {
                "metrics": {
                    "overall": {"precision": 0.5, "recall": 0.3, "fpr": 0.2,
                                "fnr": 0.7, "nearmiss_leakage": 0.8},
                    "n": 225, "runtime_s": 120.0,
                },
            },
        }
        table = comparison_table(our, baseline)
        assert "xss-specialist" in table
        assert "nuclei" in table
        assert "0.987" in table
        assert "0.500" in table
        lines = table.strip().split("\n")
        assert len(lines) == 4  # header + sep + 2 data rows

    def test_empty_baselines(self):
        our = {
            "overall": {"precision": 1.0, "recall": 1.0, "fpr": 0.0,
                        "fnr": 0.0, "nearmiss_leakage": 0.0},
            "n": 10, "runtime_s": 5.0,
        }
        table = comparison_table(our, {})
        lines = table.strip().split("\n")
        assert len(lines) == 3  # header + sep + 1 row


# ---------------------------------------------------------------------------
# Scanner availability
# ---------------------------------------------------------------------------

class TestAvailability:
    def test_zap_not_installed(self):
        with patch("shutil.which", return_value=None):
            assert ZAPBaseline().available() is False

    def test_nuclei_not_installed(self):
        with patch("shutil.which", return_value=None):
            assert NucleiBaseline().available() is False

    def test_dalfox_not_installed(self):
        with patch("shutil.which", return_value=None):
            assert DalfoxBaseline().available() is False

    def test_nuclei_scan_not_found(self):
        scanner = NucleiBaseline()
        with patch("subprocess.run", side_effect=FileNotFoundError):
            result = scanner.scan("http://127.0.0.1:8098/test?q=x", "q")
            assert result["vulnerable"] is False
            assert "not found" in result["details"]

    def test_dalfox_scan_not_found(self):
        scanner = DalfoxBaseline()
        with patch("subprocess.run", side_effect=FileNotFoundError):
            result = scanner.scan("http://127.0.0.1:8098/test?q=x", "q")
            assert result["vulnerable"] is False
            assert "not found" in result["details"]

    def test_nuclei_scan_timeout(self):
        scanner = NucleiBaseline()
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("nuclei", 60)):
            result = scanner.scan("http://127.0.0.1:8098/test?q=x", "q")
            assert result["vulnerable"] is False
            assert "timeout" in result["details"]

    def test_dalfox_scan_timeout(self):
        scanner = DalfoxBaseline()
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("dalfox", 60)):
            result = scanner.scan("http://127.0.0.1:8098/test?q=x", "q")
            assert result["vulnerable"] is False
            assert "timeout" in result["details"]
