"""Tests for benchmarks.stats bootstrap CI module."""
from __future__ import annotations

import pytest

from benchmarks.stats import (
    bootstrap_ci,
    compute_all_cis,
    confirmed_exec_accuracy,
    fnr,
    fpr,
    nearmiss_leakage,
    precision,
    recall,
)


def _make_rows(tp=10, fp=1, fn=1, tn=5, n_nearmiss_tp=5, n_nearmiss_fn=0):
    rows = []
    for _ in range(tp):
        rows.append({"predicted_positive": True, "gt_vulnerable": True,
                      "confirmed": True, "category": "reflected"})
    for _ in range(fp):
        rows.append({"predicted_positive": True, "gt_vulnerable": False,
                      "confirmed": False, "category": "reflected"})
    for _ in range(fn):
        rows.append({"predicted_positive": False, "gt_vulnerable": True,
                      "confirmed": False, "category": "reflected"})
    for _ in range(tn):
        rows.append({"predicted_positive": False, "gt_vulnerable": False,
                      "confirmed": False, "category": "reflected"})
    for _ in range(n_nearmiss_tp):
        rows.append({"predicted_positive": True, "gt_vulnerable": True,
                      "confirmed": True, "category": "sanitizer_nearmiss"})
    for _ in range(n_nearmiss_fn):
        rows.append({"predicted_positive": False, "gt_vulnerable": True,
                      "confirmed": False, "category": "sanitizer_nearmiss"})
    return rows


class TestMetricFunctions:
    def test_precision(self):
        rows = _make_rows(tp=9, fp=1, fn=0, tn=0, n_nearmiss_tp=0)
        assert precision(rows) == pytest.approx(9 / 10)

    def test_recall(self):
        rows = _make_rows(tp=9, fp=0, fn=1, tn=0, n_nearmiss_tp=0)
        assert recall(rows) == pytest.approx(9 / 10)

    def test_fpr(self):
        rows = _make_rows(tp=0, fp=2, fn=0, tn=8, n_nearmiss_tp=0)
        assert fpr(rows) == pytest.approx(2 / 10)

    def test_fnr(self):
        rows = _make_rows(tp=8, fp=0, fn=2, tn=0, n_nearmiss_tp=0)
        assert fnr(rows) == pytest.approx(2 / 10)

    def test_nearmiss_leakage_zero(self):
        rows = _make_rows(tp=0, fp=0, fn=0, tn=0, n_nearmiss_tp=5, n_nearmiss_fn=0)
        assert nearmiss_leakage(rows) == 0.0

    def test_nearmiss_leakage_some(self):
        rows = _make_rows(tp=0, fp=0, fn=0, tn=0, n_nearmiss_tp=4, n_nearmiss_fn=1)
        assert nearmiss_leakage(rows) == pytest.approx(1 / 5)

    def test_confirmed_exec_accuracy(self):
        rows = _make_rows(tp=8, fp=0, fn=2, tn=0, n_nearmiss_tp=0)
        assert confirmed_exec_accuracy(rows) == pytest.approx(8 / 10)

    def test_empty_returns_none(self):
        assert precision([]) is None
        assert recall([]) is None


class TestBootstrapCI:
    def test_returns_tuple(self):
        rows = _make_rows()
        pt, lo, hi = bootstrap_ci(rows, precision, n_boot=500)
        assert pt is not None
        assert lo <= pt <= hi

    def test_perfect_score_tight_ci(self):
        rows = _make_rows(tp=50, fp=0, fn=0, tn=20)
        pt, lo, hi = bootstrap_ci(rows, precision, n_boot=2000)
        assert pt == 1.0
        assert lo >= 0.95

    def test_none_metric(self):
        rows = [{"predicted_positive": False, "gt_vulnerable": False,
                 "confirmed": False, "category": "x"}]
        pt, lo, hi = bootstrap_ci(rows, precision, n_boot=100)
        assert pt is None

    def test_ci_width_shrinks_with_more_data(self):
        small = _make_rows(tp=5, fp=1, fn=1, tn=3)
        large = _make_rows(tp=50, fp=10, fn=10, tn=30)
        _, lo_s, hi_s = bootstrap_ci(small, precision, n_boot=2000)
        _, lo_l, hi_l = bootstrap_ci(large, precision, n_boot=2000)
        assert (hi_l - lo_l) < (hi_s - lo_s)


class TestComputeAllCIs:
    def test_all_keys_present(self):
        rows = _make_rows()
        cis = compute_all_cis(rows, n_boot=500)
        for key in ("precision", "recall", "fpr", "fnr",
                     "nearmiss_leakage", "confirmed_exec_accuracy"):
            assert key in cis
            assert "point" in cis[key]
            assert "ci_lower" in cis[key]
            assert "ci_upper" in cis[key]
