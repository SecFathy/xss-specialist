"""Bootstrap confidence intervals for LiveBench-v2 metrics."""
from __future__ import annotations

import numpy as np


def bootstrap_ci(rows: list[dict], metric_fn, n_boot: int = 10000, alpha: float = 0.05):
    """Bootstrap a metric over scored rows. Returns (point, ci_lower, ci_upper)."""
    point = metric_fn(rows)
    if point is None:
        return (None, None, None)
    rng = np.random.default_rng(42)
    n = len(rows)
    estimates = []
    for _ in range(n_boot):
        sample = [rows[i] for i in rng.integers(0, n, size=n)]
        v = metric_fn(sample)
        if v is not None:
            estimates.append(v)
    if not estimates:
        return (point, None, None)
    lo = float(np.percentile(estimates, 100 * alpha / 2))
    hi = float(np.percentile(estimates, 100 * (1 - alpha / 2)))
    return (point, lo, hi)


# ---- metric functions (each takes a list of row dicts) ----

def precision(rows):
    tp = sum(r["predicted_positive"] and r["gt_vulnerable"] for r in rows)
    fp = sum(r["predicted_positive"] and not r["gt_vulnerable"] for r in rows)
    return tp / (tp + fp) if (tp + fp) else None


def recall(rows):
    tp = sum(r["predicted_positive"] and r["gt_vulnerable"] for r in rows)
    fn = sum(not r["predicted_positive"] and r["gt_vulnerable"] for r in rows)
    return tp / (tp + fn) if (tp + fn) else None


def fpr(rows):
    fp = sum(r["predicted_positive"] and not r["gt_vulnerable"] for r in rows)
    tn = sum(not r["predicted_positive"] and not r["gt_vulnerable"] for r in rows)
    return fp / (fp + tn) if (fp + tn) else None


def fnr(rows):
    fn = sum(not r["predicted_positive"] and r["gt_vulnerable"] for r in rows)
    tp = sum(r["predicted_positive"] and r["gt_vulnerable"] for r in rows)
    return fn / (fn + tp) if (fn + tp) else None


def nearmiss_leakage(rows):
    nm = [r for r in rows if r.get("category") == "sanitizer_nearmiss"]
    if not nm:
        return None
    return sum(not r["predicted_positive"] for r in nm) / len(nm)


def confirmed_exec_accuracy(rows):
    vuln = [r for r in rows if r["gt_vulnerable"]]
    if not vuln:
        return None
    return sum(r["confirmed"] for r in vuln) / len(vuln)


_ALL_METRICS = {
    "precision": precision,
    "recall": recall,
    "fpr": fpr,
    "fnr": fnr,
    "nearmiss_leakage": nearmiss_leakage,
    "confirmed_exec_accuracy": confirmed_exec_accuracy,
}


def compute_all_cis(rows: list[dict], n_boot: int = 10000) -> dict:
    """Compute bootstrap CIs for all standard metrics."""
    out = {}
    for name, fn in _ALL_METRICS.items():
        pt, lo, hi = bootstrap_ci(rows, fn, n_boot=n_boot)
        out[name] = {"point": pt, "ci_lower": lo, "ci_upper": hi}
    return out
