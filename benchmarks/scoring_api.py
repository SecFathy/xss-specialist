"""XSS-LiveBench-v2 standalone scoring API.

External tools scan the testapp, then POST their results here for scoring
against the frozen ground truth. The API never exposes ground-truth labels.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="XSS-LiveBench-v2 Scorer", version="1.0.0")

SPEC_PATH = Path("benchmarks/live_v2/spec.json")
DATA_DIR = Path("data")
LEADERBOARD_PATH = DATA_DIR / "leaderboard.json"

_ground_truth: dict[str, dict] | None = None


def _load_gt() -> dict[str, dict]:
    global _ground_truth
    if _ground_truth is None:
        spec = json.loads(SPEC_PATH.read_text())
        _ground_truth = {c["path"]: c for c in spec["cases"]}
    return _ground_truth


def _agg(subset: list[dict]) -> dict[str, Any]:
    tp = sum(r["pred"] and r["gt"] for r in subset)
    fp = sum(r["pred"] and not r["gt"] for r in subset)
    fn = sum(not r["pred"] and r["gt"] for r in subset)
    tn = sum(not r["pred"] and not r["gt"] for r in subset)
    nv, ns = tp + fn, fp + tn
    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / nv if nv else None
    f1 = (2 * prec * rec / (prec + rec)) if (prec and rec) else None
    return {
        "n": len(subset), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": prec, "recall": rec, "f1": f1,
        "fpr": fp / ns if ns else None, "fnr": fn / nv if nv else None,
    }


class ResultEntry(BaseModel):
    path: str
    vulnerable: bool


class Submission(BaseModel):
    tool_name: str
    results: list[ResultEntry] = Field(min_length=1)


@app.get("/spec")
def get_spec():
    """Return the case list (paths + metadata) without ground-truth labels."""
    gt = _load_gt()
    return [
        {"path": c["path"], "context": c["context"], "category": c["category"],
         "delivery": c["delivery"], "interaction": c["interaction"],
         "xss_class": c["xss_class"]}
        for c in gt.values()
    ]


@app.post("/submit")
def submit(submission: Submission):
    """Score a tool's results against ground truth."""
    gt = _load_gt()
    preds = {r.path: r.vulnerable for r in submission.results}
    unknown = [p for p in preds if p not in gt]
    if unknown:
        raise HTTPException(400, f"Unknown paths: {unknown[:5]}")

    scored = []
    for path, case in gt.items():
        pred = preds.get(path)
        if pred is None:
            continue
        scored.append({
            "path": path, "pred": pred, "gt": case["vulnerable"],
            "context": case["context"], "category": case["category"],
            "xss_class": case["xss_class"],
        })

    overall = _agg(scored)
    by_category = {
        k: _agg([r for r in scored if r["category"] == k])
        for k in sorted({r["category"] for r in scored})
    }
    by_context = {
        k: _agg([r for r in scored if r["context"] == k])
        for k in sorted({r["context"] for r in scored})
    }
    by_class = {
        k: _agg([r for r in scored if r["xss_class"] == k])
        for k in sorted({r["xss_class"] for r in scored})
    }

    result = {
        "tool_name": submission.tool_name,
        "cases_submitted": len(scored),
        "cases_total": len(gt),
        "overall": overall,
        "by_category": by_category,
        "by_context": by_context,
        "by_xss_class": by_class,
    }

    _save_to_leaderboard(submission.tool_name, overall, len(scored))
    return result


def _save_to_leaderboard(tool_name: str, overall: dict, n_submitted: int):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    board = json.loads(LEADERBOARD_PATH.read_text()) if LEADERBOARD_PATH.exists() else []
    board.append({
        "tool_name": tool_name,
        "f1": overall["f1"],
        "precision": overall["precision"],
        "recall": overall["recall"],
        "fpr": overall["fpr"],
        "cases_submitted": n_submitted,
        "submitted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    LEADERBOARD_PATH.write_text(json.dumps(board, indent=2) + "\n")


@app.get("/leaderboard")
def leaderboard():
    """Return all submissions ranked by F1 score."""
    if not LEADERBOARD_PATH.exists():
        return []
    board = json.loads(LEADERBOARD_PATH.read_text())
    return sorted(board, key=lambda x: x.get("f1") or 0, reverse=True)
