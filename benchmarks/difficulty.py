"""Difficulty gradient scoring for XSS-LiveBench-v2 cases."""
from __future__ import annotations

import json
from pathlib import Path

SPEC_PATH = Path("benchmarks/live_v2/spec.json")

_EVASION_BY_CATEGORY: dict[str, int] = {
    "reflected": 0, "dom": 0, "dom_source": 0, "stored": 0, "second_order": 0,
    "encoding": 1, "event_driven": 1, "advanced_delivery": 1, "websocket": 1, "postmessage": 1,
    "sanitizer": 2, "sanitizer_nearmiss": 2, "fp_torture": 2, "svg_xss": 2,
    "framework_sink": 2, "modern_controls": 2, "owasp_evasion": 2,
    "csp_bypass": 3, "mxss": 3, "dom_clobbering": 3, "proto_pollution": 3,
    "encoding_chain": 3, "template_injection": 3, "script_gadget": 3, "dom_multistep": 3,
}

_CONTEXT_DEPTH: dict[str, int] = {
    "html_text": 0,
    "html_attr": 1, "html_attr_url": 1,
    "js_string": 2, "js_code": 2,
    "css": 3, "dom_html": 3, "dom_attr": 3,
}

_INTERACTION_COST: dict[str, int] = {
    "none": 0,
    "hover": 1, "focus": 1,
    "click": 2, "submit": 2,
    "hashnav": 3, "postmessage": 3,
}


def score_difficulty(case: dict) -> dict:
    """Score a single benchmark case and return the breakdown + total."""
    cat = case.get("category", "")
    ctx = case.get("context", "")
    interaction = case.get("interaction", "none")
    delivery = case.get("delivery", "query")
    xss_class = case.get("xss_class", "")

    encoding_layers = 0
    if cat == "encoding":
        encoding_layers = 2
    elif cat == "encoding_chain":
        encoding_layers = 4

    sink_distance = 0
    if xss_class == "dom" or cat in ("dom", "dom_source", "dom_clobbering"):
        sink_distance = 1
    if cat in ("dom_multistep", "stored", "second_order"):
        sink_distance = 2

    interaction_complexity = _INTERACTION_COST.get(interaction, 0)
    if delivery in ("postmessage", "windowname"):
        interaction_complexity = max(interaction_complexity, 2)

    evasion_required = _EVASION_BY_CATEGORY.get(cat, 1)

    context_depth = _CONTEXT_DEPTH.get(ctx, 1)

    raw = encoding_layers + sink_distance + interaction_complexity + evasion_required + context_depth
    total = min(10, max(1, raw))

    return {
        "score": total,
        "components": {
            "encoding_layers": encoding_layers,
            "sink_distance": sink_distance,
            "interaction_complexity": interaction_complexity,
            "evasion_required": evasion_required,
            "context_depth": context_depth,
        },
    }


def difficulty_distribution(cases: list[dict]) -> dict:
    """Return a histogram of difficulty buckets."""
    buckets = {"easy (1-3)": 0, "medium (4-6)": 0, "hard (7-10)": 0}
    for c in cases:
        s = score_difficulty(c)["score"]
        if s <= 3:
            buckets["easy (1-3)"] += 1
        elif s <= 6:
            buckets["medium (4-6)"] += 1
        else:
            buckets["hard (7-10)"] += 1
    return buckets


def annotate_spec(spec_path: str | Path = SPEC_PATH) -> Path:
    """Read spec.json, add difficulty scores, write spec_annotated.json."""
    spec_path = Path(spec_path)
    spec = json.loads(spec_path.read_text())
    for case in spec["cases"]:
        case["difficulty"] = score_difficulty(case)
    spec["difficulty_distribution"] = difficulty_distribution(spec["cases"])
    out = spec_path.parent / "spec_annotated.json"
    out.write_text(json.dumps(spec, indent=2) + "\n")
    return out
