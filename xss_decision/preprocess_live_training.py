"""Preprocess live scanner training JSONL for Kev trainer compatibility.

Fixes label-criteria mismatches where the live scanner produces context
labels outside the original criteria set (e.g. html_attr_url, js_block_comment).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

CONTEXT_ADDITIONS = {
    "html_attr_url": "Marker is inside a URL-valued HTML attribute (src, href, action)",
    "js_block_comment": "Marker is inside a JavaScript block comment",
    "mathml": "Marker is inside MathML markup",
    "svg": "Marker is inside SVG markup",
    "html_attr_unquoted": "Marker is in an unquoted HTML attribute value",
    "template": "Marker is inside a client-side template expression",
    "dom_html": "Marker reaches a DOM HTML sink (innerHTML, outerHTML, etc.)",
    "dom_attr": "Marker reaches a DOM attribute sink",
}


def preprocess(input_path: str, output_path: str) -> dict:
    records = []
    fixed = 0
    for line in Path(input_path).read_text().strip().split("\n"):
        if not line.strip():
            continue
        r = json.loads(line)
        for qid, q in r["questions"].items():
            if q["type"] != "choice":
                continue
            label = str(q["label"])
            if label not in q.get("criteria", {}):
                if label in CONTEXT_ADDITIONS:
                    q["criteria"][label] = CONTEXT_ADDITIONS[label]
                    fixed += 1
                else:
                    print(f"WARNING: unknown label {label} for {qid}", file=sys.stderr)
        records.append(r)

    Path(output_path).write_text(
        "\n".join(json.dumps(r, separators=(",", ":")) for r in records) + "\n"
    )
    return {"input": input_path, "output": output_path,
            "records": len(records), "criteria_fixes": fixed}


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()
    result = preprocess(args.input, args.output)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
