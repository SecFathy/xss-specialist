"""Enrich Kev training data with OffsecCyber XSS records.

Extracts XSS-relevant knowledge from the OffsecCyber dataset and converts
it into Kev decision training format (state + questions).

Sources:
- portswigger_labs_sft: Lab walkthroughs → strategy/escalation training
- h1: Bug bounty reports → triage/analyze/interpret training
- web_offensive_elite_v2_sft: Payload technique docs → strategy training
- qwen_cve: CVE analysis → triage/analyze training

Usage:
    python -m xss_decision.enrich_from_offsec \
        --dataset datasets/OffsecCyber/train.jsonl \
        --existing reports/live_assessments/livebench_v2/kev_training_v2.jsonl \
        --out reports/live_assessments/livebench_v2/kev_training_enriched.jsonl
"""
from __future__ import annotations

import argparse
import json
import hashlib
import re
import logging
from collections import Counter
from pathlib import Path

log = logging.getLogger("xss.enrich")

CONTEXT_MAP = {
    "html": "html_text", "attribute": "html_attr", "href": "html_attr",
    "javascript": "js_string", "js": "js_string", "script": "js_code",
    "dom": "dom_html", "innerhtml": "dom_html", "document.write": "dom_html",
    "svg": "svg", "css": "css", "style": "css", "template": "template",
    "template literal": "js_string", "comment": "html_comment",
    "url": "html_attr", "event handler": "html_attr",
    "unquoted": "html_attr_unquoted",
}

STRATEGY_MAP = {
    "img": "img-onerror", "svg": "svg-onload", "iframe": "iframe-srcdoc",
    "body": "body-onload", "input": "input-onfocus", "details": "details-open",
    "onerror": "img-onerror", "onload": "svg-onload", "onfocus": "input-onfocus",
    "event handler": "html_text event-handler", "script": "js_string script-inject",
    "template literal": "js_string template-inject",
    "angularjs": "template angular-inject", "angular": "template angular-inject",
    "prototype pollution": "dom_html prototype-pollution",
    "mutation xss": "dom_html mxss", "mxss": "dom_html mxss",
    "dompurify": "dom_html mxss-dompurify",
}

ESCALATION_KEYWORDS = {
    "waf": "waf", "web application firewall": "waf", "cloudflare": "waf",
    "csp": "csp_bypass", "content-security-policy": "csp_bypass",
    "sanitizer": "mxss", "dompurify": "mxss", "sanitize": "mxss",
    "mutation": "mxss", "encoding": "evasion", "filter": "evasion",
    "bypass": "evasion", "unicode": "evasion", "html entities": "evasion",
    "prototype pollution": "prototype_pollution", "taint": "taint",
    "data flow": "taint",
}

CHOICE_CRITERIA = {
    "true_context": {
        "html_text": "In HTML body text", "html_attr": "Inside quoted HTML attribute",
        "html_attr_unquoted": "In unquoted attribute", "js_string": "Inside JS string literal",
        "js_code": "In raw JS code context", "dom_html": "DOM sink (after JS execution)",
        "svg": "Inside SVG element", "css": "Inside style block",
        "html_comment": "Inside HTML comment", "template": "Inside client-side template",
    },
    "escalation": {
        "evasion": "Try OWASP evasion", "mxss": "Try mutation XSS",
        "waf": "Fingerprint and bypass WAF", "csp_bypass": "Try CSP bypass",
        "taint": "Use JS taint tracking", "prototype_pollution": "Try prototype pollution",
        "skip": "No viable path",
    },
    "exploitable": {
        "true": "High likelihood of exploitable XSS",
        "false": "Low likelihood — encoded or structural",
    },
    "has_sanitizer": {
        "true": "Sanitizer/encoder detected", "false": "No sanitizer detected",
    },
}


def _detect_context(text: str) -> str:
    text_lower = text.lower()
    for keyword, ctx in CONTEXT_MAP.items():
        if keyword in text_lower:
            return ctx
    return "html_text"


def _detect_strategy(text: str) -> str | None:
    text_lower = text.lower()
    for keyword, strategy in STRATEGY_MAP.items():
        if keyword in text_lower:
            return strategy
    return None


def _detect_escalation(text: str) -> str | None:
    text_lower = text.lower()
    for keyword, esc in ESCALATION_KEYWORDS.items():
        if keyword in text_lower:
            return esc
    return None


def _has_sanitizer(text: str) -> bool:
    keywords = ["sanitize", "dompurify", "escape", "htmlspecialchars",
                 "encodeuri", "filter", "strip_tags", "bleach", "purify"]
    text_lower = text.lower()
    return any(k in text_lower for k in keywords)


def _extract_context_window(text: str, max_len: int = 500) -> str:
    """Extract the most relevant code/HTML snippet from text."""
    code_blocks = re.findall(r'```(?:html|javascript|js|xml)?\n(.*?)```', text, re.DOTALL)
    if code_blocks:
        return code_blocks[0][:max_len]
    inline_code = re.findall(r'`([^`]{20,200})`', text)
    if inline_code:
        return inline_code[0][:max_len]
    for line in text.split('\n'):
        if any(tag in line.lower() for tag in ['<script', '<img', '<svg', '<div', '<input', 'document.']):
            return line.strip()[:max_len]
    return text[:max_len]


def _content_hash(record: dict) -> str:
    raw = json.dumps(record["state"], sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def convert_portswigger(record: dict) -> list[dict]:
    """Convert PortSwigger lab walkthrough → strategy + escalation records."""
    results = []
    msgs = record.get("messages", [])
    full_text = " ".join(m["content"] for m in msgs)
    user_msg = next((m["content"] for m in msgs if m["role"] == "user"), "")
    assistant_msg = next((m["content"] for m in msgs if m["role"] == "assistant"), "")

    context = _detect_context(user_msg)
    strategy = _detect_strategy(assistant_msg)
    escalation = _detect_escalation(full_text)
    context_window = _extract_context_window(assistant_msg)
    has_san = _has_sanitizer(full_text)

    # Triage record — PortSwigger labs are always exploitable
    results.append({
        "state": {
            "task": "triage",
            "url": "/portswigger/lab",
            "parameter": "search",
            "delivery": "query",
            "context": context,
            "method": "GET",
        },
        "questions": {
            "exploitable": {
                "type": "noul",
                "label": True,
                "criteria": CHOICE_CRITERIA["exploitable"],
            }
        },
    })

    # Analyze record
    results.append({
        "state": {
            "task": "analyze",
            "context_window": context_window,
            "auto_classified_as": context,
        },
        "questions": {
            "true_context": {
                "type": "choice",
                "label": context,
                "criteria": CHOICE_CRITERIA["true_context"],
            },
            "has_sanitizer": {
                "type": "noul",
                "label": has_san,
                "criteria": CHOICE_CRITERIA["has_sanitizer"],
            },
        },
    })

    # Strategy record
    if strategy:
        alt_strategy = "svg-onload" if "img" in strategy else "img-onerror"
        results.append({
            "state": {
                "task": "strategy",
                "reflection_context": context,
                "context_window": context_window,
                "has_csp": "csp" in full_text.lower(),
            },
            "questions": {
                "best_probe": {
                    "type": "choice",
                    "label": strategy,
                    "criteria": {strategy: strategy, alt_strategy: alt_strategy},
                }
            },
        })

    # Escalation record
    if escalation:
        results.append({
            "state": {
                "task": "escalate",
                "reflection_context": context,
                "context_window": context_window[:1000],
                "probes_tried": 3,
                "reflected_count": 1,
                "raw_reflected": not has_san,
                "probes_encoded": has_san,
            },
            "questions": {
                "escalation": {
                    "type": "choice",
                    "label": escalation,
                    "criteria": CHOICE_CRITERIA["escalation"],
                }
            },
        })

    return results


def convert_h1_report(record: dict) -> list[dict]:
    """Convert HackerOne report analysis → triage + analyze + interpret."""
    results = []
    msgs = record.get("messages", [])
    full_text = " ".join(m["content"] for m in msgs)
    assistant_msg = next((m["content"] for m in msgs if m["role"] == "assistant"), "")
    user_msg = next((m["content"] for m in msgs if m["role"] == "user"), "")

    meta = record.get("metadata", {})
    severity = meta.get("severity", "medium") or "medium"
    is_valid = "invalid" not in meta.get("class", "") and "invalid" not in assistant_msg.lower()[:200]
    is_exploitable = bool(is_valid and severity in ("high", "critical", "medium"))

    context = _detect_context(full_text)
    context_window = _extract_context_window(user_msg)
    has_san = _has_sanitizer(full_text)

    # Extract endpoint pattern if present
    endpoint_match = re.search(r'https?://[^\s]+', user_msg)
    url_pattern = endpoint_match.group()[:100] if endpoint_match else "/h1/report"

    param_match = re.search(r'(?:parameter|param|field|input)[:\s]+[`"]?(\w+)', full_text, re.IGNORECASE)
    param = param_match.group(1) if param_match else ""

    # Triage
    results.append({
        "state": {
            "task": "triage",
            "url": re.sub(r'https?://[^/]+', '', url_pattern)[:60],
            "parameter": param,
            "delivery": "query",
            "context": context,
            "method": "GET",
        },
        "questions": {
            "exploitable": {
                "type": "noul",
                "label": is_exploitable,
                "criteria": CHOICE_CRITERIA["exploitable"],
            }
        },
    })

    # Analyze
    results.append({
        "state": {
            "task": "analyze",
            "context_window": context_window,
            "auto_classified_as": context,
        },
        "questions": {
            "true_context": {
                "type": "choice",
                "label": context,
                "criteria": CHOICE_CRITERIA["true_context"],
            },
            "has_sanitizer": {
                "type": "noul",
                "label": has_san,
                "criteria": CHOICE_CRITERIA["has_sanitizer"],
            },
        },
    })

    # Interpret — especially useful for reports marked as not exploitable
    if not is_valid or severity == "low":
        results.append({
            "state": {
                "task": "interpret",
                "reflection_context": context,
                "context_window": context_window[:1000],
                "reflected": True,
                "raw_reflected": not has_san,
                "executed": False,
            },
            "questions": {
                "exploitable": {
                    "type": "noul",
                    "label": False,
                    "criteria": CHOICE_CRITERIA["exploitable"],
                },
            },
        })

    return results


def convert_technique(record: dict) -> list[dict]:
    """Convert technique documentation → strategy records."""
    results = []
    msgs = record.get("messages", [])
    assistant_msg = next((m["content"] for m in msgs if m["role"] == "assistant"), "")
    user_msg = next((m["content"] for m in msgs if m["role"] == "user"), "")

    context = _detect_context(user_msg + " " + assistant_msg)
    strategy = _detect_strategy(assistant_msg)
    context_window = _extract_context_window(assistant_msg)
    escalation = _detect_escalation(user_msg + " " + assistant_msg)

    if strategy:
        alt_strategy = "svg-onload" if "img" in strategy else "img-onerror"
        results.append({
            "state": {
                "task": "strategy",
                "reflection_context": context,
                "context_window": context_window,
                "has_csp": "csp" in (user_msg + assistant_msg).lower(),
            },
            "questions": {
                "best_probe": {
                    "type": "choice",
                    "label": strategy,
                    "criteria": {strategy: strategy, alt_strategy: alt_strategy},
                }
            },
        })

    if escalation:
        results.append({
            "state": {
                "task": "escalate",
                "reflection_context": context,
                "context_window": context_window[:1000],
                "probes_tried": 2,
                "reflected_count": 1,
                "raw_reflected": True,
                "probes_encoded": False,
            },
            "questions": {
                "escalation": {
                    "type": "choice",
                    "label": escalation,
                    "criteria": CHOICE_CRITERIA["escalation"],
                }
            },
        })

    return results


def convert_cve(record: dict) -> list[dict]:
    """Convert CVE analysis → triage + analyze records."""
    results = []
    msgs = record.get("messages", [])
    full_text = " ".join(m["content"] for m in msgs)
    assistant_msg = next((m["content"] for m in msgs if m["role"] == "assistant"), "")
    meta = record.get("metadata", {})

    context = _detect_context(full_text)
    context_window = _extract_context_window(assistant_msg, max_len=300)
    has_san = _has_sanitizer(full_text)

    severity = meta.get("severity", "medium")
    cvss = meta.get("cvss_score")
    # CVEs in the XSS class are confirmed vulnerabilities — default exploitable
    is_exploitable = True
    if severity == "low" or (cvss is not None and cvss < 4.0):
        is_exploitable = False

    cve_ids = meta.get("cve_ids", [])
    cve_id = cve_ids[0] if cve_ids else "unknown"

    # Triage
    results.append({
        "state": {
            "task": "triage",
            "url": f"/cve/{cve_id.lower()}",
            "parameter": "",
            "delivery": "query",
            "context": context,
            "method": "GET",
        },
        "questions": {
            "exploitable": {
                "type": "noul",
                "label": is_exploitable,
                "criteria": CHOICE_CRITERIA["exploitable"],
            }
        },
    })

    # Analyze
    results.append({
        "state": {
            "task": "analyze",
            "context_window": context_window,
            "auto_classified_as": context,
        },
        "questions": {
            "true_context": {
                "type": "choice",
                "label": context,
                "criteria": CHOICE_CRITERIA["true_context"],
            },
            "has_sanitizer": {
                "type": "noul",
                "label": has_san,
                "criteria": CHOICE_CRITERIA["has_sanitizer"],
            },
        },
    })

    return results


def enrich(dataset_path: str, existing_path: str, output_path: str,
           max_per_source: int = 2000) -> dict:
    """Main enrichment pipeline."""
    existing = []
    if Path(existing_path).exists():
        for line in Path(existing_path).read_text().strip().split("\n"):
            if line.strip():
                existing.append(json.loads(line))
    log.info("Loaded %d existing records", len(existing))

    converters = {
        "portswigger_labs_sft": convert_portswigger,
        "h1": convert_h1_report,
        "web_offensive_elite_v2_sft": convert_technique,
        "qwen_cve": convert_cve,
        "NVD CVE 2.0 annual feed": convert_cve,
    }

    new_records = []
    source_counts = Counter()
    seen_hashes = set()

    # Hash existing records to avoid duplicates
    for r in existing:
        seen_hashes.add(_content_hash(r))

    for line in Path(dataset_path).read_text().strip().split("\n"):
        if not line.strip():
            continue
        record = json.loads(line)
        meta = record.get("metadata", {})
        cls = meta.get("class", "").lower()
        source = meta.get("training_source", "")

        # Filter XSS records only
        text = " ".join(m.get("content", "") for m in record.get("messages", [])).lower()
        if cls != "xss" and "xss" not in text[:300]:
            continue

        converter = converters.get(source)
        if not converter:
            continue

        if source_counts[source] >= max_per_source:
            continue

        try:
            converted = converter(record)
            for r in converted:
                h = _content_hash(r)
                if h not in seen_hashes:
                    seen_hashes.add(h)
                    new_records.append(r)
                    source_counts[source] += 1
        except Exception as e:
            log.warning("Failed to convert record: %s", e)

    # Merge existing + new
    all_records = existing + new_records

    # Validate: choice questions need >= 2 criteria
    valid = []
    for r in all_records:
        ok = True
        for q in r["questions"].values():
            if q["type"] == "choice":
                if not isinstance(q.get("criteria"), dict) or len(q["criteria"]) < 2:
                    ok = False
                    break
                if q.get("label") and q["label"] not in q["criteria"]:
                    q["criteria"][q["label"]] = q["label"]
        if ok:
            valid.append(r)

    with open(output_path, "w") as f:
        for r in valid:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")

    task_counts = Counter(r["state"]["task"] for r in valid)
    stats = {
        "existing": len(existing),
        "new_from_offsec": len(new_records),
        "total": len(valid),
        "dropped": len(all_records) - len(valid),
        "by_task": dict(task_counts),
        "by_source": dict(source_counts),
    }
    log.info("Enriched: %d existing + %d new = %d total", len(existing), len(new_records), len(valid))
    return stats


def main():
    logging.basicConfig(level=logging.INFO, format="%(name)s %(message)s")
    ap = argparse.ArgumentParser(description="Enrich Kev training data with OffsecCyber XSS records")
    ap.add_argument("--dataset", required=True, help="Path to OffsecCyber train.jsonl")
    ap.add_argument("--existing", required=True, help="Path to existing Kev training JSONL")
    ap.add_argument("--out", required=True, help="Output path for enriched JSONL")
    ap.add_argument("--max-per-source", type=int, default=2000,
                    help="Max records to extract per source type")
    args = ap.parse_args()

    stats = enrich(args.dataset, args.existing, args.out,
                   max_per_source=args.max_per_source)
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
