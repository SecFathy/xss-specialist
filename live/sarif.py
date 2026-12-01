"""SARIF 2.1.0 output for xss-specialist findings.

Produces valid SARIF that integrates with GitHub Code Scanning, GitLab SAST,
and any CI pipeline that consumes SARIF.
"""
from __future__ import annotations

import json
from pathlib import Path

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

_RULES = {
    "reflected-xss": {
        "id": "reflected-xss",
        "name": "ReflectedXSS",
        "shortDescription": {"text": "Reflected Cross-Site Scripting"},
        "fullDescription": {"text": "User input is reflected in the HTTP response without proper encoding, allowing script execution in the victim's browser."},
        "helpUri": "https://owasp.org/www-community/attacks/xss/#reflected-xss-attacks",
        "properties": {"tags": ["security", "xss", "owasp-a03"]},
    },
    "dom-xss": {
        "id": "dom-xss",
        "name": "DOMXSS",
        "shortDescription": {"text": "DOM-Based Cross-Site Scripting"},
        "fullDescription": {"text": "User-controlled data flows from a DOM source to a dangerous sink without sanitization, allowing script execution entirely client-side."},
        "helpUri": "https://owasp.org/www-community/attacks/DOM_Based_XSS",
        "properties": {"tags": ["security", "xss", "owasp-a03"]},
    },
    "stored-xss": {
        "id": "stored-xss",
        "name": "StoredXSS",
        "shortDescription": {"text": "Stored (Persistent) Cross-Site Scripting"},
        "fullDescription": {"text": "User input is stored server-side and rendered to other users without encoding, allowing persistent script execution."},
        "helpUri": "https://owasp.org/www-community/attacks/xss/#stored-xss-attacks",
        "properties": {"tags": ["security", "xss", "owasp-a03"]},
    },
}

_CLASS_TO_RULE = {"reflected": "reflected-xss", "dom": "dom-xss", "stored": "stored-xss"}
_STATUS_TO_LEVEL = {"CONFIRMED": "error", "LIKELY": "warning", "INCONCLUSIVE": "note"}


def findings_to_sarif(
    findings: list,
    tool_version: str = "0.2.0",
    tool_name: str = "xss-specialist",
) -> dict:
    """Convert Finding objects to a SARIF 2.1.0 dict."""
    used_rules: dict[str, dict] = {}
    results = []

    for f in findings:
        if f.status == "NOT_VULNERABLE":
            continue

        rule_id = _CLASS_TO_RULE.get(f.xss_class, "reflected-xss")
        if rule_id not in used_rules and rule_id in _RULES:
            used_rules[rule_id] = _RULES[rule_id]

        level = _STATUS_TO_LEVEL.get(f.status, "note")

        result: dict = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"XSS vulnerability ({f.status}) in parameter '{f.parameter}' — {f.context} context"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.url},
                    "region": {"snippet": {"text": f.parameter}},
                },
            }],
            "properties": {
                "confidence": f.confidence,
                "context": f.context,
            },
        }

        if f.browser_result:
            result["properties"]["browserEvidence"] = f.browser_result

        if f.remediation:
            result["fixes"] = [{"description": {"text": f.remediation}}]

        if f.reproduction:
            result["properties"]["reproduction"] = f.reproduction

        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "version": tool_version,
                    "informationUri": "https://github.com/SecFathy/xss-specialist",
                    "rules": list(used_rules.values()),
                },
            },
            "results": results,
        }],
    }


def write_sarif(findings: list, path: str, **kwargs) -> str:
    """Write SARIF to file, return the path."""
    sarif = findings_to_sarif(findings, **kwargs)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(sarif, indent=2) + "\n")
    return str(p)
