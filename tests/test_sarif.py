"""Tests for SARIF 2.1.0 output."""
import json
from pathlib import Path

from live.findings import Finding, CONFIRMED, LIKELY, INCONCLUSIVE, NOT_VULNERABLE
from live.sarif import findings_to_sarif, write_sarif


def _finding(**overrides) -> Finding:
    defaults = dict(
        finding_id="F-001", status=CONFIRMED, xss_class="reflected",
        url="http://example.com/search", method="GET", parameter="q",
        context="html_text", confidence=0.99,
        browser_result="executed",
        remediation="Use contextual output encoding.",
        reproduction={"requested_url": "http://example.com/search?q=<img+onerror>"},
    )
    defaults.update(overrides)
    return Finding(**defaults)


def test_empty_findings():
    sarif = findings_to_sarif([])
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-schema-2.1.0.json")
    assert len(sarif["runs"]) == 1
    assert sarif["runs"][0]["results"] == []


def test_confirmed_finding():
    sarif = findings_to_sarif([_finding()])
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    r = results[0]
    assert r["level"] == "error"
    assert r["ruleId"] == "reflected-xss"
    assert "CONFIRMED" in r["message"]["text"]
    assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://example.com/search"


def test_likely_finding():
    sarif = findings_to_sarif([_finding(status=LIKELY, confidence=0.6)])
    r = sarif["runs"][0]["results"][0]
    assert r["level"] == "warning"
    assert r["properties"]["confidence"] == 0.6


def test_inconclusive_finding():
    sarif = findings_to_sarif([_finding(status=INCONCLUSIVE, confidence=0.2)])
    r = sarif["runs"][0]["results"][0]
    assert r["level"] == "note"


def test_not_vulnerable_excluded():
    findings = [
        _finding(status=CONFIRMED),
        _finding(finding_id="F-002", status=NOT_VULNERABLE, confidence=0.1),
    ]
    sarif = findings_to_sarif(findings)
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["level"] == "error"


def test_all_xss_classes():
    findings = [
        _finding(xss_class="reflected"),
        _finding(finding_id="F-002", xss_class="dom"),
        _finding(finding_id="F-003", xss_class="stored"),
    ]
    sarif = findings_to_sarif(findings)
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    rule_ids = {r["id"] for r in rules}
    assert rule_ids == {"reflected-xss", "dom-xss", "stored-xss"}

    result_rules = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    assert result_rules == ["reflected-xss", "dom-xss", "stored-xss"]


def test_sarif_schema_valid():
    sarif = findings_to_sarif([_finding()])
    assert "$schema" in sarif
    assert "version" in sarif
    assert "runs" in sarif
    run = sarif["runs"][0]
    assert "tool" in run
    assert "results" in run
    assert "driver" in run["tool"]
    driver = run["tool"]["driver"]
    assert "name" in driver
    assert "version" in driver
    assert "rules" in driver


def test_remediation_in_fixes():
    sarif = findings_to_sarif([_finding(remediation="Encode output")])
    r = sarif["runs"][0]["results"][0]
    assert r["fixes"][0]["description"]["text"] == "Encode output"


def test_no_remediation_no_fixes():
    sarif = findings_to_sarif([_finding(remediation="")])
    r = sarif["runs"][0]["results"][0]
    assert "fixes" not in r


def test_browser_evidence_included():
    sarif = findings_to_sarif([_finding(browser_result="executed")])
    r = sarif["runs"][0]["results"][0]
    assert r["properties"]["browserEvidence"] == "executed"


def test_write_sarif(tmp_path):
    path = str(tmp_path / "results.sarif")
    returned = write_sarif([_finding()], path)
    assert returned == path
    data = json.loads(Path(path).read_text())
    assert data["version"] == "2.1.0"
    assert len(data["runs"][0]["results"]) == 1


def test_custom_tool_info():
    sarif = findings_to_sarif([_finding()], tool_name="my-scanner", tool_version="1.0.0")
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "my-scanner"
    assert driver["version"] == "1.0.0"
