"""Tests for the lightweight JS taint tracking module."""
from __future__ import annotations

from unittest.mock import MagicMock

from live.taint import (
    INSTRUMENTATION_JS,
    TaintResult,
    _describe_flow,
    check_taint,
    install_taint_hooks,
)


def test_instrumentation_js_syntax():
    """The injected JS should be syntactically valid (no stray Python interpolation)."""
    assert len(INSTRUMENTATION_JS) > 100
    assert "window.__TAINT" in INSTRUMENTATION_JS
    assert "_record" in INSTRUMENTATION_JS
    # No Python f-string remnants
    assert "{marker}" not in INSTRUMENTATION_JS
    assert "{hit}" not in INSTRUMENTATION_JS


def test_taint_result_dataclass():
    r = TaintResult(marker_found=True, sinks_hit=[{"sink": "innerHTML"}],
                    all_sinks=[{"sink": "innerHTML"}], flow_description="query → innerHTML")
    assert r.marker_found is True
    assert len(r.sinks_hit) == 1
    assert r.flow_description == "query → innerHTML"


def test_taint_result_defaults():
    r = TaintResult(marker_found=False)
    assert r.sinks_hit == []
    assert r.all_sinks == []
    assert r.flow_description == ""


def test_check_taint_with_marker():
    page = MagicMock()
    page.evaluate.return_value = [
        {"sink": "innerHTML", "value_snippet": "<img>xztest1234</img>", "stack": "at line 5\nat line 10", "timestamp": 1},
        {"sink": "eval", "value_snippet": "clean code", "stack": "", "timestamp": 2},
    ]
    result = check_taint(page, "xztest1234", delivery="query")
    assert result.marker_found is True
    assert len(result.sinks_hit) == 1
    assert result.sinks_hit[0]["sink"] == "innerHTML"
    assert len(result.all_sinks) == 2
    assert "query parameter" in result.flow_description
    assert "innerHTML" in result.flow_description


def test_check_taint_without_marker():
    page = MagicMock()
    page.evaluate.return_value = [
        {"sink": "innerHTML", "value_snippet": "safe content", "stack": "", "timestamp": 1},
    ]
    result = check_taint(page, "xzNOTHERE", delivery="hash")
    assert result.marker_found is False
    assert result.sinks_hit == []
    assert len(result.all_sinks) == 1
    assert result.flow_description == ""


def test_check_taint_empty():
    page = MagicMock()
    page.evaluate.return_value = []
    result = check_taint(page, "xztest")
    assert result.marker_found is False
    assert result.sinks_hit == []
    assert result.all_sinks == []


def test_check_taint_evaluate_error():
    page = MagicMock()
    page.evaluate.side_effect = Exception("page crashed")
    result = check_taint(page, "xztest")
    assert result.marker_found is False
    assert result.all_sinks == []


def test_flow_description_format():
    sinks = [
        {"sink": "innerHTML", "value_snippet": "xz123", "stack": "at foo.js:5\nat bar.js:10"},
        {"sink": "document.write", "value_snippet": "xz123", "stack": ""},
    ]
    desc = _describe_flow(sinks, "hash")
    assert "URL fragment" in desc
    assert "document.write" in desc
    assert "innerHTML" in desc
    assert "→" in desc  # arrow


def test_flow_description_delivery_types():
    hit = [{"sink": "eval", "value_snippet": "m", "stack": ""}]
    assert "postMessage" in _describe_flow(hit, "postmessage")
    assert "window.name" in _describe_flow(hit, "windowname")
    assert "document.cookie" in _describe_flow(hit, "cookie")
    assert "query parameter" in _describe_flow(hit, "query")
    assert "form input" in _describe_flow(hit, "form")


def test_flow_description_empty():
    assert _describe_flow([], "query") == ""


def test_install_taint_hooks():
    page = MagicMock()
    install_taint_hooks(page)
    page.add_init_script.assert_called_once()
    js_arg = page.add_init_script.call_args[0][0]
    assert "window.__TAINT" in js_arg


def test_multiple_sinks_with_marker():
    page = MagicMock()
    page.evaluate.return_value = [
        {"sink": "innerHTML", "value_snippet": "xzABC data", "stack": "at x:1", "timestamp": 1},
        {"sink": "eval", "value_snippet": "xzABC + 1", "stack": "at y:2", "timestamp": 2},
        {"sink": "document.write", "value_snippet": "no marker here", "stack": "", "timestamp": 3},
    ]
    result = check_taint(page, "xzABC", delivery="hash")
    assert result.marker_found is True
    assert len(result.sinks_hit) == 2
    assert {s["sink"] for s in result.sinks_hit} == {"innerHTML", "eval"}
