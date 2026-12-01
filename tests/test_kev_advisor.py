"""Tests for the Kev decision engine (without a loaded model).

When no model is loaded, all decision functions return neutral defaults
so the pipeline falls back to fixed-order heuristics.
"""
import json
import tempfile
from live.kev_advisor import (
    KevDecision, is_loaded, triage, select_strategy,
    decide_escalation, analyze_context, interpret_result,
    build_training_example, export_training_data, session_stats,
    _url_pattern,
)


def test_not_loaded_by_default():
    assert is_loaded() is False


def test_triage_passthrough():
    cands = [{"url": "http://a.com", "parameter": "q"},
             {"url": "http://b.com", "parameter": "x"}]
    result = triage(cands)
    assert result == cands


def test_select_strategy_passthrough():
    probes = ["html_text img-onerror", "attr breakout", "js string breakout"]
    result = select_strategy("html_text", "<div>test</div>", probes)
    assert result == probes


def test_decide_escalation_neutral():
    decision = decide_escalation("html_text", "<div>test</div>", [])
    assert isinstance(decision, KevDecision)
    assert decision.task == "escalate"
    assert decision.answer == ""
    assert decision.confidence == 0.5
    assert not decision.is_confident


def test_analyze_context_fallback():
    decision = analyze_context("<div>MARKER</div>", "MARKER", "html_text")
    assert isinstance(decision, KevDecision)
    assert decision.task == "analyze"
    assert decision.answer == "html_text"


def test_interpret_result_fallback():
    decision = interpret_result("html_text", "<div>test</div>", "img-onerror", {})
    assert isinstance(decision, KevDecision)
    assert decision.task == "interpret"


def test_kev_decision_is_confident():
    high = KevDecision(task="test", confidence=0.8)
    low = KevDecision(task="test", confidence=0.4)
    assert high.is_confident
    assert not low.is_confident


def test_session_stats():
    stats = session_stats()
    assert "queries" in stats
    assert "latency_ms" in stats
    assert "decisions" in stats


def test_build_training_example():
    class FakeFinding:
        status = "CONFIRMED"
        xss_class = "reflected"

    cand = {"url": "http://localhost/test?q=1", "parameter": "q",
            "delivery": "query", "method": "GET", "context": "html_text",
            "csp_analysis": {"has_csp": False}}
    marker_ev = {"reflected_html": True, "raw_reflected": True,
                 "context_window": "<h1>MARKER</h1>"}
    exec_evs = [
        {"reflected_html": True, "executed": False, "probe_note": "img-onerror"},
        {"reflected_html": True, "executed": True, "probe_note": "svg-onload"},
    ]
    ex = build_training_example(cand, marker_ev, exec_evs, FakeFinding())
    assert ex["confirmed"] is True
    assert ex["winning_probe"] == "svg-onload"
    assert ex["context"] == "html_text"
    assert ex["probes_tried"] == 2
    assert ex["probes_executed"] == 1


def test_url_pattern():
    assert _url_pattern("http://example.com/post/123/comment") == "/post/<id>/comment"
    assert _url_pattern("http://example.com/api/users") == "/api/users"


def test_export_training_data():
    examples = [{
        "url_pattern": "/test",
        "parameter": "q",
        "delivery": "query",
        "method": "GET",
        "context": "html_text",
        "context_window": "<div>test</div>",
        "reflected": True,
        "raw_reflected": True,
        "has_csp": False,
        "probes_tried": 2,
        "probes_reflected": 2,
        "probes_executed": 1,
        "winning_probe": "img-onerror",
        "status": "CONFIRMED",
        "xss_class": "reflected",
        "confirmed": True,
        "interactions": [],
        "probe_notes": ["svg-onload", "img-onerror"],
    }]
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
        path = f.name
    n = export_training_data(examples, path)
    assert n >= 3  # triage + analyze + strategy at minimum
    with open(path) as f:
        lines = [json.loads(l) for l in f if l.strip()]
    assert len(lines) == n
    assert lines[0]["state"]["task"] == "triage"
    import os
    os.unlink(path)


def test_export_safe_candidate():
    examples = [{
        "url_pattern": "/safe",
        "parameter": "q",
        "delivery": "query",
        "method": "GET",
        "context": "html_text",
        "context_window": "<div>test</div>",
        "reflected": True,
        "raw_reflected": False,
        "has_csp": False,
        "probes_tried": 1,
        "probes_reflected": 0,
        "probes_executed": 0,
        "winning_probe": "",
        "status": "NOT_VULNERABLE",
        "xss_class": "safe",
        "confirmed": False,
        "interactions": [],
        "probe_notes": [],
    }]
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
        path = f.name
    n = export_training_data(examples, path)
    # triage + analyze + interpret (reflected but not confirmed)
    assert n >= 1
    with open(path) as f:
        rec = json.loads(f.readline())
    assert rec["questions"]["exploitable"]["label"] is False
    import os
    os.unlink(path)


def test_export_escalation_records():
    examples = [{
        "url_pattern": "/vuln",
        "parameter": "q",
        "delivery": "query",
        "method": "GET",
        "context": "html_text",
        "context_window": "<div>test</div>",
        "reflected": True,
        "raw_reflected": True,
        "has_csp": False,
        "probes_tried": 3,
        "probes_reflected": 3,
        "probes_executed": 1,
        "winning_probe": "OWASP evasion svg-onload",
        "status": "CONFIRMED",
        "xss_class": "reflected",
        "confirmed": True,
        "interactions": [],
        "probe_notes": ["img-onerror", "script-tag", "OWASP evasion svg-onload"],
    }]
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
        path = f.name
    export_training_data(examples, path)
    with open(path) as f:
        lines = [json.loads(l) for l in f if l.strip()]
    escalation_records = [l for l in lines if l["state"].get("task") == "escalate"]
    assert len(escalation_records) == 1
    assert escalation_records[0]["questions"]["escalation"]["label"] == "evasion"
    import os
    os.unlink(path)


# ---------------------------------------------------------------------------
# Loaded-engine paths, driven by a fake backend that returns Kev's real
# answer shapes: noul -> {"noul": p}; choice -> {"choice", "confidence", "probabilities"}.
# ---------------------------------------------------------------------------

import pytest
import live.kev_advisor as kev


class _FakeBackend:
    model_name = "fake-kev"

    def __init__(self, fn):
        self.fn = fn

    def answer(self, req):
        answers = {}
        for qid, q in req.questions.items():
            answers[qid] = self.fn(qid, q, req.state)
        return {"model": "fake-kev", "answers": answers, "latency_ms": 1.0}


@pytest.fixture
def fake_kev(monkeypatch):
    def install(fn):
        monkeypatch.setattr(kev, "_backend", _FakeBackend(fn))
    yield install
    monkeypatch.setattr(kev, "_backend", None)


def _choice(key, conf, keys):
    return {"type": "choice", "choice": key, "confidence": conf,
            "probabilities": {k: (conf if k == key else 0.0) for k in keys}}


def test_triage_ranks_by_noul_probability(fake_kev):
    scores = {"id": 0.1, "q": 0.95, "token": 0.3}
    fake_kev(lambda qid, q, state: {"type": "noul", "noul": scores[state["parameter"]]})
    cands = [{"url": "http://t/?id=1", "parameter": "id"},
             {"url": "http://t/?q=1", "parameter": "q"},
             {"url": "http://t/?token=1", "parameter": "token"}]
    ranked = triage(cands)
    assert [c["parameter"] for c in ranked] == ["q", "token", "id"]


def test_analyze_context_reads_choice(fake_kev):
    def fn(qid, q, state):
        if q.type == "choice":
            return _choice("attr_double", 0.88, list(q.criteria))
        return {"type": "noul", "noul": 0.2}
    fake_kev(fn)
    d = analyze_context('<input value="MARK">', "MARK", "html_text")
    assert d.answer == "attr_double"
    assert d.confidence == pytest.approx(0.88)


def test_decide_escalation_reads_choice(fake_kev):
    fake_kev(lambda qid, q, state: _choice("mxss", 0.81, list(q.criteria)))
    d = decide_escalation("html_text", "<div>&lt;x&gt;</div>",
                          [{"reflected_html": True, "probe_note": "img"}])
    assert d.answer == "mxss"
    assert d.confidence == pytest.approx(0.81)


def test_interpret_result_reads_noul_and_choice(fake_kev):
    def fn(qid, q, state):
        if qid == "exploitable":
            return {"type": "noul", "noul": 0.77}
        return _choice("try_interaction", 0.6, list(q.criteria))
    fake_kev(fn)
    d = interpret_result("attr_double", '<a title="x">', "onmouseover",
                         {"reflected_html": True})
    assert d.answer == "try_interaction"
    assert d.confidence == pytest.approx(0.77)
