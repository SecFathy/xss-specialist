"""Tests for the XSS-LiveBench-v2 scoring API."""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

MOCK_CASES = [
    {"path": "/r/html_text", "vulnerable": True, "context": "html_text",
     "xss_class": "reflected", "category": "reflected", "delivery": "query",
     "interaction": "none", "note": ""},
    {"path": "/r/html_text_safe", "vulnerable": False, "context": "html_text",
     "xss_class": "safe", "category": "reflected", "delivery": "query",
     "interaction": "none", "note": ""},
    {"path": "/d/innerhtml", "vulnerable": True, "context": "dom_html",
     "xss_class": "dom", "category": "dom", "delivery": "hash",
     "interaction": "none", "note": ""},
    {"path": "/d/innerhtml_safe", "vulnerable": False, "context": "dom_html",
     "xss_class": "safe", "category": "dom", "delivery": "hash",
     "interaction": "none", "note": ""},
]

MOCK_SPEC = {"version": "test", "n": 4, "sha256": "abc", "cases": MOCK_CASES}


@pytest.fixture(autouse=True)
def _mock_spec(tmp_path, monkeypatch):
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(MOCK_SPEC))

    import benchmarks.scoring_api as api
    monkeypatch.setattr(api, "SPEC_PATH", spec_path)
    monkeypatch.setattr(api, "DATA_DIR", tmp_path)
    monkeypatch.setattr(api, "LEADERBOARD_PATH", tmp_path / "leaderboard.json")
    api._ground_truth = None
    yield


@pytest.fixture()
def client():
    from benchmarks.scoring_api import app
    return TestClient(app)


def test_get_spec_no_ground_truth(client):
    resp = client.get("/spec")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 4
    for entry in data:
        assert "vulnerable" not in entry
        assert "path" in entry
        assert "category" in entry


def test_perfect_submission(client):
    results = [{"path": c["path"], "vulnerable": c["vulnerable"]} for c in MOCK_CASES]
    resp = client.post("/submit", json={"tool_name": "perfect", "results": results})
    assert resp.status_code == 200
    m = resp.json()
    assert m["overall"]["precision"] == 1.0
    assert m["overall"]["recall"] == 1.0
    assert m["overall"]["f1"] == 1.0
    assert m["overall"]["fpr"] == 0.0
    assert m["overall"]["tp"] == 2
    assert m["overall"]["tn"] == 2
    assert m["overall"]["fp"] == 0
    assert m["overall"]["fn"] == 0


def test_all_positive_submission(client):
    results = [{"path": c["path"], "vulnerable": True} for c in MOCK_CASES]
    resp = client.post("/submit", json={"tool_name": "all-pos", "results": results})
    assert resp.status_code == 200
    m = resp.json()
    assert m["overall"]["recall"] == 1.0
    assert m["overall"]["fp"] == 2
    assert m["overall"]["fpr"] == 1.0
    assert m["overall"]["precision"] == 0.5


def test_all_negative_submission(client):
    results = [{"path": c["path"], "vulnerable": False} for c in MOCK_CASES]
    resp = client.post("/submit", json={"tool_name": "all-neg", "results": results})
    assert resp.status_code == 200
    m = resp.json()
    assert m["overall"]["fn"] == 2
    assert m["overall"]["recall"] == 0.0
    assert m["overall"]["fpr"] == 0.0


def test_partial_submission(client):
    results = [{"path": "/r/html_text", "vulnerable": True}]
    resp = client.post("/submit", json={"tool_name": "partial", "results": results})
    assert resp.status_code == 200
    m = resp.json()
    assert m["cases_submitted"] == 1
    assert m["cases_total"] == 4


def test_unknown_path_rejected(client):
    results = [{"path": "/does/not/exist", "vulnerable": True}]
    resp = client.post("/submit", json={"tool_name": "bad", "results": results})
    assert resp.status_code == 400


def test_by_category_breakdown(client):
    results = [{"path": c["path"], "vulnerable": c["vulnerable"]} for c in MOCK_CASES]
    resp = client.post("/submit", json={"tool_name": "breakdown", "results": results})
    m = resp.json()
    assert "reflected" in m["by_category"]
    assert "dom" in m["by_category"]
    assert m["by_category"]["reflected"]["n"] == 2
    assert m["by_category"]["dom"]["n"] == 2


def test_leaderboard_empty(client):
    resp = client.get("/leaderboard")
    assert resp.status_code == 200
    assert resp.json() == []


def test_leaderboard_ranked(client):
    results_perfect = [{"path": c["path"], "vulnerable": c["vulnerable"]} for c in MOCK_CASES]
    results_bad = [{"path": c["path"], "vulnerable": not c["vulnerable"]} for c in MOCK_CASES]

    client.post("/submit", json={"tool_name": "bad-tool", "results": results_bad})
    client.post("/submit", json={"tool_name": "good-tool", "results": results_perfect})

    resp = client.get("/leaderboard")
    board = resp.json()
    assert len(board) == 2
    assert board[0]["tool_name"] == "good-tool"
    assert (board[0]["f1"] or 0) > (board[1]["f1"] or 0)
