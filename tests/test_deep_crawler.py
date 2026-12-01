"""Tests for the Scrapling-powered deep crawler."""
from live.deep_crawler import _norm_route, map_inputs_deep


def test_norm_route():
    assert _norm_route("http://a.com/x?b=1&a=2") == _norm_route("http://a.com/x?a=2&b=1")
    assert _norm_route("http://a.com/x#frag") == _norm_route("http://a.com/x")


def test_map_inputs_deep_basic():
    crawl_result = {
        "routes": [
            {"url": "http://localhost/page?q=test&id=1", "final_url": "http://localhost/page?q=test&id=1",
             "depth": 0, "status": 200},
        ],
        "forms": [
            {"page": "http://localhost/page", "action": "http://localhost/search",
             "method": "get", "fields": [
                 {"name": "q", "type": "text", "value": ""},
                 {"name": "csrf", "type": "hidden", "value": "abc123"},
             ], "id": "search-form"},
        ],
        "graph": [],
        "js_routes": ["http://localhost/api/data?key=test"],
        "api_endpoints": ["http://localhost/api/users"],
        "ws_endpoints": ["wss://localhost/ws/chat"],
        "postmsg_handlers": ["http://localhost/page"],
        "hidden_params": ["callback", "redirect"],
        "reflected_headers": [("http://localhost/page", "Referer")],
    }
    cands = map_inputs_deep(crawl_result)

    # Should have candidates from all discovery sources
    sources = {c["discovery_source"] for c in cands}
    assert "crawl" in sources
    assert "form" in sources
    assert "js-route" in sources
    assert "postmsg" in sources
    assert "header-reflection" in sources
    assert "dom-source" in sources

    # Every form field should be a candidate
    form_cands = [c for c in cands if c["discovery_source"] == "form"]
    assert len(form_cands) == 2
    form_params = {c["param"] for c in form_cands}
    assert "q" in form_params
    assert "csrf" in form_params

    # API endpoints should have both GET and POST candidates
    api_cands = [c for c in cands if c["discovery_source"] == "api-endpoint"]
    assert any(c["method"] == "GET" for c in api_cands)
    assert any(c["method"] == "POST" for c in api_cands)


def test_map_inputs_deep_dedup():
    crawl_result = {
        "routes": [
            {"url": "http://localhost/?q=a", "final_url": "http://localhost/?q=a",
             "depth": 0, "status": 200},
            {"url": "http://localhost/?q=b", "final_url": "http://localhost/?q=b",
             "depth": 1, "status": 200},
        ],
        "forms": [], "graph": [], "js_routes": [], "api_endpoints": [],
        "ws_endpoints": [], "postmsg_handlers": [], "hidden_params": [],
        "reflected_headers": [],
    }
    cands = map_inputs_deep(crawl_result)
    query_cands = [c for c in cands if c["delivery"] == "query"]
    assert len(query_cands) == 1  # deduped by route shape


def test_map_inputs_deep_empty():
    crawl_result = {
        "routes": [], "forms": [], "graph": [], "js_routes": [],
        "api_endpoints": [], "ws_endpoints": [], "postmsg_handlers": [],
        "hidden_params": [], "reflected_headers": [],
    }
    assert map_inputs_deep(crawl_result) == []
