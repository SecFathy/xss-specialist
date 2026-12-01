"""Deterministic, scope-bounded crawler + input-surface mapper.

Uses the headless browser (so JS-rendered links/routes are seen) to fetch each in-scope page, then
extracts links, forms (GET/POST fields), query parameters, and JavaScript-referenced routes. BFS by
depth, deduplicated by a normalized route key, honouring the Enforcer's budget/rate/scope. Every
requested URL is logged; out-of-scope links are blocked, never fetched.

The input-surface mapper turns discovered routes/forms into normalized candidate records the pipeline
can probe.
"""
from __future__ import annotations

import re
from collections import deque
from urllib.parse import urljoin, urlparse, urlunparse, parse_qsl

from live.scope import Enforcer

_JS_ROUTE = re.compile(r"""["'](/[A-Za-z0-9_\-/]{1,80}(?:\?[^"']*)?)["']""")
_JS_FETCH = re.compile(r"""(?:fetch|axios\.\w+|\.ajax|\$\.\w+)\s*\(\s*["'`]([^"'`]{5,200})["'`]""")
_JS_PARAM = re.compile(r"""(?:getParam|searchParams\.get|URLSearchParams.*?\.get)\s*\(\s*["'](\w{1,40})["']""")
_HIDDEN_PARAM = re.compile(r"""(?:param|key|field|name)\s*[:=]\s*["'](\w{2,30})["']""")

# Headers commonly reflected in responses (XSS injection points)
INJECTABLE_HEADERS = ("Referer", "X-Forwarded-For", "X-Forwarded-Host",
                      "User-Agent", "Origin", "X-Original-URL", "X-Rewrite-URL")


def _norm_route(url: str) -> str:
    """Normalize for dedup: drop fragment, sort params, blank param values (route shape, not values)."""
    p = urlparse(url)
    q = sorted(k for k, _ in parse_qsl(p.query, keep_blank_values=True))
    return urlunparse(p._replace(query="&".join(q), fragment=""))


def crawl(enforcer: Enforcer, seed: str | None = None, timeout_ms: int = 4000) -> dict:
    """Returns {routes, forms, links, js_routes, graph}. Deterministic BFS."""
    from playwright.sync_api import sync_playwright
    scope = enforcer.scope
    start = seed or scope.base_url
    seen: set[str] = set()
    routes: list[dict] = []
    forms: list[dict] = []
    graph: list[dict] = []
    js_routes: set[str] = set()
    postmsg_handlers: set[str] = set()
    hidden_params: set[str] = set()
    reflected_headers: set[tuple[str, str]] = set()
    dom_sinks: list[dict] = []
    q = deque([(start, 0)])

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            context = browser.new_context(extra_http_headers=scope.extra_headers or {})
            if scope.cookies:
                try:
                    context.add_cookies(scope.cookies)
                except Exception:
                    pass
            page = context.new_page()
            while q:
                url, depth = q.popleft()
                key = _norm_route(url)
                if key in seen:
                    continue
                ok, reason = enforcer.check(url, kind="crawl", depth=depth)
                if not ok:
                    continue
                seen.add(key)
                try:
                    resp = page.goto(url, wait_until="load", timeout=timeout_ms)
                except Exception:
                    enforcer.note_request(url, status=None, kind="crawl", depth=depth)
                    continue
                final = page.url
                enforcer.note_request(url, final_url=final, status=resp.status if resp else None,
                                      kind="crawl", depth=depth)
                routes.append({"url": url, "final_url": final, "depth": depth,
                               "status": resp.status if resp else None})
                # links
                hrefs = page.eval_on_selector_all("a[href]", "els => els.map(e => e.getAttribute('href'))")
                for h in hrefs or []:
                    if not h:
                        continue
                    nxt = urljoin(final, h)
                    ins, _ = scope.in_scope(nxt)
                    graph.append({"from": url, "to": nxt, "in_scope": ins})
                    if ins and _norm_route(nxt) not in seen and depth + 1 <= scope.max_depth:
                        q.append((nxt, depth + 1))
                # forms
                fdefs = page.eval_on_selector_all("form", """els => els.map(f => ({
                    action: f.getAttribute('action') || '', method: (f.getAttribute('method')||'get').toLowerCase(),
                    fields: Array.from(f.querySelectorAll('input,textarea,select'))
                        .map(i => ({name: i.getAttribute('name'), type: i.getAttribute('type')||'text'}))
                        .filter(i => i.name)}))""")
                for f in fdefs or []:
                    forms.append({"page": final, "action": urljoin(final, f["action"] or final),
                                  "method": f["method"], "fields": f["fields"]})
                # JS-referenced routes (from page HTML/scripts)
                try:
                    body = resp.text() if resp else ""
                except Exception:
                    body = ""
                for m in _JS_ROUTE.findall(body):
                    cand = urljoin(final, m)
                    if scope.in_scope(cand)[0]:
                        js_routes.add(_norm_route(cand))
                if ('addEventListener' in body and ('"message"' in body or "'message'" in body)) or 'onmessage' in body:
                    postmsg_handlers.add(final)
                # Auto-recon: extract fetch/ajax endpoints and hidden params from JS
                for m in _JS_FETCH.findall(body):
                    cand = urljoin(final, m)
                    if scope.in_scope(cand)[0]:
                        js_routes.add(_norm_route(cand))
                for m in _JS_PARAM.findall(body):
                    hidden_params.add(m)
                for m in _HIDDEN_PARAM.findall(body):
                    if m.lower() not in ("true", "false", "null", "undefined", "this", "type", "name"):
                        hidden_params.add(m)
                # Fallback: if DOM yields no forms, extract from raw HTML (handles malformed pages
                # where the HTML parser drops forms due to upstream parsing errors)
                if not fdefs and body:
                    raw_forms = re.findall(
                        r'<form[^>]*\bmethod\s*=\s*["\']?(\w+)["\']?[^>]*>(.*?)</form>',
                        body, re.I | re.S)
                    for method, fbody in raw_forms:
                        raw_fields = re.findall(
                            r'<(?:input|textarea|select)[^>]*\bname\s*=\s*["\']?(\w+)["\']?',
                            fbody, re.I)
                        if raw_fields:
                            fields = [{"name": n, "type": "text"} for n in raw_fields]
                            forms.append({"page": final, "action": final,
                                          "method": method.lower(), "fields": fields})
                # Detect reflected headers: check if common header names appear in response
                if body:
                    for hdr in INJECTABLE_HEADERS:
                        if hdr.lower() in body.lower():
                            reflected_headers.add((final, hdr))
                # Detect DOM sinks: eval(), jQuery $(), new Function()
                if body:
                    import re as _re
                    if _re.search(r'\beval\s*\(', body):
                        dom_sinks.append({"url": final, "type": "eval", "param": "input"})
                    if (_re.search(r'\$\s*\(', body) and
                            ("jquery" in body.lower() or "jQuery" in body)):
                        dom_sinks.append({"url": final, "type": "jquery", "param": "tab"})
        finally:
            browser.close()
    return {"routes": routes, "forms": forms, "graph": graph, "js_routes": sorted(js_routes),
            "postmsg_handlers": sorted(postmsg_handlers),
            "hidden_params": sorted(hidden_params),
            "reflected_headers": sorted(reflected_headers),
            "dom_sinks": dom_sinks}


def map_inputs(crawl_result: dict) -> list[dict]:
    """Normalized candidate records from discovered routes, query params, and forms."""
    cands: list[dict] = []
    seen = set()

    def add(url, param, method, itype, delivery, content_type="", source="", auth="none",
            fields=None, sink_type=""):
        key = (_norm_route(url), param, method, delivery)
        if key in seen:
            return
        seen.add(key)
        rec = {"url": url, "param": param, "method": method, "input_type": itype,
               "delivery": delivery, "content_type": content_type, "discovery_source": source,
               "auth_state": auth, "context": "unknown"}
        if fields:
            rec["fields"] = fields
        if sink_type:
            rec["sink_type"] = sink_type
        cands.append(rec)

    for r in crawl_result["routes"]:
        for k, _ in parse_qsl(urlparse(r["url"]).query, keep_blank_values=True):
            add(r["url"], k, "GET", "GET parameter", "query", source="crawl-link")
    for jr in crawl_result["js_routes"]:
        for k, _ in parse_qsl(urlparse(jr).query, keep_blank_values=True):
            add(jr, k, "GET", "GET parameter", "query", source="js-route")
    for f in crawl_result["forms"]:
        form_fields = f.get("fields", [])
        for field_def in form_fields:
            delivery = "query" if f["method"] == "get" else "form"
            add(f["action"], field_def["name"], f["method"].upper(),
                "POST form field" if f["method"] == "post" else "GET parameter",
                delivery, source="form", fields=form_fields)
    # DOM-source candidates: every route is also a DOM candidate (hash-delivered)
    for r in crawl_result["routes"]:
        add(r["url"], "#", "GET", "URL fragment (DOM)", "hash", source="dom-source")
    # PostMessage handler candidates
    for url in crawl_result.get("postmsg_handlers", []):
        add(url, "postMessage", "GET", "postMessage handler", "postmessage", source="postmsg-handler")
    # Hidden params discovered in JS source
    for param in crawl_result.get("hidden_params", []):
        for r in crawl_result["routes"]:
            add(r["url"], param, "GET", "hidden JS parameter", "query", source="js-param-discovery")
    # HTTP header injection candidates
    for url, header in crawl_result.get("reflected_headers", []):
        add(url, header, "GET", "HTTP header", "header", source="header-reflection")
    # DOM sink candidates from page source analysis
    for sink_info in crawl_result.get("dom_sinks", []):
        add(sink_info["url"], sink_info.get("param", "input"), "GET",
            f"DOM sink ({sink_info['type']})", "query", source="dom-sink",
            sink_type=sink_info["type"])
    return cands
