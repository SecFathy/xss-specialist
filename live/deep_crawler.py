"""Scrapling-powered deep crawler for comprehensive parameter discovery.

Replaces the basic Playwright BFS crawler with Scrapling's stealth browser
and spider framework. Discovers:
- All pages via BFS + sitemap + JS-rendered links
- Forms with all fields (hidden, text, select, textarea)
- Query parameters from URLs
- JS-referenced API endpoints and parameters
- postMessage handlers
- Hash/fragment-based routes
- HTTP header injection points
- WebSocket endpoints
- JSON/XML API endpoints

Architecture: Scrapling crawls → map_inputs_deep() extracts candidates →
Kev triages → pipeline tests → browser oracle confirms.
"""
from __future__ import annotations

import logging
import re
from urllib.parse import urljoin, urlparse, urlunparse, parse_qsl

from live.scope import Enforcer

log = logging.getLogger("xss.deep_crawler")

_JS_ROUTE = re.compile(r"""["'](/[A-Za-z0-9_\-/]{1,80}(?:\?[^"']*)?)["']""")
_JS_FETCH = re.compile(r"""(?:fetch|axios\.\w+|\.ajax|\$\.\w+)\s*\(\s*["'`]([^"'`]{5,200})["'`]""")
_JS_PARAM = re.compile(r"""(?:getParam|searchParams\.get|URLSearchParams.*?\.get)\s*\(\s*["'](\w{1,40})["']""")
_HIDDEN_PARAM = re.compile(r"""(?:param|key|field|name)\s*[:=]\s*["'](\w{2,30})["']""")
_WS_URL = re.compile(r"""["'](wss?://[^"']{5,200})["']""")
_API_ENDPOINT = re.compile(r"""["'](/api/[^"']{1,200})["']""")

INJECTABLE_HEADERS = ("Referer", "X-Forwarded-For", "X-Forwarded-Host",
                      "User-Agent", "Origin", "X-Original-URL", "X-Rewrite-URL")


def _norm_route(url: str) -> str:
    p = urlparse(url)
    q = sorted(k for k, _ in parse_qsl(p.query, keep_blank_values=True))
    return urlunparse(p._replace(query="&".join(q), fragment=""))


def crawl_deep(enforcer: Enforcer, seed: str | None = None,
               timeout_ms: int = 8000, stealth: bool = True) -> dict:
    """Deep crawl using Scrapling's stealth browser for anti-bot bypass.

    Falls back to basic Playwright crawler if Scrapling's fetchers aren't available.
    """
    scope = enforcer.scope
    start = seed or scope.base_url

    try:
        if stealth:
            from scrapling.fetchers import StealthyFetcher
            return _crawl_with_scrapling(enforcer, start, timeout_ms, StealthyFetcher)
        else:
            from scrapling.fetchers import Fetcher
            return _crawl_with_scrapling(enforcer, start, timeout_ms, Fetcher)
    except ImportError:
        log.warning("Scrapling fetchers not available, falling back to basic crawler")
        from live.crawler import crawl
        return crawl(enforcer, seed, timeout_ms)


def _crawl_with_scrapling(enforcer: Enforcer, start: str, timeout_ms: int,
                          fetcher_cls) -> dict:
    """BFS crawl using Scrapling fetcher for each page."""
    from collections import deque
    scope = enforcer.scope
    seen: set[str] = set()
    routes: list[dict] = []
    forms: list[dict] = []
    graph: list[dict] = []
    js_routes: set[str] = set()
    api_endpoints: set[str] = set()
    ws_endpoints: set[str] = set()
    postmsg_handlers: set[str] = set()
    hidden_params: set[str] = set()
    reflected_headers: set[tuple[str, str]] = set()
    q = deque([(start, 0)])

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
            page = fetcher_cls.get(url, timeout=timeout_ms / 1000)
        except Exception as e:
            log.debug("Fetch failed for %s: %s", url, e)
            enforcer.note_request(url, status=None, kind="crawl", depth=depth)
            continue

        status = getattr(page, 'status', 200)
        final_url = getattr(page, 'url', url) or url
        enforcer.note_request(url, final_url=final_url, status=status,
                              kind="crawl", depth=depth)
        routes.append({"url": url, "final_url": final_url, "depth": depth,
                        "status": status})

        # Extract links using Scrapling's CSS selector
        try:
            links = page.css('a[href]')
            for link in links:
                href = link.attrib.get('href', '')
                if not href:
                    continue
                nxt = urljoin(final_url, href)
                ins, _ = scope.in_scope(nxt)
                graph.append({"from": url, "to": nxt, "in_scope": ins})
                if ins and _norm_route(nxt) not in seen and depth + 1 <= scope.max_depth:
                    q.append((nxt, depth + 1))
        except Exception as e:
            log.debug("Link extraction failed for %s: %s", url, e)

        # Extract ALL forms with ALL fields
        try:
            form_elements = page.css('form')
            for form in form_elements:
                action = form.attrib.get('action', '') or ''
                method = (form.attrib.get('method', '') or 'get').lower()
                fields = []

                # Input fields (all types)
                for inp in form.css('input'):
                    name = inp.attrib.get('name')
                    if name:
                        fields.append({
                            "name": name,
                            "type": inp.attrib.get('type', 'text'),
                            "value": inp.attrib.get('value', ''),
                        })

                # Textarea fields
                for ta in form.css('textarea'):
                    name = ta.attrib.get('name')
                    if name:
                        fields.append({"name": name, "type": "textarea", "value": ""})

                # Select fields
                for sel in form.css('select'):
                    name = sel.attrib.get('name')
                    if name:
                        options = [opt.attrib.get('value', '') for opt in sel.css('option')]
                        fields.append({"name": name, "type": "select",
                                       "value": options[0] if options else ""})

                if fields:
                    forms.append({
                        "page": final_url,
                        "action": urljoin(final_url, action or final_url),
                        "method": method,
                        "fields": fields,
                        "id": form.attrib.get('id', ''),
                    })
        except Exception as e:
            log.debug("Form extraction failed for %s: %s", url, e)

        # Extract from page source
        try:
            body = page.html_content if hasattr(page, 'html_content') else str(page)
        except Exception:
            body = ""

        if body:
            # JS routes
            for m in _JS_ROUTE.findall(body):
                cand = urljoin(final_url, m)
                if scope.in_scope(cand)[0]:
                    js_routes.add(_norm_route(cand))

            # Fetch/AJAX endpoints
            for m in _JS_FETCH.findall(body):
                cand = urljoin(final_url, m)
                if scope.in_scope(cand)[0]:
                    js_routes.add(_norm_route(cand))

            # API endpoints
            for m in _API_ENDPOINT.findall(body):
                cand = urljoin(final_url, m)
                if scope.in_scope(cand)[0]:
                    api_endpoints.add(_norm_route(cand))

            # WebSocket endpoints
            for m in _WS_URL.findall(body):
                ws_endpoints.add(m)

            # postMessage handlers
            if ('addEventListener' in body and '"message"' in body) or 'onmessage' in body:
                postmsg_handlers.add(final_url)

            # Hidden params from JS
            for m in _JS_PARAM.findall(body):
                hidden_params.add(m)
            for m in _HIDDEN_PARAM.findall(body):
                if m.lower() not in ("true", "false", "null", "undefined", "this", "type", "name"):
                    hidden_params.add(m)

            # Header reflection check
            for hdr in INJECTABLE_HEADERS:
                if hdr.lower() in body.lower():
                    reflected_headers.add((final_url, hdr))

            # Additional: extract standalone inputs outside forms
            try:
                for inp in page.css('input:not(form input)'):
                    name = inp.attrib.get('name')
                    if name:
                        hidden_params.add(name)
            except Exception:
                pass

            # Extract meta refresh redirects
            try:
                for meta in page.css('meta[http-equiv="refresh"]'):
                    content = meta.attrib.get('content', '')
                    if 'url=' in content.lower():
                        redir_url = content.split('url=', 1)[-1].strip().strip("'\"")
                        redir = urljoin(final_url, redir_url)
                        if scope.in_scope(redir)[0] and _norm_route(redir) not in seen:
                            q.append((redir, depth + 1))
            except Exception:
                pass

    log.info("Deep crawl: %d routes, %d forms, %d js_routes, %d api_endpoints, "
             "%d hidden_params, %d ws_endpoints",
             len(routes), len(forms), len(js_routes), len(api_endpoints),
             len(hidden_params), len(ws_endpoints))

    return {
        "routes": routes,
        "forms": forms,
        "graph": graph,
        "js_routes": sorted(js_routes),
        "api_endpoints": sorted(api_endpoints),
        "ws_endpoints": sorted(ws_endpoints),
        "postmsg_handlers": sorted(postmsg_handlers),
        "hidden_params": sorted(hidden_params),
        "reflected_headers": sorted(reflected_headers),
    }


def map_inputs_deep(crawl_result: dict) -> list[dict]:
    """Enhanced candidate extraction — covers every injection surface."""
    cands: list[dict] = []
    seen = set()

    def add(url, param, method, itype, delivery, content_type="", source=""):
        key = (_norm_route(url), param, method, delivery)
        if key in seen:
            return
        seen.add(key)
        cands.append({
            "url": url, "param": param, "method": method, "input_type": itype,
            "delivery": delivery, "content_type": content_type,
            "discovery_source": source, "context": "unknown",
        })

    # 1. Query parameters from crawled URLs
    for r in crawl_result["routes"]:
        for k, _ in parse_qsl(urlparse(r["url"]).query, keep_blank_values=True):
            add(r["url"], k, "GET", "GET parameter", "query", source="crawl")
        # Every route is also a hash candidate
        add(r["url"], "#", "GET", "URL fragment (DOM)", "hash", source="dom-source")

    # 2. JS-discovered routes
    for jr in crawl_result.get("js_routes", []):
        for k, _ in parse_qsl(urlparse(jr).query, keep_blank_values=True):
            add(jr, k, "GET", "GET parameter", "query", source="js-route")
        add(jr, "#", "GET", "URL fragment (DOM)", "hash", source="js-dom")

    # 3. API endpoints — test both query and body
    for ep in crawl_result.get("api_endpoints", []):
        add(ep, "q", "GET", "API query parameter", "query", source="api-endpoint")
        add(ep, "data", "POST", "API body parameter", "form",
            content_type="application/json", source="api-endpoint")

    # 4. Forms — every field is a candidate
    for f in crawl_result.get("forms", []):
        for field in f["fields"]:
            delivery = "query" if f["method"] == "get" else "form"
            itype = f"{'POST' if f['method'] == 'post' else 'GET'} form field ({field['type']})"
            add(f["action"], field["name"], f["method"].upper(), itype, delivery,
                source="form")

    # 5. postMessage handlers
    for url in crawl_result.get("postmsg_handlers", []):
        add(url, "postMessage", "GET", "postMessage handler", "postmessage",
            source="postmsg")

    # 6. Hidden params discovered in JS — test on every route
    for param in crawl_result.get("hidden_params", []):
        for r in crawl_result["routes"][:20]:  # cap to avoid explosion
            add(r["url"], param, "GET", "hidden JS parameter", "query",
                source="js-param")

    # 7. HTTP header injection
    for url, header in crawl_result.get("reflected_headers", []):
        add(url, header, "GET", "HTTP header", "header", source="header-reflection")

    # 8. WebSocket endpoints
    for ws_url in crawl_result.get("ws_endpoints", []):
        add(ws_url, "ws_message", "GET", "WebSocket message", "websocket",
            source="ws-endpoint")

    log.info("Mapped %d injection candidates from %d routes", len(cands),
             len(crawl_result.get("routes", [])))
    return cands
