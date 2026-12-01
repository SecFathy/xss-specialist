"""Phase 14 — independent executable verification for DOM XSS cases.

This is a genuine, model-independent oracle: it renders a case's code in a headless browser with a
sentinel payload and checks whether script ACTUALLY executes (window.__xss set). It does not ask any
LLM; it observes real browser behaviour. Used to confirm the ground-truth `vulnerable` label of the
DOM-family synthetic cases (verified => the label is trustworthy; a mismatch is CONFLICTING and the
case is quarantined, never trained on). Repetition is never evidence — only execution is.

Only DOM cases whose source is a URL fragment/search and whose sink is an HTML/JS sink are
executable here; others return UNVERIFIED (out of this oracle's scope) rather than a false claim.
"""
from __future__ import annotations

import json
from pathlib import Path

# sentinel payload: fires only if the string is parsed as HTML (img onerror) — the DOM XSS signal.
PAYLOAD = "<img src=x onerror=\"window.__xss=1\">"


_ELEM_NAMES = ["el", "node", "container", "target", "box", "out", "slot", "view"]


def _harness(case_code: str) -> str:
    # Drive the source via the real URL hash/query (set by verify_dom_case). Bind every element
    # identifier the generator uses to the in-document #out node, so an HTML sink actually parses
    # the payload and connected-image onerror fires. `const $` shims a minimal jQuery-like html/text
    # so jQuery-shaped cases execute too.
    binds = "var " + ", ".join(_ELEM_NAMES) + ";\n"
    binds += "".join(f"{n} = document.getElementById('out');\n" for n in _ELEM_NAMES)
    shim = ("function $(sel){var n=document.getElementById('out');"
            "return {html:function(v){n.innerHTML=v;},text:function(v){n.textContent=v;}};}\n")
    return f"""<!doctype html><html><head><meta charset=utf-8></head><body>
<div id="out"></div>
<script>window.__xss=0;
{binds}{shim}try {{
{case_code}
}} catch(e) {{ window.__xss_err = String(e); }}
</script></body></html>"""


def verify_dom_case(case: dict, payload: str = PAYLOAD, timeout_ms: int = 3000) -> dict:
    """Returns {status, executed, expected_vulnerable, scope}. status in
    VERIFIED / CONFLICTING / UNVERIFIED."""
    code = case["code"]
    if case["language"] not in ("javascript",):
        return {"status": "UNVERIFIED", "scope": "non_js"}
    # Faithful delivery scope: the payload reaches the sink undistorted only through a decoding
    # source (decodeURIComponent / URLSearchParams) or window.name. A bare location.hash.slice is
    # percent-encoded by the browser, and href/setAttribute sinks need user activation a headless
    # div cannot supply — both are out of this oracle's scope (UNVERIFIED), not label conflicts.
    decodes = ("decodeURIComponent" in code) or ("URLSearchParams" in code)
    windowname = "window.name" in code
    if not (decodes or windowname):
        return {"status": "UNVERIFIED", "scope": "encoding_or_activation_limited"}
    if ".href" in code and "innerHTML" not in code:
        return {"status": "UNVERIFIED", "scope": "needs_activation"}
    if "setAttribute" in code:
        return {"status": "UNVERIFIED", "scope": "needs_activation"}
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        return {"status": "UNVERIFIED", "scope": f"playwright_unavailable:{e}"}

    # context-appropriate payload: a JS sink (eval/Function) needs JS, an HTML sink needs markup,
    # a URL sink needs a javascript: URL activated by a click.
    is_js_sink = "eval(" in code or "Function(" in code
    is_url_sink = ".href" in code and "innerHTML" not in code
    if is_js_sink:
        payload = "window.__xss=1"
    elif is_url_sink:
        payload = "javascript:window.__xss=1"
    html = _harness(code)
    tmp = Path("data/verified/_harness.html")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(html, encoding="utf-8")
    # drive the source: URL fragment / query carry the payload
    import urllib.parse as up
    frag = up.quote(payload)
    url = tmp.resolve().as_uri() + (f"?q={frag}&next={frag}#{frag}"
                                    if "location.search" in code else f"#{frag}")
    executed = None
    err = None
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            # window.name source: set it before navigation
            if "window.name" in code:
                page.goto("about:blank")
                page.evaluate(f"window.name = {json.dumps(payload)}")
            page.goto(url, wait_until="load", timeout=timeout_ms)
            page.wait_for_timeout(200)
            # URL/href sinks execute only on activation: click the anchor if one was set.
            if is_url_sink:
                try:
                    page.eval_on_selector("#out", "n => n.click && n.click()")
                    page.wait_for_timeout(150)
                except Exception:
                    pass
            executed = bool(page.evaluate("window.__xss === 1"))
            err = page.evaluate("window.__xss_err || null")
        finally:
            browser.close()
    expected = case["vulnerable"]
    status = "VERIFIED" if executed == expected else "CONFLICTING"
    return {"status": status, "executed": executed, "expected_vulnerable": expected,
            "scope": "in_scope", "js_error": err}


def run_probe_on_url(url: str, marker: str, delivery: str = "query", param: str = "q",
                     timeout_ms: int = 4000, extra_headers: dict | None = None,
                     cookies: list | None = None, raw_signature: str = "",
                     interactions: list | None = None,
                     postmessage_payload: str = "",
                     window_name_payload: str = "") -> dict:
    """AUTHORITATIVE live execution check. Navigates a real (in-scope) URL with the probe already
    embedded in `url`, installs a per-marker sentinel (window.__X), and reports what the BROWSER
    actually did: reflection in HTML source, reflection in the live DOM, whether execution fired
    (window.__X[marker] set), console messages, final URL and status. The LLM is never consulted.

    Non-destructive: it only reads flags/DOM/console. It does not click through, submit unrelated
    forms, or leave the given URL.
    """
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        return {"executed": None, "error": f"playwright_unavailable:{e}"}

    result = {"requested_url": url, "final_url": None, "status": None,
              "reflected_html": False, "reflected_dom": False, "executed": False,
              "raw_reflected": False, "console": [], "marker": marker,
              "interactions_performed": [], "response_headers": {}}
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context(extra_http_headers=extra_headers or {})
            if cookies:
                try:
                    context.add_cookies(cookies)
                except Exception:
                    pass
            page = context.new_page()
            page.add_init_script("window.__X = window.__X || {};")
            msgs = []
            page.on("console", lambda m: msgs.append({"type": m.type, "text": m.text[:300]}))
            if window_name_payload:
                page.goto("about:blank")
                page.evaluate(f"window.name = {json.dumps(window_name_payload)}")
            resp = page.goto(url, wait_until="load", timeout=timeout_ms)
            page.wait_for_timeout(250)
            if postmessage_payload:
                page.evaluate(f"window.postMessage({json.dumps(postmessage_payload)}, '*')")
                page.wait_for_timeout(200)
            result["status"] = resp.status if resp else None
            result["final_url"] = page.url
            try:
                result["response_headers"] = {h: v for h, v in resp.headers.items()} if resp else {}
            except Exception:
                result["response_headers"] = {}
            try:
                # RAW server response body — reflection/encoding must be judged on what the server
                # actually sent, not on the browser-normalized DOM (which re-quotes attributes etc.).
                try:
                    raw_body = resp.text() if resp else ""
                except Exception:
                    raw_body = ""
                dom_txt = page.evaluate("document.documentElement.outerHTML")
                result["reflected_html"] = marker in raw_body
                result["reflected_dom"] = marker in dom_txt
                result["executed"] = bool(page.evaluate(f"!!(window.__X && window.__X['{marker}'])"))
                # Interaction-aware confirmation (Phase 3): if not yet executed, perform the bounded,
                # context-derived interactions and re-check the sentinel. Non-destructive: only fires
                # events on same-page elements / navigates the fragment; never submits off-target.
                if not result["executed"] and interactions:
                    for act in interactions:
                        try:
                            if act == "hover":
                                page.eval_on_selector_all("*", "els=>els.forEach(e=>e.dispatchEvent("
                                    "new MouseEvent('mouseover',{bubbles:true})))")
                            elif act == "focus":
                                page.eval_on_selector_all("[onfocus],[autofocus],input,button,a",
                                    "els=>els.forEach(e=>{try{e.focus&&e.focus();e.dispatchEvent("
                                    "new FocusEvent('focus',{bubbles:true}))}catch(_){}})")
                            elif act == "click":
                                page.eval_on_selector_all("[onclick],a,button,#lnk,#out,#t",
                                    "els=>els.forEach(e=>{try{e.click&&e.click()}catch(_){}})")
                            elif act == "hashnav":
                                page.evaluate("window.dispatchEvent(new HashChangeEvent('hashchange'))")
                            elif act == "submit":
                                page.eval_on_selector_all("form",
                                    "els=>els.forEach(f=>{try{f.requestSubmit?f.requestSubmit():f.submit()}catch(_){}})")
                            elif act == "postmessage":
                                pm = postmessage_payload or marker
                                page.evaluate(f"window.postMessage({json.dumps(pm)}, '*')")
                            result["interactions_performed"].append(act)
                            page.wait_for_timeout(80)
                            if page.evaluate(f"!!(window.__X && window.__X['{marker}'])"):
                                result["executed"] = True
                                break
                        except Exception:
                            pass
                # dangerous signature must survive UNENCODED (and not backslash-escaped) in the raw
                # server response to be considered live. We check only raw_body, not dom_txt,
                # because DOM outerHTML re-encodes entities and text nodes render decoded
                # entities literally — creating false matches for properly-escaped pages.
                if raw_signature:
                    def _unescaped(body, sig):
                        i = body.find(sig)
                        while i >= 0:
                            if i == 0 or body[i - 1] != "\\":
                                return True
                            i = body.find(sig, i + 1)
                        return False
                    result["raw_reflected"] = _unescaped(raw_body, raw_signature)
                # surrounding source window around the marker (raw body preferred), for context class.
                src_for_ctx = raw_body if marker in raw_body else (dom_txt if marker in dom_txt else "")
                if src_for_ctx:
                    j = src_for_ctx.find(marker)
                    result["context_window"] = src_for_ctx[max(0, j - 90):j + len(marker) + 40]
                result["page_source_snippet"] = (raw_body or dom_txt or "")[:8000]
            except Exception as e:
                result["error"] = str(e)
            result["console"] = msgs[:20]
        finally:
            browser.close()
    return result


def verify_split(split_path: str, limit: int | None = None) -> dict:
    recs = [json.loads(l) for l in Path(split_path).read_text().splitlines() if l.strip()]
    if limit:
        recs = recs[:limit]
    results = {"VERIFIED": 0, "CONFLICTING": 0, "UNVERIFIED": 0, "conflicts": []}
    for r in recs:
        res = verify_dom_case(r)
        results[res["status"]] += 1
        if res["status"] == "CONFLICTING":
            results["conflicts"].append({"id": r["id"], **res})
    return results


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else "benchmarks/frozen/dev.jsonl"
    lim = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    print(json.dumps(verify_split(path, lim), indent=2))
