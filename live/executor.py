"""Headless browser executor: delivers a planned probe to an in-scope URL and records browser
evidence via the authoritative oracle (`verification.browser_oracle.run_probe_on_url`).

Delivery embeds the probe payload into the candidate's parameter — as a query value, a URL fragment,
POST form submission, or header injection. Scope is enforced before every navigation and
the final (post-redirect) URL is checked; out-of-scope is blocked and never executed.
"""
from __future__ import annotations

import json as _json
from urllib.parse import urlencode, urlparse, urlunparse, parse_qsl, quote

from live.probes import Probe
from live.scope import Enforcer
from verification.browser_oracle import run_probe_on_url


def _embed(url: str, param: str, value: str, delivery: str) -> str:
    if delivery in ("postmessage", "windowname", "header", "form"):
        return url
    p = urlparse(url)
    if delivery == "hash":
        return urlunparse(p._replace(fragment=quote(value, safe="")))
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    q[param] = value
    return urlunparse(p._replace(query=urlencode(q, quote_via=quote)))


def _execute_form(candidate: dict, probe: Probe, enforcer: Enforcer, timeout_ms: int = 4000) -> dict:
    """Submit a POST form with Playwright, filling the target param with the probe payload."""
    url = candidate["url"]
    ok, reason = enforcer.check(url, kind=probe.kind)
    if not ok:
        return {"blocked": True, "reason": reason, "marker": probe.marker, "url": url}

    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        return {"executed": None, "error": f"playwright_unavailable:{e}", "marker": probe.marker}

    param = candidate.get("param", "")
    fields = candidate.get("fields", [])
    result = {"requested_url": url, "final_url": None, "status": None,
              "reflected_html": False, "reflected_dom": False, "executed": False,
              "raw_reflected": False, "console": [], "marker": probe.marker,
              "interactions_performed": [], "response_headers": {}}

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            ctx = browser.new_context(extra_http_headers=enforcer.scope.extra_headers or {})
            if enforcer.scope.cookies:
                try:
                    ctx.add_cookies(enforcer.scope.cookies)
                except Exception:
                    pass
            page = ctx.new_page()
            page.add_init_script("window.__X = window.__X || {};")
            msgs = []
            page.on("console", lambda m: msgs.append({"type": m.type, "text": m.text[:300]}))
            resp = page.goto(url, wait_until="load", timeout=timeout_ms)
            page.wait_for_timeout(200)
            result["status"] = resp.status if resp else None

            filled = False
            for f in fields:
                fname = f.get("name", "")
                ftype = f.get("type", "text")
                if not fname:
                    continue
                try:
                    sel = f"form [name='{fname}']"
                    if fname == param:
                        if ftype == "file":
                            import tempfile, os
                            tmp = tempfile.NamedTemporaryFile(
                                mode="w", suffix=".html", delete=False,
                                prefix=probe.payload[:20].replace("<", "_").replace(">", "_").replace('"', "_"))
                            tmp.write(probe.payload)
                            tmp.close()
                            page.set_input_files(sel, tmp.name)
                            os.unlink(tmp.name)
                        else:
                            page.fill(sel, probe.payload)
                        filled = True
                    else:
                        benign = {"email": "test@example.com", "password": "test123",
                                  "url": "http://example.com", "number": "1",
                                  "hidden": ""}.get(ftype, f"test{probe.marker[:6]}")
                        if ftype != "hidden":
                            page.fill(sel, benign)
                except Exception:
                    pass

            if not filled:
                try:
                    for sel in ["form textarea", "form input[type='text']", "form input:not([type])"]:
                        el = page.query_selector(sel)
                        if el:
                            page.fill(sel, probe.payload)
                            filled = True
                            break
                except Exception:
                    pass

            try:
                page.eval_on_selector("form", "f => f.requestSubmit ? f.requestSubmit() : f.submit()")
            except Exception:
                try:
                    page.click("form button[type='submit'], form input[type='submit'], form button")
                except Exception:
                    pass

            page.wait_for_timeout(500)
            result["final_url"] = page.url

            try:
                try:
                    raw_body = page.content()
                except Exception:
                    raw_body = ""
                dom_txt = page.evaluate("document.documentElement.outerHTML")
                result["reflected_html"] = probe.marker in raw_body
                result["reflected_dom"] = probe.marker in dom_txt
                result["executed"] = bool(page.evaluate(f"!!(window.__X && window.__X['{probe.marker}'])"))

                if not result["executed"]:
                    for act in (candidate.get("interactions") or ["hover", "focus", "click"]):
                        try:
                            if act == "hover":
                                page.eval_on_selector_all("*", "els=>els.forEach(e=>e.dispatchEvent(new MouseEvent('mouseover',{bubbles:true})))")
                            elif act == "focus":
                                page.eval_on_selector_all("[onfocus],[autofocus],input,button,a",
                                    "els=>els.forEach(e=>{try{e.focus&&e.focus()}catch(_){}})")
                            elif act == "click":
                                page.eval_on_selector_all("[onclick],a,button",
                                    "els=>els.forEach(e=>{try{e.click&&e.click()}catch(_){}})")
                            page.wait_for_timeout(80)
                            if page.evaluate(f"!!(window.__X && window.__X['{probe.marker}'])"):
                                result["executed"] = True
                                break
                        except Exception:
                            pass

                if probe.raw_signature:
                    result["raw_reflected"] = probe.raw_signature in raw_body

                src_for_ctx = raw_body if probe.marker in raw_body else (dom_txt if probe.marker in dom_txt else "")
                if src_for_ctx:
                    j = src_for_ctx.find(probe.marker)
                    result["context_window"] = src_for_ctx[max(0, j - 90):j + len(probe.marker) + 40]
                result["page_source_snippet"] = (raw_body or dom_txt or "")[:8000]
            except Exception as e:
                result["error"] = str(e)
            result["console"] = msgs[:20]
        finally:
            browser.close()

    enforcer.note_request(url, final_url=result.get("final_url") or url,
                          status=result.get("status"), kind=probe.kind)
    return {"blocked": False, "probe_kind": probe.kind, "probe_note": probe.note,
            "probe_payload": probe.payload, "context": probe.context, "delivery": probe.delivery,
            "param": param, **result}


def _execute_dom_sink(candidate: dict, probe: Probe, enforcer: Enforcer, timeout_ms: int = 4000) -> dict:
    """Execute a probe targeting a DOM sink (eval, jQuery) by filling inputs and triggering actions."""
    url = candidate["url"]
    ok, reason = enforcer.check(url, kind=probe.kind)
    if not ok:
        return {"blocked": True, "reason": reason, "marker": probe.marker, "url": url}

    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        return {"executed": None, "error": f"playwright_unavailable:{e}", "marker": probe.marker}

    param = candidate.get("param", "")
    sink_type = candidate.get("sink_type", "eval")
    result = {"requested_url": url, "final_url": None, "status": None,
              "reflected_html": False, "reflected_dom": False, "executed": False,
              "raw_reflected": False, "console": [], "marker": probe.marker,
              "interactions_performed": [], "response_headers": {}}

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            ctx = browser.new_context(extra_http_headers=enforcer.scope.extra_headers or {})
            page = ctx.new_page()
            page.add_init_script("window.__X = window.__X || {};")
            msgs = []
            page.on("console", lambda m: msgs.append({"type": m.type, "text": m.text[:300]}))
            resp = page.goto(url, wait_until="load", timeout=timeout_ms)
            page.wait_for_timeout(200)
            result["status"] = resp.status if resp else None
            result["final_url"] = page.url

            try:
                filled = False
                # Use JS to set value directly (page.fill sanitizes and may not work for eval sinks)
                payload_js = _json.dumps(probe.payload)
                for sel in [f"#{param}", f"[name='{param}']", f"input[id='{param}']",
                            "input[type='text']", "input:not([type])", "textarea"]:
                    try:
                        el = page.query_selector(sel)
                        if el:
                            page.evaluate(f"document.querySelector({_json.dumps(sel)}).value = {payload_js}")
                            filled = True
                            break
                    except Exception:
                        continue

                if filled:
                    # Click ALL buttons and onclick elements (the right trigger may not be first)
                    try:
                        page.eval_on_selector_all(
                            "button,[onclick],input[type='submit'],input[type='button']",
                            "els=>els.forEach(e=>{try{e.click()}catch(_){}})")
                        page.wait_for_timeout(400)
                        result["executed"] = bool(page.evaluate(
                            f"!!(window.__X && window.__X['{probe.marker}'])"))
                    except Exception:
                        pass
                    # Also try form submit if not yet executed
                    if not result["executed"]:
                        try:
                            page.eval_on_selector("form",
                                "f=>f.requestSubmit?f.requestSubmit():f.submit()")
                            page.wait_for_timeout(300)
                            result["executed"] = bool(page.evaluate(
                                f"!!(window.__X && window.__X['{probe.marker}'])"))
                        except Exception:
                            pass
            except Exception:
                pass

            if not result["executed"] and sink_type == "jquery":
                try:
                    page.evaluate(f"location.hash = {_json.dumps(probe.payload)}")
                    page.wait_for_timeout(300)
                    page.evaluate("window.dispatchEvent(new HashChangeEvent('hashchange'))")
                    page.wait_for_timeout(200)
                    result["executed"] = bool(page.evaluate(f"!!(window.__X && window.__X['{probe.marker}'])"))
                except Exception:
                    pass

            try:
                dom_txt = page.evaluate("document.documentElement.outerHTML")
                result["reflected_dom"] = probe.marker in dom_txt
                result["page_source_snippet"] = dom_txt[:8000]
            except Exception:
                pass

            result["console"] = msgs[:20]
        finally:
            browser.close()

    enforcer.note_request(url, final_url=result.get("final_url") or url,
                          status=result.get("status"), kind=probe.kind)
    return {"blocked": False, "probe_kind": probe.kind, "probe_note": probe.note,
            "probe_payload": probe.payload, "context": probe.context, "delivery": probe.delivery,
            "param": param, **result}


def _execute_header(candidate: dict, probe: Probe, enforcer: Enforcer, timeout_ms: int = 4000) -> dict:
    """Header injection: fetch with injected header, render response in Playwright for execution check."""
    url = candidate["url"]
    ok, reason = enforcer.check(url, kind=probe.kind)
    if not ok:
        return {"blocked": True, "reason": reason, "marker": probe.marker, "url": url}

    param = candidate.get("param", "Referer")
    result = {"requested_url": url, "final_url": url, "status": None,
              "reflected_html": False, "reflected_dom": False, "executed": False,
              "raw_reflected": False, "console": [], "marker": probe.marker,
              "interactions_performed": [], "response_headers": {}}

    try:
        import requests as _req
        resp = _req.get(url, headers={param: probe.payload}, timeout=timeout_ms / 1000)
        result["status"] = resp.status_code
        raw_body = resp.text
        result["reflected_html"] = probe.marker in raw_body
        if probe.raw_signature:
            result["raw_reflected"] = probe.raw_signature in raw_body

        if probe.marker in raw_body:
            idx = raw_body.find(probe.marker)
            result["context_window"] = raw_body[max(0, idx - 90):idx + len(probe.marker) + 40]
        result["page_source_snippet"] = raw_body[:8000]

        if result["reflected_html"]:
            try:
                from playwright.sync_api import sync_playwright
                with sync_playwright() as p:
                    browser = p.chromium.launch(headless=True)
                    try:
                        page = browser.new_page()
                        page.add_init_script("window.__X = window.__X || {};")
                        # Serve the fetched response as a local page
                        page.route("**/*", lambda route: route.fulfill(
                            status=resp.status_code, body=raw_body,
                            headers={"content-type": resp.headers.get("content-type", "text/html")}))
                        page.goto(url, wait_until="load", timeout=timeout_ms)
                        page.wait_for_timeout(300)
                        result["executed"] = bool(page.evaluate(
                            f"!!(window.__X && window.__X['{probe.marker}'])"))
                        result["reflected_dom"] = probe.marker in page.evaluate(
                            "document.documentElement.outerHTML")
                        # Try interactions
                        if not result["executed"]:
                            for act in ["hover", "focus", "click"]:
                                try:
                                    if act == "click":
                                        page.eval_on_selector_all("[onclick],a,button",
                                            "els=>els.forEach(e=>{try{e.click()}catch(_){}})")
                                    page.wait_for_timeout(80)
                                    if page.evaluate(f"!!(window.__X && window.__X['{probe.marker}'])"):
                                        result["executed"] = True
                                        break
                                except Exception:
                                    pass
                    finally:
                        browser.close()
            except Exception:
                pass
    except Exception as e:
        result["error"] = str(e)

    enforcer.note_request(url, final_url=url, status=result.get("status"), kind=probe.kind)
    return {"blocked": False, "probe_kind": probe.kind, "probe_note": probe.note,
            "context": probe.context, "delivery": probe.delivery,
            "param": param, **result}


def execute(candidate: dict, probe: Probe, enforcer: Enforcer, timeout_ms: int = 4000) -> dict:
    """Deliver one probe. Returns a browser-evidence record; the oracle's `executed` is authoritative."""
    if probe.delivery == "form":
        return _execute_form(candidate, probe, enforcer, timeout_ms)

    if probe.delivery == "header":
        return _execute_header(candidate, probe, enforcer, timeout_ms)

    # DOM sink executor for eval() sinks that read from page inputs (not URL)
    if candidate.get("sink_type") == "eval":
        return _execute_dom_sink(candidate, probe, enforcer, timeout_ms)

    url = _embed(candidate["url"], candidate.get("param", "q"), probe.payload, probe.delivery)
    ok, reason = enforcer.check(url, kind=probe.kind)
    if not ok:
        return {"blocked": True, "reason": reason, "marker": probe.marker, "url": url}
    postmessage_payload = probe.payload if probe.delivery == "postmessage" else ""
    window_name_payload = probe.payload if probe.delivery == "windowname" else ""
    header_overrides = {}
    if probe.delivery == "header":
        header_overrides = {candidate.get("param", "Referer"): probe.payload}
    merged_headers = {**(enforcer.scope.extra_headers or {}), **header_overrides}
    ev = run_probe_on_url(url, probe.marker, delivery=probe.delivery,
                          param=candidate.get("param", "q"), timeout_ms=timeout_ms,
                          extra_headers=merged_headers or None,
                          cookies=enforcer.scope.cookies or None,
                          raw_signature=probe.raw_signature,
                          interactions=candidate.get("interactions"),
                          postmessage_payload=postmessage_payload,
                          window_name_payload=window_name_payload)
    enforcer.note_request(url, final_url=ev.get("final_url") or url, status=ev.get("status"),
                          kind=probe.kind)
    return {"blocked": False, "probe_kind": probe.kind, "probe_note": probe.note,
            "probe_payload": probe.payload, "context": probe.context, "delivery": probe.delivery,
            "param": candidate.get("param", "q"), **ev}
