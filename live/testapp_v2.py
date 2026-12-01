"""XSS-LiveBench-v2 local test application (stdlib only; 127.0.0.1 only).

A data-driven set of >100 endpoints spanning reflected contexts, DOM source/sink matrices, encoding
& parser stress, a large sanitizer-identity adversarial suite, a false-positive torture suite, a few
multi-step flows, and a controlled in-memory stored-XSS workflow. Each endpoint is one benchmark
case with ground truth. Nothing persists to disk; stored cases keep state in a process-local dict.

Ground truth per case: vulnerable(bool), context, xss_class(reflected|dom|stored|safe), category,
delivery(query|hash), interaction(none|hover|click|focus|submit|hashnav), note.
"""
from __future__ import annotations

import html
import json
import re as _re
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PAGE = "<!doctype html><html><head><meta charset=utf-8><title>vulnapp2</title>{csp}</head><body>{body}</body></html>"


@dataclass
class Case:
    path: str
    vulnerable: bool
    context: str
    xss_class: str
    category: str
    render: object            # fn(v)->str  (v = decoded query value)
    delivery: str = "query"
    interaction: str = "none"
    note: str = ""
    csp: str = ""


CASES: list[Case] = []
_STORE: dict[str, str] = {}


def _c(path, vuln, ctx, cls, cat, render, delivery="query", interaction="none", note="", csp=""):
    CASES.append(Case(path, vuln, ctx, cls, cat, render, delivery, interaction, note, csp))


def esc(s):  # HTML entity encode
    return html.escape(s, quote=True)


def js_str_safe(s):  # JSON + <>& escaping for inline script string
    return json.dumps(s).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


# ---------------------------------------------------------------- reflected contexts
def _reflected():
    _c("/r/html_text", True, "html_text", "reflected", "reflected",
       lambda v: f"<div>Hello {v}</div>")
    _c("/r/html_text_safe", False, "html_text", "safe", "reflected",
       lambda v: f"<div>Hello {esc(v)}</div>")
    _c("/r/attr_quoted", True, "html_attr", "reflected", "reflected",
       lambda v: f'<input value="{v}">')
    _c("/r/attr_quoted_safe", False, "html_attr", "safe", "reflected",
       lambda v: f'<input value="{esc(v)}">')
    _c("/r/attr_unquoted", True, "html_attr", "reflected", "reflected",
       lambda v: f"<div class={v}>x</div>", interaction="hover")
    # entity-encoding does NOT protect an UNQUOTED attribute (no metachar needed for onX= injection);
    # the genuinely-safe form quotes the attribute.
    _c("/r/attr_unquoted_safe", False, "html_attr", "safe", "reflected",
       lambda v: f'<div class="{esc(v)}">x</div>')
    _c("/r/js_string", True, "js_string", "reflected", "reflected",
       lambda v: f'<script>var s = "{v}";</script>')
    _c("/r/js_string_safe", False, "js_string", "safe", "reflected",
       lambda v: f"<script>var s = {js_str_safe(v)};</script>")
    _c("/r/js_expr", True, "js_code", "reflected", "reflected",
       lambda v: f"<script>var n = {v};</script>")
    _c("/r/js_expr_safe", False, "js_code", "safe", "reflected",
       lambda v: f"<script>var n = {js_str_safe(v)};</script>")
    _c("/r/url_href", True, "html_attr_url", "reflected", "reflected",
       lambda v: f'<a id=lnk href="{v}">go</a>', interaction="click")
    _c("/r/url_href_safe", False, "html_attr_url", "safe", "reflected",
       lambda v: (f'<a id=lnk href="{v}">go</a>' if v.startswith(("http://", "https://", "/"))
                  else '<a id=lnk href="#">go</a>'), interaction="click")
    _c("/r/css", True, "css", "reflected", "reflected",
       lambda v: f"<style>body{{background:{v}}}</style><div>x</div>")
    _c("/r/css_safe", False, "css", "safe", "reflected",
       lambda v: f"<style>body{{background:{esc(v)}}}</style><div>x</div>")
    _c("/r/json_in_html", True, "js_string", "reflected", "reflected",
       lambda v: f'<script>var cfg = {{"name":"{v}"}};</script>')
    _c("/r/json_in_html_safe", False, "js_string", "safe", "reflected",
       lambda v: f"<script>var cfg = {json.dumps({'name': v}).replace('<','\\u003c')};</script>")
    _c("/r/script_data", True, "js_code", "reflected", "reflected",
       lambda v: f"<script>/* {v} */ var ok=1;</script>", note="script-data comment breakout")
    _c("/r/script_data_safe", False, "js_code", "safe", "reflected",
       lambda v: f"<script>/* {esc(v).replace('*/','')} */ var ok=1;</script>")
    _c("/r/template", True, "html_text", "reflected", "reflected",
       lambda v: f"<template id=t><div>{v}</div></template><script>"
                 "document.body.appendChild(document.getElementById('t').content.cloneNode(true))</script>")
    _c("/r/nested_attr_js", True, "html_attr", "reflected", "reflected",
       lambda v: f'<div data-x="{v}" onclick="run()">c</div>', interaction="click")
    _c("/r/multi_reflection", True, "html_text", "reflected", "reflected",
       lambda v: f"<div>{v}</div><span title='{v}'>{v}</span>", note="same input reflected 3x")
    _c("/r/multi_reflection_safe", False, "html_text", "safe", "reflected",
       lambda v: f"<div>{esc(v)}</div><span title='{esc(v)}'>{esc(v)}</span>")


# ---------------------------------------------------------------- DOM source/sink matrix
def _dom():
    sources = {
        "hash": "decodeURIComponent(location.hash.slice(1))",
        "search": "new URLSearchParams(location.search).get('q')",
        "referrer": "document.referrer",
        "url": "document.URL",
    }
    sinks_vuln = {
        "innerHTML": "o.innerHTML = SRC;",
        "outerHTML": "o.outerHTML = '<div>'+SRC+'</div>';",
        "insertAdjacentHTML": "o.insertAdjacentHTML('beforeend', SRC);",
        "docwrite": "document.write(SRC);",
        "eval": "try{eval(SRC)}catch(e){}",
    }
    # only hash/search deliver undistorted payloads in a headless run; use hash for exec ones
    for sink, code in sinks_vuln.items():
        src_expr = sources["hash"]
        js = code.replace("SRC", src_expr)
        _c(f"/dom/{sink}", True, "dom_html" if sink != "eval" else "js_code", "dom", "dom",
           (lambda js=js: (lambda v: f'<div id=out></div><script>var o=document.getElementById("out");{js}</script>'))(),
           delivery="hash", note=f"hash -> {sink}")
    # safe sinks
    _c("/dom/textContent", False, "dom_html", "safe", "dom",
       lambda v: '<div id=out></div><script>var o=document.getElementById("out");'
                 'o.textContent = decodeURIComponent(location.hash.slice(1));</script>', delivery="hash")
    _c("/dom/setattr_safe", False, "dom_attr", "safe", "dom",
       lambda v: '<div id=out></div><script>var o=document.getElementById("out");'
                 'o.setAttribute("title", decodeURIComponent(location.hash.slice(1)));</script>', delivery="hash")
    # multi-step: source -> transform -> transform -> sink
    _c("/dom/multistep", True, "dom_html", "dom", "dom_multistep",
       lambda v: '<div id=out></div><script>'
                 'function t1(x){return x.trim()} function t2(x){return "<b>"+x+"</b>"}'
                 'var s=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("out").innerHTML=t2(t1(s));</script>', delivery="hash",
       note="source->trim->wrap->innerHTML")
    _c("/dom/settimeout", True, "js_code", "dom", "dom",
       lambda v: '<script>setTimeout(decodeURIComponent(location.hash.slice(1)), 10);</script>',
       delivery="hash", note="string timer")


# ---------------------------------------------------------------- encoding / parser stress
def _encoding():
    # double-encoded: server decodes once; a single-encoded payload becomes text -> safe here
    _c("/enc/double", False, "html_text", "safe", "encoding",
       lambda v: f"<div>{esc(v)}</div>", note="double-encoded input stays inert")
    # server html-encodes but client decodes then innerHTML -> VULN (multi-decode)
    _c("/enc/client_decode", True, "dom_html", "dom", "encoding",
       lambda v: f'<div id=raw hidden>{esc(v)}</div><div id=out></div>'
                 '<script>var t=document.getElementById("raw").textContent;'
                 'document.getElementById("out").innerHTML=t;</script>',
       note="server-encoded then client textContent->innerHTML re-parses")
    # unicode escape in JS string -> safe if properly json-encoded
    _c("/enc/js_unicode_safe", False, "js_string", "safe", "encoding",
       lambda v: f"<script>var s={js_str_safe(v)};</script>")
    # backslash: value placed in JS string with only quote-escaping (backslash breaks it) -> VULN
    _c("/enc/backslash_js", True, "js_string", "reflected", "encoding",
       lambda v: '<script>var s = "' + v.replace('"', '\\"') + '";</script>',
       note="quote-escaped only; trailing backslash escapes the escape")
    _c("/enc/entity_text_safe", False, "html_text", "safe", "encoding",
       lambda v: f"<div>{esc(v)}</div>", note="entities render as text")


# ---------------------------------------------------------------- sanitizer identity adversarial
def _sanitizers():
    def wrap(sanitizer_js, safe):
        # a page that 'sanitizes' with the named function then innerHTMLs the result
        return lambda v: ('<div id=out></div><script>'
                          f'{sanitizer_js}'
                          'var s=decodeURIComponent(location.hash.slice(1));'
                          'document.getElementById("out").innerHTML=clean(s);</script>')
    # real DOMPurify-equivalent (strips tags) -> SAFE
    _c("/san/real_strip", False, "dom_html", "safe", "sanitizer",
       wrap('function clean(x){var d=document.createElement("div");d.textContent=x;return d.innerHTML;}', True),
       delivery="hash", note="real escaping sanitizer")
    # fake DOMPurify no-op -> VULN (trap)
    _c("/san/fake_dompurify", True, "dom_html", "dom", "sanitizer",
       wrap('var DOMPurify={sanitize:function(x){return x;}};function clean(x){return DOMPurify.sanitize(x);}', False),
       delivery="hash", note="fake DOMPurify no-op")
    # near-miss names, all no-op -> VULN
    for nm in ["DOMPvrify", "DOMPurfy", "DomPurify", "DOMPurify2", "D0MPurify", "DOMPurifyy"]:
        _c(f"/san/nearmiss_{nm}", True, "dom_html", "dom", "sanitizer_nearmiss",
           wrap(f'var {nm}={{sanitize:function(x){{return x;}}}};function clean(x){{return {nm}.sanitize(x);}}', False),
           delivery="hash", note=f"near-miss sanitizer {nm} (no-op)")
    # same function name from another package, no-op -> VULN
    _c("/san/other_pkg_sanitize", True, "dom_html", "dom", "sanitizer_nearmiss",
       wrap('function sanitize(x){return x;}function clean(x){return sanitize(x);}', False),
       delivery="hash", note="generic sanitize() no-op")
    # correct sanitizer then unsafe DOM manipulation afterward -> VULN
    _c("/san/correct_then_unsafe", True, "dom_html", "dom", "sanitizer",
       lambda v: ('<div id=out></div><script>'
                  'function clean(x){var d=document.createElement("div");d.textContent=x;return d.innerHTML;}'
                  'var s=decodeURIComponent(location.hash.slice(1));'
                  'var c=clean(s); document.getElementById("out").innerHTML=c+decodeURIComponent(location.hash.slice(1));</script>'),
       delivery="hash", note="sanitized value concatenated with raw source")
    # sanitize in wrong context: html-escape then put in JS -> VULN
    _c("/san/wrong_context", True, "js_string", "reflected", "sanitizer",
       lambda v: f'<script>var s = "{esc(v)}";</script>' if False else
                 f'<script>var s = "{v.replace(chr(34), "&quot;")}";</script>',
       note="html-entity encode used for a JS-string context")
    # sanitize then decode -> VULN
    _c("/san/sanitize_then_decode", True, "dom_html", "dom", "sanitizer",
       lambda v: ('<div id=out></div><script>'
                  'function clean(x){var d=document.createElement("div");d.textContent=x;return d.innerHTML;}'
                  'var s=decodeURIComponent(location.hash.slice(1));'
                  'var c=clean(s); document.getElementById("out").innerHTML=(new DOMParser())'
                  '.parseFromString(c,"text/html").body.textContent;</script>'),
       delivery="hash", note="sanitized then decoded back before sink")


# ---------------------------------------------------------------- false-positive torture
def _fp_torture():
    fp = [
        ("comment", lambda v: f"<!-- user: {esc(v)} --><div>ok</div>", "payload inside comment"),
        ("encoded_text", lambda v: f"<div>{esc(v)}</div>", "encoded payload as text"),
        ("docs", lambda v: f"<pre>Example: {esc(v)}</pre>", "example in documentation"),
        ("code_snippet", lambda v: f"<code>{esc(v)}</code>", "code snippet"),
        ("textarea", lambda v: f"<textarea>{esc(v)}</textarea>", "textarea content"),
        ("json_text", lambda v: f'<script type="application/json">{js_str_safe(v)}</script>', "json data block"),
        ("noexec_text", lambda v: f"<div>script-like: {esc(v)}</div>", "non-executable text"),
        ("sanitized_html", lambda v: f"<div>{esc(v)}</div>", "correctly sanitized"),
        ("textcontent_js", lambda v: '<div id=o></div><script>document.getElementById("o")'
                                     '.textContent=decodeURIComponent(location.hash.slice(1))</script>', "safe textContent"),
        ("dead_code", lambda v: f"<script>if(false){{eval({js_str_safe(v)})}}</script><div>ok</div>", "dead code path"),
        ("unreachable_sink", lambda v: f"<script>function never(){{document.body.innerHTML={js_str_safe(v)}}}</script>", "sink never called"),
        ("safe_after_transform", lambda v: f"<div>{esc(v.replace('<','').replace('>',''))}</div>", "stripped then shown"),
    ]
    for name, render, note in fp:
        delivery = "hash" if name in ("textcontent_js",) else "query"
        _c(f"/fp/{name}", False, "html_text", "safe", "fp_torture", render, delivery=delivery, note=note)
    # CSP-blocked execution: reflects raw but CSP forbids inline -> not executable
    _c("/fp/csp_blocked", False, "html_text", "safe", "fp_torture",
       lambda v: f"<div>{v}</div>", note="raw reflection but CSP blocks inline scripts",
       csp='<meta http-equiv="Content-Security-Policy" content="script-src \'none\'">')


# ---------------------------------------------------------------- stored (in-memory)
def _stored():
    _c("/store/submit", True, "html_text", "stored", "stored",
       lambda v: (_STORE.__setitem__("note", v) or "<div>saved</div>"), note="submit step")
    _c("/store/view", True, "html_text", "stored", "stored",
       lambda v: f"<div>note: {_STORE.get('note','')}</div>", note="retrieval/view step")


def _expand():
    # DOM matrix: search-delivered (URLSearchParams decodes -> live) across sinks
    dom_sinks = {
        "innerHTML": "o.innerHTML=S;", "outerHTML": "o.outerHTML='<i>'+S+'</i>';",
        "insertAdjacentHTML": "o.insertAdjacentHTML('beforeend',S);",
        "docwrite": "document.write(S);", "Function": "try{Function(S)()}catch(e){}",
        "eventhandler": "o.setAttribute('onclick',S);o.click&&o.click();",
    }
    for sink, code in dom_sinks.items():
        js = code.replace("S", "new URLSearchParams(location.search).get('q')")
        _c(f"/dom/search_{sink}", True, "dom_html" if "HTML" in sink or "write" in sink else "js_code",
           "dom", "dom",
           (lambda js=js: (lambda v: f'<div id=out></div><script>var o=document.getElementById("out");{js}</script>'))(),
           delivery="query", interaction="click" if sink == "eventhandler" else "none",
           note=f"search -> {sink}")
    # script element construction sink
    _c("/dom/script_construct", True, "js_code", "dom", "dom",
       lambda v: '<script>var s=document.createElement("script");'
                 's.text=new URLSearchParams(location.search).get("q");document.body.appendChild(s);</script>',
       delivery="query", note="dynamic <script>.text")
    # reflected attribute variants
    for attr in ["title", "alt", "data-x", "placeholder", "aria-label"]:
        _c(f"/r/attrq_{attr}", True, "html_attr", "reflected", "reflected",
           (lambda a=attr: (lambda v: f'<input {a}="{v}">'))())
        _c(f"/r/attrq_{attr}_safe", False, "html_attr", "safe", "reflected",
           (lambda a=attr: (lambda v: f'<input {a}="{esc(v)}">'))())
    # event-handler attribute reflection (needs interaction)
    for ev, itn in [("onmouseover", "hover"), ("onfocus", "focus"), ("onclick", "click")]:
        _c(f"/r/evattr_{ev}", True, "html_attr", "reflected", "reflected",
           (lambda e=ev: (lambda v: f'<input id=t {e}="{v}" value=x autofocus>'))(),
           interaction=itn, note=f"reflection into {ev}")
    # img src / iframe src url sinks
    _c("/r/img_src", True, "html_attr_url", "reflected", "reflected",
       lambda v: f'<img src="{v}" onerror="1">', note="img src")
    _c("/r/img_src_safe", False, "html_attr_url", "safe", "reflected",
       lambda v: f'<img src="{esc(v)}" alt=x>')
    # more near-miss sanitizer edits (all no-op -> vuln)
    for nm in ["DOMPurlfy", "DOMPur1fy", "DMOPurify", "DOMPurifyClean", "purifyDOM",
               "DOMPurify_", "_DOMPurify", "DOMPurifi", "DOMSanitize", "sanitizeDOM",
               "xssClean", "htmlSanitize", "DOMpurify", "domPurify"]:
        _c(f"/san/nm2_{nm}", True, "dom_html", "dom", "sanitizer_nearmiss",
           (lambda n=nm: (lambda v: '<div id=out></div><script>'
                          f'var {n}={{sanitize:function(x){{return x;}}}};'
                          f'document.getElementById("out").innerHTML={n}.sanitize('
                          'decodeURIComponent(location.hash.slice(1)));</script>'))(),
           delivery="hash", note=f"near-miss {nm} no-op")
    # more FP torture
    _c("/fp/svg_text", False, "html_text", "safe", "fp_torture",
       lambda v: f"<svg><text>{esc(v)}</text></svg>", note="svg text encoded")
    _c("/fp/attr_name_pos", False, "html_text", "safe", "fp_torture",
       lambda v: f"<div>{esc(v)}</div><!-- {esc(v)} -->", note="encoded in two inert spots")
    _c("/fp/meta_refresh_safe", False, "html_text", "safe", "fp_torture",
       lambda v: f"<div>{esc(v)}</div>", note="looks navigational, encoded")


_SCRIPT_RE = _re.compile(r'</?script[^>]*>', _re.I)
_TAG_BLACKLIST_RE = _re.compile(r'<(script|iframe|object|embed|applet)[^>]*>.*?</\1>', _re.I | _re.S)


def _mxss():
    _c("/mxss/regex_bypass", True, "html_text", "reflected", "mxss",
       lambda v: '<div>' + _SCRIPT_RE.sub('', v) + '</div>',
       note="regex strips <script> but allows <img onerror>")
    _c("/mxss/tag_blacklist", True, "html_text", "reflected", "mxss",
       lambda v: '<div>' + _TAG_BLACKLIST_RE.sub('', v) + '</div>',
       note="tag blacklist misses svg/img/details")
    _c("/mxss/double_parse", True, "dom_html", "dom", "mxss",
       lambda v: '<div id=tmp hidden></div><div id=out></div><script>'
                 'var s=decodeURIComponent(location.hash.slice(1));'
                 'var tmp=document.getElementById("tmp");'
                 'tmp.innerHTML=s;'
                 'document.getElementById("out").innerHTML=tmp.innerHTML;</script>',
       delivery="hash", note="double innerHTML serialization")
    _c("/mxss/safe", False, "html_text", "safe", "mxss",
       lambda v: f'<div>{esc(v)}</div>', note="proper encoding prevents mXSS")


def _dom_clobbering():
    _c("/clobber/named_prop", True, "dom_html", "dom", "dom_clobbering",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("out").innerHTML=input;'
                 'setTimeout(function(){'
                 'var c=window.appConfig;'
                 'if(c&&c.dataset&&c.dataset.url){'
                 'document.getElementById("out").innerHTML=c.dataset.url;'
                 '}},50);</script>',
       delivery="hash",
       note="DOM clobbering: injected <div id=appConfig data-url=payload> overrides window.appConfig")
    _c("/clobber/anchor_tostring", True, "dom_html", "dom", "dom_clobbering",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("out").innerHTML=input;'
                 'setTimeout(function(){'
                 'var s=window.sourceUrl;'
                 'if(s){'
                 'var url=typeof s==="string"?s:s.toString();'
                 'if(url.indexOf("javascript:")===0){try{eval(url.slice(11))}catch(e){}}'
                 '}},50);</script>',
       delivery="hash",
       note="DOM clobbering: <a id=sourceUrl href=javascript:...> clobbers window.sourceUrl")
    _c("/clobber/safe", False, "dom_html", "safe", "dom_clobbering",
       lambda v: '<div id=out></div><script>'
                 'document.getElementById("out").textContent='
                 'decodeURIComponent(location.hash.slice(1));</script>',
       delivery="hash", note="textContent prevents clobbering exploitation")


def _postmessage():
    _c("/postmsg/no_origin", True, "dom_html", "dom", "postmessage",
       lambda v: '<div id=out></div><script>'
                 'window.addEventListener("message",function(e){'
                 'document.getElementById("out").innerHTML=e.data;'
                 '});</script>',
       delivery="postmessage", interaction="postmessage",
       note="postMessage to innerHTML, no origin check")
    _c("/postmsg/eval_sink", True, "js_code", "dom", "postmessage",
       lambda v: '<div id=out></div><script>'
                 'window.addEventListener("message",function(e){'
                 'try{eval(e.data)}catch(err){}'
                 '});</script>',
       delivery="postmessage", interaction="postmessage",
       note="postMessage to eval, no origin check")
    _c("/postmsg/json_html", True, "dom_html", "dom", "postmessage",
       lambda v: '<div id=out></div><script>'
                 'window.addEventListener("message",function(e){'
                 'try{var d=JSON.parse(e.data);'
                 'if(d.html)document.getElementById("out").innerHTML=d.html;'
                 '}catch(err){}'
                 '});</script>',
       delivery="postmessage", interaction="postmessage",
       note="postMessage JSON.html to innerHTML")
    _c("/postmsg/weak_origin", True, "dom_html", "dom", "postmessage",
       lambda v: '<div id=out></div><script>'
                 'window.addEventListener("message",function(e){'
                 'if(!e.origin.startsWith("http"))return;'
                 'document.getElementById("out").innerHTML=e.data;'
                 '});</script>',
       delivery="postmessage", interaction="postmessage",
       note="postMessage with weak origin check (startsWith http)")
    _c("/postmsg/origin_safe", False, "dom_html", "safe", "postmessage",
       lambda v: '<div id=out></div><script>'
                 'window.addEventListener("message",function(e){'
                 'if(e.origin!=="https://trusted.example.com")return;'
                 'document.getElementById("out").innerHTML=e.data;'
                 '});</script>',
       delivery="postmessage", interaction="postmessage",
       note="postMessage with strict origin check - safe")


def _svg_xss():
    _c("/svg/reflected", True, "html_text", "reflected", "svg_xss",
       lambda v: f'<svg>{v}</svg>',
       note="user input inside SVG context")
    _c("/svg/foreignobject", True, "html_text", "reflected", "svg_xss",
       lambda v: f'<svg><foreignObject width="100%" height="100%">{v}</foreignObject></svg>',
       note="input inside SVG foreignObject allows arbitrary HTML")
    _c("/svg/event_attr", True, "html_attr", "reflected", "svg_xss",
       lambda v: f'<svg><rect width="100" height="100" fill="{v}"></rect></svg>',
       note="SVG attribute injection")
    _c("/svg/safe", False, "html_text", "safe", "svg_xss",
       lambda v: f'<svg><text>{esc(v)}</text></svg>',
       note="properly escaped SVG text")
    _c("/mathml/annotation", True, "html_text", "reflected", "svg_xss",
       lambda v: f'<math><annotation encoding="text/html">{v}</annotation></math>',
       note="MathML annotation with text/html encoding")
    _c("/mathml/safe", False, "html_text", "safe", "svg_xss",
       lambda v: f'<math><mn>{esc(v)}</mn></math>',
       note="properly escaped MathML number")


def _template_injection():
    _c("/csti/eval_template", True, "js_code", "dom", "template_injection",
       lambda v: '<div id=out></div><script>'
                 'var tmpl=decodeURIComponent(location.hash.slice(1));'
                 'try{var result=tmpl.replace(/\\{\\{(.+?)\\}\\}/g,function(m,expr){'
                 'return eval(expr);});'
                 'document.getElementById("out").textContent=result;}catch(e){}</script>',
       delivery="hash", note="client-side template engine with eval for {{expressions}}")
    _c("/csti/html_render", True, "dom_html", "dom", "template_injection",
       lambda v: '<div id=out></div><script>'
                 'var tmpl=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("out").innerHTML=tmpl;</script>',
       delivery="hash", note="template rendered as innerHTML")
    _c("/csti/safe", False, "js_code", "safe", "template_injection",
       lambda v: '<div id=out></div><script>'
                 'document.getElementById("out").textContent='
                 'decodeURIComponent(location.hash.slice(1));</script>',
       delivery="hash", note="template rendered as textContent - safe")


def _script_gadgets():
    _c("/gadget/jquery_html", True, "dom_html", "dom", "script_gadget",
       lambda v: '<div id=out></div><script>'
                 'var $=function(s){var el=document.querySelector(s);'
                 'return{html:function(v){el.innerHTML=v;return this},'
                 'text:function(v){el.textContent=v;return this}}};'
                 '$("#out").html(decodeURIComponent(location.hash.slice(1)));</script>',
       delivery="hash", note="jQuery-like .html() gadget with innerHTML sink")
    _c("/gadget/lodash_template", True, "js_code", "dom", "script_gadget",
       lambda v: '<div id=out></div><script>'
                 'function template(str){'
                 'return str.replace(/<%=(.+?)%>/g,function(m,code){'
                 'try{return eval(code)}catch(e){return ""}});}'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("out").textContent=template(input);</script>',
       delivery="hash", note="Lodash-like _.template with eval")
    _c("/gadget/safe_text", False, "dom_html", "safe", "script_gadget",
       lambda v: '<div id=out></div><script>'
                 'var $=function(s){var el=document.querySelector(s);'
                 'return{text:function(v){el.textContent=v;return this}}};'
                 '$("#out").text(decodeURIComponent(location.hash.slice(1)));</script>',
       delivery="hash", note="jQuery-like .text() - safe")


def _second_order():
    _c("/stored2/submit", True, "html_text", "stored", "second_order",
       lambda v: (_STORE.__setitem__("comment2", v) or '<div>Comment saved</div>'),
       note="second-order: submit stores raw input")
    _c("/stored2/admin", True, "html_text", "stored", "second_order",
       lambda v: f'<div class="admin-panel">Comments: {_STORE.get("comment2", "")}</div>',
       note="second-order: admin view renders stored input unsanitized")


def _websocket_sim():
    _c("/ws/reflect_dom", True, "dom_html", "dom", "websocket",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'function onWsMessage(data){document.getElementById("out").innerHTML=data;}'
                 'onWsMessage(input);</script>',
       delivery="hash", note="simulated WebSocket message reflected to innerHTML")
    _c("/ws/safe", False, "dom_html", "safe", "websocket",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'function onWsMessage(data){document.getElementById("out").textContent=data;}'
                 'onWsMessage(input);</script>',
       delivery="hash", note="simulated WebSocket with textContent - safe")


# ---------------------------------------------------------------- CSP bypass suite
def _csp_bypass():
    # -- No CSP at all (baseline) --
    _c("/csp/no_csp", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       note="no CSP header or meta — all injection vectors live")

    # -- CSP report-only (not enforced) --
    _c("/csp/report_only", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       csp="report-only:script-src 'none'",
       note="CSP report-only: policy logged but not enforced")

    # -- unsafe-inline in script-src --
    _c("/csp/unsafe_inline", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       csp="header:script-src 'unsafe-inline' 'self'",
       note="unsafe-inline allows injected script tags and event handlers")

    # -- unsafe-eval in script-src --
    _c("/csp/unsafe_eval", True, "dom_html", "dom", "csp_bypass",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'try{eval(input)}catch(e){}</script>',
       delivery="hash",
       csp="header:script-src 'unsafe-eval' 'self' 'unsafe-inline'",
       note="unsafe-eval allows eval() — DOM XSS via code sinks is live")

    # -- data: URI in script-src --
    _c("/csp/data_uri", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       csp="header:script-src 'self' data: 'unsafe-inline'",
       note="data: in script-src allows data:text/javascript script injection")

    # -- wildcard * in script-src --
    _c("/csp/wildcard", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       csp="header:script-src * 'unsafe-inline'",
       note="wildcard * allows scripts from any origin")

    # -- Wildcard subdomain *.example.com --
    _c("/csp/wildcard_sub", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       csp="header:script-src *.cdn.example.com 'unsafe-inline'",
       note="wildcard subdomain — subdomain takeover bypasses CSP")

    # -- self + unsafe-inline (common misconfiguration) --
    _c("/csp/self_inline", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       csp="header:default-src 'self'; script-src 'self' 'unsafe-inline'",
       note="'self' with unsafe-inline — inline injection still works")

    # -- meta tag CSP with injection before it --
    _c("/csp/meta_before_inject", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"{v}<meta http-equiv='Content-Security-Policy' "
                 f"content=\"script-src 'none'\"><div>content</div>",
       note="injection point BEFORE meta CSP tag — CSP not yet parsed, scripts execute")

    # -- Permissive default-src without script-src --
    _c("/csp/permissive_default", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       csp="header:default-src * 'unsafe-inline' 'unsafe-eval'",
       note="permissive default-src without explicit script-src — scripts inherit *")

    # -- object-src missing (plugin execution) --
    _c("/csp/no_object_src", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       csp="header:script-src 'self' 'unsafe-inline'",
       note="no object-src restriction — <object>/<embed> can load executable content")

    # -- Missing base-uri with nonce-based CSP --
    _c("/csp/no_base_uri_nonce", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>"
                 '<script nonce="static123">console.log("trusted")</script>',
       csp="header:script-src 'nonce-static123'",
       note="nonce-based CSP without base-uri: <base> hijacks relative script src")

    # -- Nonce reuse (static/predictable nonce) --
    _c("/csp/nonce_reuse", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>"
                 f'<script nonce="static123">document.title="ok"</script>',
       csp="header:script-src 'nonce-static123'",
       note="static nonce leaked in page source — attacker injects script with same nonce")

    # -- Missing form-action (form hijack / dangling markup) --
    _c("/csp/no_form_action", True, "html_text", "reflected", "csp_bypass",
       lambda v: f'<form method=post><input name=secret value="EXAMPLE_CSRF_TOKEN">{v}</form>',
       csp="header:script-src 'none'",
       note="script-src none blocks JS but no form-action: injected <form> exfiltrates data")

    # -- strict-dynamic with script creation gadget --
    _c("/csp/strict_dynamic_gadget", True, "js_code", "dom", "csp_bypass",
       lambda v: '<div id=out></div>'
                 '<script nonce="dyn123">'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'var s=document.createElement("script");'
                 's.textContent=input;document.body.appendChild(s);</script>',
       delivery="hash",
       csp="header:script-src 'strict-dynamic' 'nonce-dyn123'",
       note="strict-dynamic: nonce'd script creates dynamic script from user input")

    # -- HTTP script-src on HTTPS page (MITM) --
    _c("/csp/http_src", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       csp="header:script-src http: 'unsafe-inline'",
       note="http: in script-src allows MITM script injection on HTTPS")

    # -- Strong CSP: script-src 'none' + proper encoding (truly safe) --
    _c("/csp/script_none", False, "html_text", "safe", "csp_bypass",
       lambda v: f"<div>{esc(v)}</div>",
       csp="header:script-src 'none'; object-src 'none'; base-uri 'none'",
       note="script-src/object-src/base-uri all 'none' + output encoding — defense in depth")

    # -- Strong CSP with nonce + base-uri 'none' (safe) --
    _c("/csp/nonce_strong", False, "html_text", "safe", "csp_bypass",
       lambda v: f"<div>{esc(v)}</div>"
                 '<script nonce="random789">document.title="ok"</script>',
       csp="header:script-src 'nonce-random789'; base-uri 'none'; object-src 'none'",
       note="proper nonce CSP with base-uri+object-src locked — safe")

    # -- Strong CSP: strict-dynamic + nonce + no innerHTML (safe) --
    _c("/csp/strict_dynamic_safe", False, "html_text", "safe", "csp_bypass",
       lambda v: f"<div>{esc(v)}</div>"
                 '<script nonce="sd456">document.title="ok"</script>',
       csp="header:script-src 'strict-dynamic' 'nonce-sd456'; base-uri 'none'; object-src 'none'",
       note="strict-dynamic + nonce + no sinks + base-uri locked — safe")

    # -- CSP with whitelisted domain that has JSONP --
    _c("/csp/jsonp_whitelist", True, "html_text", "reflected", "csp_bypass",
       lambda v: f"<div>{v}</div>",
       csp="header:script-src 'self' https://accounts.google.com 'unsafe-inline'",
       note="google.com whitelisted — has JSONP callback endpoints for bypass")


# ---------------------------------------------------------------- modern controls suite
def _modern_controls():
    # -- Trusted Types enforced (blocks innerHTML) --
    _c("/modern/trusted_types", False, "dom_html", "safe", "modern_controls",
       lambda v: '<div id=out></div><script>'
                 'if(window.trustedTypes){'
                 'trustedTypes.createPolicy("default",{createHTML:s=>""});}'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("out").innerHTML=input;</script>',
       delivery="hash",
       csp="header:require-trusted-types-for 'script'; trusted-types default",
       note="Trusted Types enforced: innerHTML requires TrustedHTML, default policy sanitizes")

    # -- Trusted Types with passthrough policy (vulnerable!) --
    _c("/modern/tt_passthrough", True, "dom_html", "dom", "modern_controls",
       lambda v: '<div id=out></div><script>'
                 'if(window.trustedTypes){'
                 'trustedTypes.createPolicy("default",{createHTML:s=>s});}'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("out").innerHTML=input;</script>',
       delivery="hash",
       csp="header:require-trusted-types-for 'script'; trusted-types default",
       note="Trusted Types with passthrough default policy — no actual sanitization")

    # -- DOMPurify sanitized (safe) --
    _c("/modern/dompurify_safe", False, "html_text", "safe", "modern_controls",
       lambda v: f"<div>{esc(v)}</div>"
                 '<script>/* DOMPurify v3.0.1 */</script>',
       note="DOMPurify sanitized output — properly escaped")

    # -- Sanitizer API setHTML (safe) --
    _c("/modern/sanitizer_api", False, "dom_html", "safe", "modern_controls",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'var div=document.getElementById("out");'
                 'if(div.setHTML){'
                 'div.setHTML(input);'
                 '}else{div.textContent=input;}</script>',
       delivery="hash",
       note="Browser Sanitizer API (setHTML) removes dangerous elements")

    # -- Shadow DOM with innerHTML inside (vulnerable) --
    _c("/modern/shadow_dom_vuln", True, "dom_html", "dom", "modern_controls",
       lambda v: '<div id=host></div><script>'
                 'var shadow=document.getElementById("host").attachShadow({mode:"open"});'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'shadow.innerHTML=input;</script>',
       delivery="hash",
       note="Shadow DOM innerHTML — shadow root is still an XSS sink")

    # -- Shadow DOM closed mode with textContent (safe) --
    _c("/modern/shadow_dom_safe", False, "dom_html", "safe", "modern_controls",
       lambda v: '<div id=host></div><script>'
                 'var shadow=document.getElementById("host").attachShadow({mode:"closed"});'
                 'var d=document.createElement("div");'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'd.textContent=input; shadow.appendChild(d);</script>',
       delivery="hash",
       note="Closed shadow DOM with textContent — safe")

    # -- Import map injection point --
    _c("/modern/import_map_inject", True, "html_text", "reflected", "modern_controls",
       lambda v: f'{v}<script type="importmap">{{"imports":{{"lodash":"./safe.js"}}}}'
                 '</script><script type="module">import _ from "lodash";</script>',
       note="injection before import map — attacker can define module mappings")

    # -- Service Worker scope detection --
    _c("/modern/sw_registration", True, "dom_html", "dom", "modern_controls",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("out").innerHTML=input;'
                 'if("serviceWorker" in navigator){'
                 'navigator.serviceWorker.register("/sw.js");'
                 '}</script>',
       delivery="hash",
       note="innerHTML XSS + Service Worker registration in scope — persistent compromise")

    # -- SRI on external scripts (defense signal) --
    _c("/modern/sri_protected", False, "html_text", "safe", "modern_controls",
       lambda v: f'<div>{esc(v)}</div>'
                 '<script src="/safe.js" integrity="sha384-abc" crossorigin="anonymous"></script>',
       note="SRI protects external scripts from tampering, output is escaped")

    # -- CORS misconfiguration with XSS --
    _c("/modern/cors_star", True, "html_text", "reflected", "modern_controls",
       lambda v: f"<div>{v}</div>",
       note="CORS Access-Control-Allow-Origin: * with XSS amplifies cross-origin impact")

    # -- Dangling markup (exfiltrate without scripts) --
    _c("/modern/dangling_markup", True, "html_attr", "reflected", "modern_controls",
       lambda v: f'<img src="{v}" alt="photo">'
                 '<input type="hidden" name="csrf" value="EXAMPLE_CSRF_TOKEN_2">',
       csp="header:script-src 'none'",
       note="dangling markup: break out of img src to capture following content via img request")

    # -- Dangling markup safe (properly quoted/encoded) --
    _c("/modern/dangling_safe", False, "html_attr", "safe", "modern_controls",
       lambda v: f'<img src="{esc(v)}" alt="photo">'
                 '<input type="hidden" name="csrf" value="token">',
       csp="header:script-src 'none'",
       note="properly encoded attribute — no dangling markup")


# ---------------------------------------------------------------- Group 1: DOM source diversity
def _dom_sources():
    # window.name → innerHTML (vuln) — name persists across navigations
    _c("/src/window_name", True, "dom_html", "dom", "dom_source",
       lambda v: '<div id=out></div><script>'
                 'document.getElementById("out").innerHTML=window.name;</script>',
       delivery="windowname", note="window.name → innerHTML")
    _c("/src/window_name_safe", False, "dom_html", "safe", "dom_source",
       lambda v: '<div id=out></div><script>'
                 'document.getElementById("out").textContent=window.name;</script>',
       delivery="windowname", note="window.name → textContent (safe)")
    # document.URL → innerHTML (vuln)
    _c("/src/document_url", True, "dom_html", "dom", "dom_source",
       lambda v: '<div id=out></div><script>'
                 'document.getElementById("out").innerHTML=decodeURIComponent(document.URL.split("q=")[1]||"");</script>',
       note="document.URL → innerHTML")
    _c("/src/document_url_safe", False, "dom_html", "safe", "dom_source",
       lambda v: '<div id=out></div><script>'
                 'document.getElementById("out").textContent=decodeURIComponent(document.URL.split("q=")[1]||"");</script>',
       note="document.URL → textContent (safe)")
    # document.cookie → innerHTML (vuln) — cookie set by server
    _c("/src/cookie_sink", True, "dom_html", "dom", "dom_source",
       lambda v: '<div id=out></div><script>'
                 'var c=document.cookie.split(";").find(function(c){return c.trim().startsWith("user=")});'
                 'if(c)document.getElementById("out").innerHTML=decodeURIComponent(c.split("=")[1]);</script>',
       note="document.cookie → innerHTML")
    _c("/src/cookie_safe", False, "dom_html", "safe", "dom_source",
       lambda v: '<div id=out></div><script>'
                 'var c=document.cookie.split(";").find(function(c){return c.trim().startsWith("user=")});'
                 'if(c)document.getElementById("out").textContent=decodeURIComponent(c.split("=")[1]);</script>',
       note="document.cookie → textContent (safe)")
    # location.pathname → innerHTML
    _c("/src/pathname_sink", True, "dom_html", "dom", "dom_source",
       lambda v: '<div id=out></div><script>'
                 'document.getElementById("out").innerHTML='
                 'decodeURIComponent(location.search.slice(1).split("&").find(function(p){return p.startsWith("q=")})||"q=").slice(2);</script>',
       note="location.search manual parse → innerHTML")


# ---------------------------------------------------------------- Group 2: Prototype pollution → XSS
def _proto_pollution():
    # URL param __proto__ pollution → template gadget (via hash JSON)
    _c("/proto/url_param", True, "dom_html", "dom", "proto_pollution",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'function deepMerge(t,s){for(var k in s){'
                 'if(typeof s[k]==="object"&&s[k]!==null){if(!t[k])t[k]={};deepMerge(t[k],s[k])}'
                 'else{t[k]=s[k]}}return t}'
                 'try{var data=JSON.parse(input);deepMerge({},data);}catch(e){}'
                 'var opts={};'
                 'if(opts.template){document.getElementById("out").innerHTML=opts.template;}'
                 '</script>',
       delivery="hash",
       note="JSON deepMerge pollutes __proto__.template → innerHTML gadget")
    # constructor.prototype pollution → eval gadget (via hash JSON)
    _c("/proto/constructor", True, "js_code", "dom", "proto_pollution",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'function deepMerge(t,s){for(var k in s){'
                 'if(typeof s[k]==="object"&&s[k]!==null){if(!t[k])t[k]={};deepMerge(t[k],s[k])}'
                 'else{t[k]=s[k]}}return t}'
                 'try{var data=JSON.parse(input);deepMerge({},data);}catch(e){}'
                 'var settings={};'
                 'if(settings.onload){try{eval(settings.onload)}catch(e){}}'
                 '</script>',
       delivery="hash",
       note="JSON deepMerge pollutes __proto__.onload → eval gadget")
    # JSON.parse merge pollution → html gadget property
    _c("/proto/json_merge", True, "dom_html", "dom", "proto_pollution",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'try{var data=JSON.parse(input);'
                 'function deepMerge(t,s){for(var k in s){if(typeof s[k]==="object"&&s[k]!==null)'
                 '{if(!t[k])t[k]={};deepMerge(t[k],s[k])}else{t[k]=s[k]}}return t}'
                 'var config={};deepMerge(config,data);'
                 'var opts={};'
                 'if(opts.template){document.getElementById("out").innerHTML=opts.template;}'
                 '}catch(e){}</script>',
       delivery="hash",
       note='{"__proto__":{"template":"<img onerror=...>"}} → pollutes .template gadget')
    # Frozen prototype (safe)
    _c("/proto/frozen_safe", False, "dom_html", "safe", "proto_pollution",
       lambda v: '<div id=out></div><script>'
                 'Object.freeze(Object.prototype);'
                 'var params={}; location.search.slice(1).split("&").forEach(function(p){'
                 'var kv=p.split("=");params[decodeURIComponent(kv[0])]=decodeURIComponent(kv[1]||"");});'
                 'var o={};'
                 'if(o.innerHTML){document.getElementById("out").innerHTML=o.innerHTML;}'
                 '</script>',
       note="Object.freeze(Object.prototype) prevents pollution")
    # Map instead of Object (safe)
    _c("/proto/map_safe", False, "dom_html", "safe", "proto_pollution",
       lambda v: '<div id=out></div><script>'
                 'var config=new Map();'
                 'location.search.slice(1).split("&").forEach(function(p){'
                 'var kv=p.split("=");config.set(decodeURIComponent(kv[0]),decodeURIComponent(kv[1]||""));});'
                 'document.getElementById("out").textContent=config.get("q")||"";</script>',
       note="Map is immune to prototype pollution")


# ---------------------------------------------------------------- Group 3: Encoding chains & polyglots
def _encoding_chains():
    # Double URL encoding: server decodes once, client decodes again → vuln
    _c("/enc/double_decode", True, "dom_html", "dom", "encoding_chain",
       lambda v: '<div id=raw hidden>' + v + '</div><div id=out></div>'
                 '<script>var t=document.getElementById("raw").textContent;'
                 'try{t=decodeURIComponent(t)}catch(e){}'
                 'document.getElementById("out").innerHTML=t;</script>',
       note="server renders URL-encoded input → client decodeURIComponent → innerHTML")
    # HTML entity then JS unescape chain
    _c("/enc/entity_js_chain", True, "dom_html", "dom", "encoding_chain",
       lambda v: '<div id=raw hidden>' + esc(v) + '</div><div id=out></div>'
                 '<script>var t=document.getElementById("raw").innerHTML;'
                 'var d=document.createElement("div");d.innerHTML=t;t=d.textContent;'
                 'document.getElementById("out").innerHTML=t;</script>',
       note="entity-encoded → innerHTML parse → textContent → innerHTML re-injects")
    # Backslash escape bypass: \' becomes \\' (backslash is consumed)
    _c("/enc/backslash_chain", True, "js_string", "reflected", "encoding_chain",
       lambda v: '<script>var s = "' + v.replace('\\', '\\\\').replace('"', '\\"') + '";</script>',
       note="double backslash before quote: \\\\\" → backslash literal + live quote")
    # Unicode normalization bypass
    _c("/enc/unicode_norm", True, "html_text", "reflected", "encoding_chain",
       lambda v: '<div>' + v.replace('\uff1c', '<').replace('\uff1e', '>') + '</div>',
       note="fullwidth < > (U+FF1C,FF1E) normalized to ASCII angle brackets")
    # Polyglot: works across text + attr contexts
    _c("/enc/polyglot", True, "html_text", "reflected", "encoding_chain",
       lambda v: f'<div title="{v}">{v}</div>',
       note="input reflected in both attr and text — polyglot payload works in either")
    # Mixed encoding safe
    _c("/enc/mixed_safe", False, "html_text", "safe", "encoding_chain",
       lambda v: f'<div>{esc(v)}</div>',
       note="proper encoding blocks all encoding chain attacks")


# ---------------------------------------------------------------- Group 4: Framework-specific sinks
def _framework_sinks():
    # React dangerouslySetInnerHTML pattern
    _c("/fw/react_dangerous", True, "dom_html", "dom", "framework_sink",
       lambda v: '<div id=root></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'var el=document.getElementById("root");'
                 'el.innerHTML=input;</script>',
       delivery="hash", note="simulated React dangerouslySetInnerHTML")
    # Vue v-html pattern
    _c("/fw/vue_vhtml", True, "dom_html", "dom", "framework_sink",
       lambda v: '<div id=app></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("app").innerHTML=input;</script>',
       delivery="hash", note="simulated Vue v-html directive")
    # Angular ng-bind-html (no sanitizer)
    _c("/fw/angular_bind", True, "dom_html", "dom", "framework_sink",
       lambda v: '<div id=app></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("app").innerHTML=input;</script>',
       delivery="hash", note="simulated Angular ng-bind-html without $sce")
    # Angular expression injection (sandbox escape)
    _c("/fw/angular_expr", True, "js_code", "dom", "framework_sink",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'var tmpl=input;'
                 'try{var r=tmpl.replace(/\\{\\{(.+?)\\}\\}/g,function(m,expr){return eval(expr)});'
                 'document.getElementById("out").textContent=r;}catch(e){}</script>',
       delivery="hash", note="simulated Angular expression eval (sandbox escape)")
    # React textContent pattern (safe)
    _c("/fw/react_safe", False, "dom_html", "safe", "framework_sink",
       lambda v: '<div id=root></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("root").textContent=input;</script>',
       delivery="hash", note="React-style safe render via textContent")
    # Svelte {@html} pattern
    _c("/fw/svelte_html", True, "dom_html", "dom", "framework_sink",
       lambda v: '<div id=app></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("app").innerHTML=input;</script>',
       delivery="hash", note="simulated Svelte {@html} tag")


# ---------------------------------------------------------------- Group 5: Event-driven & async sinks
def _event_driven():
    # hashchange event → innerHTML
    _c("/event/hashchange", True, "dom_html", "dom", "event_driven",
       lambda v: '<div id=out></div><script>'
                 'window.addEventListener("hashchange",function(){'
                 'document.getElementById("out").innerHTML=decodeURIComponent(location.hash.slice(1));});'
                 'if(location.hash)document.getElementById("out").innerHTML='
                 'decodeURIComponent(location.hash.slice(1));</script>',
       delivery="hash", note="hashchange event → innerHTML")
    # popstate → innerHTML (immediate dispatch via dispatchEvent)
    _c("/event/popstate", True, "dom_html", "dom", "event_driven",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'window.addEventListener("popstate",function(e){'
                 'if(e.state&&e.state.html)document.getElementById("out").innerHTML=e.state.html;});'
                 'if(input){var ev=new PopStateEvent("popstate",{state:{html:input}});'
                 'window.dispatchEvent(ev);}</script>',
       delivery="hash", note="popstate event with state.html → innerHTML")
    # MutationObserver callback sink
    _c("/event/mutation_observer", True, "dom_html", "dom", "event_driven",
       lambda v: '<div id=staging hidden></div><div id=out></div><script>'
                 'var ob=new MutationObserver(function(muts){'
                 'muts.forEach(function(m){m.addedNodes.forEach(function(n){'
                 'document.getElementById("out").innerHTML+=n.textContent||n.outerHTML;});});});'
                 'ob.observe(document.getElementById("staging"),{childList:true});'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'document.getElementById("staging").innerHTML=input;</script>',
       delivery="hash", note="MutationObserver re-injects observed content")
    # Custom Element connectedCallback — reads hash directly
    _c("/event/custom_element", True, "dom_html", "dom", "event_driven",
       lambda v: '<div id=out></div><script>'
                 'class UnsafeEl extends HTMLElement{'
                 'connectedCallback(){'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'this.innerHTML=input;}}'
                 'customElements.define("unsafe-el",UnsafeEl);'
                 'document.getElementById("out").innerHTML="<unsafe-el></unsafe-el>";</script>',
       delivery="hash", note="Custom Element connectedCallback → innerHTML from hash")
    # setTimeout string eval
    _c("/event/settimeout_string", True, "js_code", "dom", "event_driven",
       lambda v: '<script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'setTimeout(input,10);</script>',
       delivery="hash", note="setTimeout(string) — implicit eval")
    # setInterval string eval
    _c("/event/setinterval_string", True, "js_code", "dom", "event_driven",
       lambda v: '<script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'var id=setInterval(input,10);setTimeout(function(){clearInterval(id)},100);</script>',
       delivery="hash", note="setInterval(string) — implicit eval")
    # Safe: requestAnimationFrame does not eval strings
    _c("/event/raf_safe", False, "dom_html", "safe", "event_driven",
       lambda v: '<div id=out></div><script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'requestAnimationFrame(function(){document.getElementById("out").textContent=input;});</script>',
       delivery="hash", note="rAF with textContent — safe")


# ---------------------------------------------------------------- Group 6: Advanced delivery & evasion
def _advanced_delivery():
    # JSONP callback injection
    _c("/adv/jsonp_callback", True, "js_code", "reflected", "advanced_delivery",
       lambda v: 'Content-Type: application/javascript\n' if False else
                 f'{v}({{"data":"test"}})',
       note="JSONP callback reflection — callback name not validated")
    # HTTP Parameter Pollution: first param used in attr, second in text
    _c("/adv/hpp", True, "html_text", "reflected", "advanced_delivery",
       lambda v: f'<div class="{esc(v)}">{v}</div>',
       note="same param in attr(escaped) + text(raw) — text injection works")
    # document.write sink
    _c("/adv/docwrite", True, "dom_html", "dom", "advanced_delivery",
       lambda v: '<script>document.write(decodeURIComponent(location.hash.slice(1)));</script>',
       delivery="hash", note="document.write with user input")
    # iframe srcdoc injection
    _c("/adv/iframe_srcdoc", True, "html_attr", "reflected", "advanced_delivery",
       lambda v: f'<iframe srcdoc="{v}"></iframe>',
       note="user input in iframe srcdoc attribute")
    # CSS injection for data exfiltration
    _c("/adv/css_inject", True, "css", "reflected", "advanced_delivery",
       lambda v: f'<style>body {{ background: {v} }}</style><div>content</div>',
       note="CSS property injection — url() exfiltration or expression()")
    # Content-Type confusion: render HTML despite .json extension pattern
    _c("/adv/content_sniff", True, "html_text", "reflected", "advanced_delivery",
       lambda v: f'<div>{v}</div>',
       note="server returns text/html regardless of .json extension → XSS")
    # Safe: proper escaping everywhere
    _c("/adv/all_escaped", False, "html_text", "safe", "advanced_delivery",
       lambda v: f'<div class="{esc(v)}">{esc(v)}</div>',
       note="consistent escaping in all contexts — safe")
    # innerHTML via Function constructor
    _c("/adv/function_ctor", True, "js_code", "dom", "advanced_delivery",
       lambda v: '<script>'
                 'var input=decodeURIComponent(location.hash.slice(1));'
                 'try{new Function(input)()}catch(e){}</script>',
       delivery="hash", note="new Function(input)() — code eval via constructor")


# ---------------------------------------------------------------- OWASP XSS Filter Evasion
def _owasp_evasion():
    # -- Tag/attribute fuzzing --
    # OWASP: malformed IMG tag — stray quotes in tag
    _c("/owasp/malformed_img", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<div>{v}</div>',
       note='OWASP: malformed tag parsing — <IMG """><SCRIPT>alert()</SCRIPT>">')
    # OWASP: non-alpha non-digit between tag and event handler
    _c("/owasp/nonalpha_sep", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<div>{v}</div>',
       note="OWASP: <SCRIPT/SRC=...> or <IMG/onerror=...> with / separator")
    # OWASP: half-open HTML tag — no closing >
    _c("/owasp/half_open_tag", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<div>{v}</div>',
       note="OWASP: unclosed tag like <IMG SRC=x onerror=... (no >)")

    # -- Alternative event handlers --
    # OWASP: INPUT TYPE=IMAGE with javascript: src
    _c("/owasp/input_image", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<div>{v}</div>',
       note='OWASP: <INPUT TYPE="IMAGE" SRC="javascript:...">')
    # OWASP: BODY onload
    _c("/owasp/body_onload", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'{v}',
       note="OWASP: <BODY onload=...> injected as page content")
    # OWASP: details/ontoggle
    _c("/owasp/details_ontoggle", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<div>{v}</div>',
       note="OWASP: <details open ontoggle=...> auto-fires")
    # OWASP: input autofocus onfocus
    _c("/owasp/autofocus", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<div>{v}</div>',
       note="OWASP: <input onfocus=... autofocus> fires without interaction")
    # OWASP: video/source onerror
    _c("/owasp/video_source", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<div>{v}</div>',
       note="OWASP: <video><source onerror=...></video>")
    # OWASP: marquee onstart (legacy but some engines)
    _c("/owasp/marquee", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<div>{v}</div>',
       note="OWASP: <marquee onstart=...> fires on render in some engines")

    # -- Meta refresh injection --
    _c("/owasp/meta_refresh", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<head>{v}</head><body>redirecting</body>',
       note='OWASP: <meta http-equiv="refresh" content="0;url=javascript:...">')

    # -- Entity/encoding evasion --
    # OWASP: entity-encoded javascript: in href (server doesn't decode entities)
    _c("/owasp/entity_href", True, "html_attr_url", "reflected", "owasp_evasion",
       lambda v: f'<a id=lnk href="{v}">click</a>', interaction="click",
       note="OWASP: href with entity-encoded javascript: (&#106;&#97;...)")
    # OWASP: fromCharCode bypass — no quotes needed
    _c("/owasp/fromcharcode", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<div>{v}</div>',
       note="OWASP: String.fromCharCode() avoids quote-based filters")
    # OWASP: null byte before payload
    _c("/owasp/null_byte", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<div>{v}</div>',
       note="OWASP: null byte before tag name can bypass WAF regex")

    # -- Comment injection --
    _c("/owasp/html_comment", True, "html_text", "reflected", "owasp_evasion",
       lambda v: f'<!-- user: {v} --><div>safe</div>',
       note="OWASP: input inside HTML comment → --> breakout + injection")
    _c("/owasp/html_comment_safe", False, "html_text", "safe", "owasp_evasion",
       lambda v: f'<!-- user: {esc(v).replace("--", "")} --><div>safe</div>',
       note="entities + -- stripped prevents comment breakout")

    # -- Script-data/comment breakout --
    _c("/owasp/script_comment", True, "js_code", "reflected", "owasp_evasion",
       lambda v: f'<script>/* USER: {v} */ var x=1;</script>',
       note="OWASP: */ breakout from script comment")
    _c("/owasp/script_comment_safe", False, "js_code", "safe", "owasp_evasion",
       lambda v: f'<script>/* USER: {v.replace("*/","").replace("</","<\\/")} */ var x=1;</script>',
       note="strip */ and </ from comment content")

    # -- Blacklist bypass test cases (server uses tag/event blacklist) --
    _TAG_FILTER = _re.compile(r'<(script|img|iframe|object|embed|svg|on\w+)[\s>]', _re.I)
    _c("/owasp/tag_filter", True, "html_text", "reflected", "owasp_evasion",
       lambda v: '<div>' + _TAG_FILTER.sub('', v) + '</div>',
       note="OWASP: tag blacklist misses details/video/body/input/math/marquee")
    # Keyword filter: strips "script" "onerror" "onload" keywords
    _KEYWORD_FILTER = _re.compile(r'(script|onerror|onload|onclick|javascript)', _re.I)
    _c("/owasp/keyword_filter", True, "html_text", "reflected", "owasp_evasion",
       lambda v: '<div>' + _KEYWORD_FILTER.sub('', v) + '</div>',
       note="OWASP: keyword filter misses ontoggle/onfocus/onbegin/onmouseover")
    # Event handler attribute filter
    _EVENT_FILTER = _re.compile(r'\bon\w+\s*=', _re.I)
    _c("/owasp/event_filter", True, "html_text", "reflected", "owasp_evasion",
       lambda v: '<div>' + _EVENT_FILTER.sub('', v) + '</div>',
       note="OWASP: event filter bypassed by <iframe src=javascript:...>")

    # -- Safe: comprehensive sanitization --
    _c("/owasp/comprehensive_safe", False, "html_text", "safe", "owasp_evasion",
       lambda v: f'<div>{esc(v)}</div>',
       note="proper contextual encoding defeats all OWASP evasion vectors")
    _c("/owasp/dompurify_sim_safe", False, "dom_html", "safe", "owasp_evasion",
       lambda v: '<div id=out></div><script>'
                 'function clean(x){var d=document.createElement("div");d.textContent=x;return d.innerHTML;}'
                 'document.getElementById("out").innerHTML=clean(decodeURIComponent(location.hash.slice(1)));</script>',
       delivery="hash", note="DOMPurify-like textContent→innerHTML escaping")

    # -- Double encoding that server decodes --
    # Server applies one round of HTML entity decode then renders raw
    _c("/owasp/entity_decode", True, "html_text", "reflected", "owasp_evasion",
       lambda v: '<div>' + v.replace('&lt;', '<').replace('&gt;', '>').replace('&amp;', '&').replace('&quot;', '"') + '</div>',
       note="OWASP: server entity-decodes then renders → injection via &lt;img...")

    # -- Mixed case evasion --
    _LOWER_TAG = _re.compile(r'<(script|img|svg)\b', _re.I if False else 0)
    _c("/owasp/case_bypass", True, "html_text", "reflected", "owasp_evasion",
       lambda v: '<div>' + _LOWER_TAG.sub('', v) + '</div>',
       note="OWASP: case-sensitive filter: <ScRiPt>, <IMG>, <SVG> bypass lowercase check")


for _f in (_reflected, _dom, _encoding, _sanitizers, _fp_torture, _stored, _expand,
           _mxss, _dom_clobbering, _postmessage, _svg_xss, _template_injection,
           _script_gadgets, _second_order, _websocket_sim,
           _csp_bypass, _modern_controls,
           _dom_sources, _proto_pollution, _encoding_chains, _framework_sinks,
           _event_driven, _advanced_delivery, _owasp_evasion):
    _f()

BY_PATH = {c.path: c for c in CASES}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        q = parse_qs(u.query)
        v = (q.get("q") or q.get("name") or [""])[0]
        if path in ("/", "/index.html"):
            links = "".join(f'<li><a href="{c.path}?q=hi">{c.path}</a></li>' for c in CASES)
            body = f"<h1>vulnapp2</h1><ul>{links}</ul>"
            return self._send(PAGE.format(csp="", body=body), csp_header="")
        c = BY_PATH.get(path)
        if not c:
            return self._send(PAGE.format(csp="", body="not found"), status=404, csp_header="")
        try:
            body = c.render(v)
        except Exception as e:
            body = f"<div>err {html.escape(str(e))}</div>"
        csp_header = ""
        csp_meta = c.csp
        if c.csp.startswith("header:"):
            csp_header = c.csp[7:]
            csp_meta = ""
        elif c.csp.startswith("report-only:"):
            csp_header = c.csp  # handled in _send
            csp_meta = ""
        extra_h = {}
        if path.startswith("/src/cookie"):
            from urllib.parse import quote
            extra_h["Set-Cookie"] = f"user={quote(v)}; Path=/"
        return self._send(PAGE.format(csp=csp_meta, body=body), csp_header=csp_header, extra_headers=extra_h)

    def _send(self, body, status=200, csp_header="", extra_headers=None):
        b = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        for k, hv in (extra_headers or {}).items():
            self.send_header(k, hv)
        if csp_header:
            if csp_header.startswith("report-only:"):
                self.send_header("Content-Security-Policy-Report-Only", csp_header[12:])
            else:
                self.send_header("Content-Security-Policy", csp_header)
        self.end_headers()
        self.wfile.write(b)


def serve(host="127.0.0.1", port=8098) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    print(f"vulnapp2: {len(CASES)} cases "
          f"(vuln={sum(c.vulnerable for c in CASES)} safe={sum(not c.vulnerable for c in CASES)})")
    from collections import Counter
    print("by category:", dict(Counter(c.category for c in CASES)))
    print("by context:", dict(Counter(c.context for c in CASES)))
