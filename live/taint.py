"""Lightweight JavaScript taint tracking via sink instrumentation.

Hooks DOM sinks (innerHTML, document.write, eval, etc.) via Page.addScriptToEvaluateOnNewDocument
to detect when user-controlled input reaches a dangerous sink — even through indirect flows
that the marker-probe approach can't follow.

This is NOT full taint tracking (no propagation through string operations). Instead it's
sink-only monitoring: we inject a marker, then check if any sink received input containing
that marker. The sink hook records what was passed and where.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import quote, urlencode

INSTRUMENTATION_JS = r"""
(function() {
  window.__TAINT = [];
  var _record = function(sink, value, maxLen) {
    var v = typeof value === 'string' ? value : String(value);
    if (v.length > 0) {
      window.__TAINT.push({
        sink: sink,
        value_snippet: v.slice(0, maxLen || 500),
        stack: (new Error()).stack ? (new Error()).stack.split('\n').slice(1, 6).join('\n') : '',
        timestamp: Date.now()
      });
    }
  };

  // Hook innerHTML setter
  var _origInnerHTML = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
  if (_origInnerHTML) {
    Object.defineProperty(Element.prototype, 'innerHTML', {
      set: function(v) { _record('innerHTML', v, 500); return _origInnerHTML.set.call(this, v); },
      get: function() { return _origInnerHTML.get.call(this); },
      configurable: true
    });
  }

  // Hook outerHTML setter
  var _origOuterHTML = Object.getOwnPropertyDescriptor(Element.prototype, 'outerHTML');
  if (_origOuterHTML && _origOuterHTML.set) {
    Object.defineProperty(Element.prototype, 'outerHTML', {
      set: function(v) { _record('outerHTML', v, 500); return _origOuterHTML.set.call(this, v); },
      get: function() { return _origOuterHTML.get.call(this); },
      configurable: true
    });
  }

  // Hook document.write / writeln
  var _origWrite = document.write.bind(document);
  var _origWriteln = document.writeln.bind(document);
  document.write = function(v) { _record('document.write', v, 500); return _origWrite(v); };
  document.writeln = function(v) { _record('document.writeln', v, 500); return _origWriteln(v); };

  // Hook eval
  var _origEval = window.eval;
  window.eval = function(v) { _record('eval', v, 500); return _origEval(v); };

  // Hook Function constructor
  var _origFunc = Function;
  window.Function = function() {
    var args = Array.prototype.slice.call(arguments);
    _record('Function', args.join(','), 500);
    return _origFunc.apply(this, arguments);
  };
  window.Function.prototype = _origFunc.prototype;

  // Hook setTimeout/setInterval with string arg
  var _origTimeout = window.setTimeout;
  var _origInterval = window.setInterval;
  window.setTimeout = function(fn) {
    if (typeof fn === 'string') _record('setTimeout', fn, 500);
    return _origTimeout.apply(window, arguments);
  };
  window.setInterval = function(fn) {
    if (typeof fn === 'string') _record('setInterval', fn, 500);
    return _origInterval.apply(window, arguments);
  };

  // Hook insertAdjacentHTML
  var _origInsertAdj = Element.prototype.insertAdjacentHTML;
  Element.prototype.insertAdjacentHTML = function(pos, html) {
    _record('insertAdjacentHTML', html, 500);
    return _origInsertAdj.call(this, pos, html);
  };

  // Hook DOMParser.parseFromString (mXSS vector)
  var _origParse = DOMParser.prototype.parseFromString;
  DOMParser.prototype.parseFromString = function(str, type) {
    if (type === 'text/html') _record('DOMParser.parseFromString', str, 500);
    return _origParse.call(this, str, type);
  };

  // Hook Range.createContextualFragment
  if (Range.prototype.createContextualFragment) {
    var _origFrag = Range.prototype.createContextualFragment;
    Range.prototype.createContextualFragment = function(html) {
      _record('createContextualFragment', html, 500);
      return _origFrag.call(this, html);
    };
  }

  // Hook jQuery sinks if jQuery loads later
  var _watchJQ = function() {
    if (window.jQuery && !window.jQuery.__taint_hooked) {
      window.jQuery.__taint_hooked = true;
      var _origHtml = window.jQuery.fn.html;
      window.jQuery.fn.html = function(v) {
        if (v !== undefined) _record('jQuery.html', v, 500);
        return _origHtml.apply(this, arguments);
      };
      var _origAppend = window.jQuery.fn.append;
      window.jQuery.fn.append = function(v) {
        if (typeof v === 'string') _record('jQuery.append', v, 500);
        return _origAppend.apply(this, arguments);
      };
    }
  };
  var _jqChecks = 0;
  var _jqInterval = setInterval(function() {
    _watchJQ();
    if (++_jqChecks > 20 || (window.jQuery && window.jQuery.__taint_hooked)) clearInterval(_jqInterval);
  }, 200);
})();
"""


@dataclass
class TaintResult:
    """Result of a taint check on a page."""
    marker_found: bool
    sinks_hit: list[dict] = field(default_factory=list)
    all_sinks: list[dict] = field(default_factory=list)
    flow_description: str = ""


def _describe_flow(sinks_hit: list[dict], delivery: str) -> str:
    """Build a human-readable source → sink description."""
    if not sinks_hit:
        return ""
    source_map = {
        "hash": "URL fragment",
        "query": "query parameter",
        "postmessage": "postMessage",
        "windowname": "window.name",
        "cookie": "document.cookie",
        "form": "form input",
    }
    source = source_map.get(delivery, delivery or "input")
    unique_sinks = sorted(set(h["sink"] for h in sinks_hit))
    sink_names = ", ".join(unique_sinks)

    stack_line = ""
    for h in sinks_hit:
        st = h.get("stack", "")
        lines = [l.strip() for l in st.split("\n") if l.strip() and "Error" not in l]
        if lines:
            stack_line = f" (via {lines[0][:80]})"
            break

    return f"{source} → {sink_names}{stack_line}"


def check_taint(page, marker: str, delivery: str = "") -> TaintResult:
    """Check if any instrumented sink received input containing the marker.

    Must be called after page has loaded and scripts have executed.
    ``page`` is a Playwright Page object.
    """
    try:
        all_sinks = page.evaluate("window.__TAINT || []")
    except Exception:
        all_sinks = []

    sinks_hit = [s for s in all_sinks if marker in s.get("value_snippet", "")]
    marker_found = len(sinks_hit) > 0
    flow = _describe_flow(sinks_hit, delivery) if marker_found else ""

    return TaintResult(
        marker_found=marker_found,
        sinks_hit=sinks_hit,
        all_sinks=all_sinks,
        flow_description=flow,
    )


def install_taint_hooks(page) -> None:
    """Install sink instrumentation on a Playwright page.

    Must be called BEFORE navigating to the target URL so that the hooks
    are in place when page scripts execute.
    """
    page.add_init_script(INSTRUMENTATION_JS)


def taint_probe(url: str, marker: str, delivery: str = "hash",
                timeout_ms: int = 5000) -> TaintResult:
    """Standalone taint probe: launch browser, instrument, navigate, check.

    Injects ``marker`` via the specified delivery method and checks whether
    it reaches any dangerous DOM sink.
    """
    from playwright.sync_api import sync_playwright

    if delivery == "hash":
        target = url.split("#")[0] + "#" + quote(marker)
    elif delivery == "query":
        sep = "&" if "?" in url else "?"
        target = url + sep + urlencode({"q": marker}, quote_via=quote)
    else:
        target = url

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        context = browser.new_context()
        page = context.new_page()
        install_taint_hooks(page)
        try:
            page.goto(target, wait_until="domcontentloaded", timeout=timeout_ms)
            page.wait_for_timeout(500)
        except Exception:
            pass
        result = check_taint(page, marker, delivery)
        browser.close()

    return result
