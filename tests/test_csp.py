"""Tests for the CSP analysis engine."""
from live.csp import (
    parse_csp, extract_csp_from_html, extract_csp_from_headers,
    csp_bypass_probes, analyze_modern_controls,
)


class TestParseCSP:
    def test_no_csp(self):
        a = parse_csp("", "header")
        assert not a.has_csp
        assert a.source == "none"

    def test_basic_directives(self):
        a = parse_csp("script-src 'self'; style-src 'unsafe-inline'", "header")
        assert a.has_csp
        assert a.directives["script-src"] == ["'self'"]
        assert a.directives["style-src"] == ["'unsafe-inline'"]

    def test_unsafe_inline_detected(self):
        a = parse_csp("script-src 'unsafe-inline' 'self'", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "unsafe_inline" in types

    def test_unsafe_eval_detected(self):
        a = parse_csp("script-src 'unsafe-eval' 'self'", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "unsafe_eval" in types

    def test_data_uri_detected(self):
        a = parse_csp("script-src 'self' data:", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "data_uri" in types

    def test_wildcard_detected(self):
        a = parse_csp("script-src *", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "wildcard" in types

    def test_jsonp_domain_detected(self):
        a = parse_csp("script-src 'self' https://accounts.google.com", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "jsonp_endpoint" in types

    def test_nonce_parsing(self):
        a = parse_csp("script-src 'nonce-abc123'", "header")
        assert a.has_nonce
        assert a.nonce_value == "abc123"

    def test_nonce_without_base_uri(self):
        a = parse_csp("script-src 'nonce-abc123'", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "missing_base_uri_with_nonce" in types
        assert any(w.severity == "BYPASS" for w in a.weaknesses
                   if w.weakness == "missing_base_uri_with_nonce")

    def test_strict_dynamic(self):
        a = parse_csp("script-src 'strict-dynamic' 'nonce-x'", "header")
        assert a.has_strict_dynamic
        types = {w.weakness for w in a.weaknesses}
        assert "strict_dynamic_gadget" in types

    def test_report_only(self):
        a = parse_csp("script-src 'none'", "header-report-only")
        assert a.report_only
        assert len(a.weaknesses) == 1
        assert a.weaknesses[0].severity == "BYPASS"

    def test_strong_csp_no_bypass(self):
        a = parse_csp("script-src 'none'; object-src 'none'; base-uri 'none'", "header")
        bypass_count = sum(1 for w in a.weaknesses if w.severity == "BYPASS")
        assert bypass_count == 0

    def test_meta_tag_weakness(self):
        a = parse_csp("script-src 'self'", "meta")
        types = {w.weakness for w in a.weaknesses}
        assert "meta_tag_csp" in types

    def test_missing_object_src(self):
        a = parse_csp("script-src 'self'", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "missing_object_src" in types

    def test_object_src_none_ok(self):
        a = parse_csp("script-src 'self'; object-src 'none'", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "missing_object_src" not in types

    def test_blocks_inline_with_nonce(self):
        a = parse_csp("script-src 'nonce-x'", "header")
        assert a.blocks_inline

    def test_does_not_block_inline_with_unsafe(self):
        a = parse_csp("script-src 'unsafe-inline'", "header")
        assert not a.blocks_inline

    def test_http_in_script_src(self):
        a = parse_csp("script-src http://cdn.example.com", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "http_script_src" in types

    def test_trusted_types_missing(self):
        a = parse_csp("script-src 'self'", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "no_trusted_types" in types

    def test_trusted_types_present(self):
        a = parse_csp("script-src 'self'; require-trusted-types-for 'script'", "header")
        types = {w.weakness for w in a.weaknesses}
        assert "no_trusted_types" not in types


class TestExtraction:
    def test_extract_from_html(self):
        html = '<meta http-equiv="Content-Security-Policy" content="script-src \'self\'">'
        a = extract_csp_from_html(html)
        assert a is not None
        assert a.has_csp
        assert a.source == "meta"

    def test_extract_from_headers(self):
        a = extract_csp_from_headers({"Content-Security-Policy": "script-src 'self'"})
        assert a is not None
        assert a.source == "header"

    def test_extract_report_only(self):
        a = extract_csp_from_headers({
            "Content-Security-Policy-Report-Only": "script-src 'none'"
        })
        assert a is not None
        assert a.report_only

    def test_no_csp_headers(self):
        a = extract_csp_from_headers({"Content-Type": "text/html"})
        assert a is None


class TestBypassProbes:
    def test_no_probes_for_no_csp(self):
        a = parse_csp("", "none")
        probes = csp_bypass_probes(a, "xz1234", "window.__X['xz1234']=1")
        assert probes == []

    def test_data_uri_probe(self):
        a = parse_csp("script-src 'self' data:", "header")
        probes = csp_bypass_probes(a, "xz1234", "window.__X['xz1234']=1")
        notes = [n for _, n in probes]
        assert any("data:" in n for n in notes)

    def test_jsonp_probe(self):
        a = parse_csp("script-src https://accounts.google.com", "header")
        probes = csp_bypass_probes(a, "xz1234", "window.__X['xz1234']=1")
        notes = [n for _, n in probes]
        assert any("JSONP" in n for n in notes)

    def test_nonce_steal_probe(self):
        a = parse_csp("script-src 'nonce-abc123'", "header")
        probes = csp_bypass_probes(a, "xz1234", "window.__X['xz1234']=1")
        assert any("nonce" in p.lower() for p, _ in probes)


class TestModernControls:
    def test_shadow_dom_detection(self):
        c = analyze_modern_controls('<script>el.attachShadow({mode:"open"})</script>')
        assert c["shadow_dom"]["detected"]

    def test_service_worker_detection(self):
        c = analyze_modern_controls('<script>navigator.serviceWorker.register("/sw.js")</script>')
        assert c["service_worker"]["detected"]

    def test_import_map_detection(self):
        c = analyze_modern_controls('<script type="importmap">{"imports":{}}</script>')
        assert c["import_maps"]["detected"]

    def test_dompurify_detection(self):
        c = analyze_modern_controls('<script>/* DOMPurify v3.0.1 */DOMPurify.sanitize(x)</script>')
        assert c["dompurify"]["detected"]
        assert c["dompurify"]["version"] == "3.0.1"

    def test_sri_detection(self):
        c = analyze_modern_controls('<script src="x.js" integrity="sha384-abc"></script>')
        assert c["sri"]["detected"]

    def test_trusted_types_header(self):
        c = analyze_modern_controls("", {"Content-Security-Policy": "require-trusted-types-for 'script'"})
        assert c["trusted_types"]["enforced"]
