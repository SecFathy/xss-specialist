# XSS Lab v3 — External Validation Results

**Date:** 2026-11-22
**Target:** http://127.0.0.1:8888 (10-scenario XSS vulnerability lab)
**Engine:** xss-specialist live assessment pipeline

## Results: 10/10 CONFIRMED

All 10 scenarios detected with **execution-verified** (CONFIRMED) status.
The browser oracle confirmed JavaScript execution for every finding.

| # | Scenario | Context | Class | Status |
|---|----------|---------|-------|--------|
| 1 | Basic reflected XSS | html_attr | reflected | CONFIRMED |
| 2 | HTML text injection | html_text | reflected | CONFIRMED |
| 3 | DOM-based XSS (innerHTML) | dom_html | dom | CONFIRMED |
| 4 | Attribute injection | html_attr | reflected | CONFIRMED |
| 5 | JS string injection (multi-context) | js_string | reflected | CONFIRMED |
| 6 | Event handler injection | html_attr | reflected | CONFIRMED |
| 7 | `<script>` tag filter bypass | html_attr | reflected | CONFIRMED |
| 8 | Encoded attribute breakout | html_attr | reflected | CONFIRMED |
| 9 | URL-based injection | html_attr | reflected | CONFIRMED |
| 10 | Mutation XSS (mXSS) | js_string | reflected | CONFIRMED |

## Key Techniques Exercised

- **Multi-context detection:** Scenario 5 reflects in `value=""` (html_attr), `<strong>` (html_text), AND `var user = '...'` (js_string). The pipeline scans all reflection points and upgrades to the most exploitable context.
- **Case-insensitive script close:** Scenario 7's filter strips `<script>` tags (case-sensitive only). The pipeline bypasses with `</SCRIPT>` to close the browser's script parsing context, then injects HTML.
- **Handler-free mXSS:** Scenario 10 strips `on\w+\s*=` event handlers via regex. The pipeline uses `<iframe src=javascript:...>` which bypasses the handler regex entirely — no `on*=` attribute needed.
- **Raw HTML form extraction:** When the browser's HTML parser drops `<form>` elements due to malformed upstream HTML, the pipeline falls back to regex extraction from the raw HTTP response.

## Coverage Statistics

| Metric | Value |
|--------|-------|
| Routes discovered | 12 |
| JS routes discovered | 10 |
| Inputs discovered | 93 |
| Candidates tested | 93 |
| Total requests | 251 |
| CONFIRMED findings | 13 |
| LIKELY findings | 0 |
| Out-of-scope blocked | 0 |
