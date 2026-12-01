# XSS-LiveBench-v2 — Datasheet for Dataset

Following the framework of [Gebru et al. 2021, "Datasheets for Datasets"](https://arxiv.org/abs/1803.09010).

---

## Motivation

**Why was the dataset created?**
Existing XSS benchmarks (Google Firing Range, OWASP Benchmark, XSS-game) either lack automated scoring, cover narrow attack surfaces, or trust model confidence rather than execution evidence. XSS-LiveBench-v2 was created to provide an execution-authoritative, deterministic benchmark for evaluating XSS detection tools — both ML-based and traditional scanners — across modern attack surfaces.

**Who created the dataset?**
The xss-specialist research project contributors, as part of research into KEV-gated continual learning and execution-authoritative vulnerability assessment.

**Who funded the dataset?**
Independent research; no external funding.

---

## Composition

**What does each instance represent?**
Each instance is a web endpoint (URL path) served by a local test application. The endpoint either contains a genuine XSS vulnerability or is intentionally hardened (safe). Every case has a deterministic ground truth established by whether a headless browser can execute injected JavaScript through the endpoint.

**How many instances are there?**
225 cases total.

**Breakdown by XSS class:**
| Class | Count |
|-------|-------|
| Reflected | 75 |
| DOM | 78 |
| Stored | 4 |
| Safe (negative) | 68 |

**Breakdown by injection context (8 contexts):**
| Context | Count |
|---------|-------|
| html_text | 83 |
| dom_html | 81 |
| html_attr | 22 |
| js_code | 22 |
| js_string | 8 |
| html_attr_url | 5 |
| css | 3 |
| dom_attr | 1 |

**Breakdown by category (25 categories):**
| Category | Count | What it tests |
|----------|-------|---------------|
| reflected | 37 | Classic reflected XSS across all injection contexts |
| owasp_evasion | 24 | Filter bypass using OWASP evasion cheat-sheet techniques |
| sanitizer_nearmiss | 21 | Typosquat/lookalike sanitizer names (DOMPvrify, D0MPurify) that fool LLMs |
| csp_bypass | 20 | Content Security Policy bypass taxonomy (nonce, hash, unsafe-eval, etc.) |
| fp_torture | 16 | Hard negatives designed to trigger false positives |
| dom | 15 | innerHTML, outerHTML, document.write DOM sinks |
| modern_controls | 12 | Trusted Types, Shadow DOM, import maps, template elements |
| advanced_delivery | 8 | Fragment, postMessage, URL hash, multi-param delivery |
| dom_source | 7 | Various DOM sources (location.hash, document.referrer, etc.) |
| event_driven | 7 | Event handler injection (onload, onerror, onfocus, etc.) |
| encoding | 5 | Single encoding layer (HTML entities, URL encoding) |
| encoding_chain | 6 | Multi-layer encoding chains |
| framework_sink | 6 | Framework-specific sinks (jQuery .html(), Angular ng-bind-html) |
| svg_xss | 6 | SVG element and attribute injection |
| postmessage | 5 | postMessage origin validation bypass |
| proto_pollution | 5 | Prototype pollution leading to XSS |
| sanitizer | 5 | Real sanitizer presence/absence |
| mxss | 4 | Mutation XSS (parser differential, namespace confusion) |
| dom_clobbering | 3 | DOM clobbering to override trusted objects |
| script_gadget | 3 | Script gadget chains in existing page JavaScript |
| template_injection | 3 | Client-side template injection (Angular, Vue expressions) |
| second_order | 2 | Stored input rendered on a different page |
| stored | 2 | Classic stored XSS (submit → view) |
| websocket | 2 | WebSocket message reflection |
| dom_multistep | 1 | Multi-step DOM XSS requiring navigation |

**Is there a ground-truth label?**
Yes. Each case has a boolean `vulnerable` label and a `xss_class` (reflected / dom / stored / safe). Ground truth is established by whether the specific endpoint allows JavaScript execution when probed with a marker payload. The browser oracle (headless Chromium) is the sole authority — model confidence is never used for labeling.

**Is the dataset self-contained?**
Yes. The test application is a single Python file with no external dependencies beyond the standard library. All 225 endpoints are deterministic and stateless (except the 4 stored XSS cases which use in-memory state).

---

## Collection Process

**How was the data collected?**
Each case was hand-crafted by security researchers to test a specific XSS attack vector or defense mechanism. Cases are organized in vulnerable/safe pairs: for each vulnerable endpoint, there is typically a corresponding hardened version using proper escaping or sanitization.

**What mechanisms were used?**
No automated collection. Each endpoint's render function is a pure Python lambda that produces HTML given user input. Vulnerable endpoints pass input unsanitized; safe endpoints apply context-appropriate escaping.

**Who was involved in the collection?**
The project contributors, drawing on:
- OWASP XSS Filter Evasion Cheat Sheet
- PortSwigger Web Security Academy XSS labs
- Published mXSS and DOM clobbering research
- CSP bypass taxonomy from public security research
- Original near-miss sanitizer adversarial cases (novel to this benchmark)

**Over what timeframe?**
Development from 2024–2026, with the v2 spec frozen and SHA-256 hashed for reproducibility.

---

## Preprocessing / Cleaning / Labeling

**Was any preprocessing applied?**
No. Cases are hand-written with known ground truth by construction. The `freeze()` function exports the deterministic spec with a SHA-256 integrity hash. No automated labeling, no crowd-sourcing, no noise.

---

## Uses

**What tasks is the dataset intended for?**
- Benchmarking XSS detection tools (SAST, DAST, ML-based scanners)
- Evaluating false-positive rates on hardened code
- Measuring near-miss sanitizer entity leakage (unique to LLM-based tools)
- Comparing detection across injection contexts and attack categories
- Ablation studies on XSS detection components
- External validation via the included Live XSS Lab (10 independent scenarios)

**What tasks should it NOT be used for?**
- As a training set for ML models (too small, and would create benchmark contamination)
- As a production security scanner
- Scanning third-party systems (all cases run against localhost only)

**How should results be reported?**
Use the scoring API (`POST /submit`) or the livebench runner for standardized metrics. Report: precision, recall, F1, FPR, and per-category breakdowns. Include bootstrap confidence intervals for statistical rigor.

---

## External Validation

In addition to the internal 225-case benchmark, the system was validated against a **live, independent XSS vulnerability lab** with 10 distinct scenarios covering reflected XSS, DOM XSS, JS string injection, script tag filter bypass, and mutation XSS (mXSS).

**Result: 10/10 scenarios detected as `CONFIRMED`** — every finding was execution-verified by the headless Chromium browser oracle.

| Scenario | Type | Detection Context | Status |
|----------|------|-------------------|--------|
| 1. Basic reflected | Reflected | html_attr | CONFIRMED |
| 2. HTML body reflection | Reflected | html_text | CONFIRMED |
| 3. DOM innerHTML sink | DOM | dom_html | CONFIRMED |
| 4. Attribute injection | Reflected | html_attr | CONFIRMED |
| 5. JS string (multi-context) | Reflected | js_string | CONFIRMED |
| 6. Unquoted attribute | Reflected | html_attr | CONFIRMED |
| 7. `<script>` filter bypass | Reflected | html_attr | CONFIRMED |
| 8. Event handler injection | Reflected | html_attr | CONFIRMED |
| 9. Encoded reflection bypass | Reflected | html_attr | CONFIRMED |
| 10. Mutation XSS (mXSS) | mXSS | js_string | CONFIRMED |

This lab is separate from the benchmark dataset and was not used during development of the detection pipeline. It tests the system's ability to handle real-world XSS patterns including:
- Multi-context detection (marker reflected in both HTML attributes and JS strings)
- Handler-free payloads (`javascript:` URI bypasses for regex-based sanitizers)
- Case-sensitive filter bypass (`</SCRIPT>` closing a browser-parsed script context)
- Raw HTML form extraction fallback for malformed pages

---

## Baseline Comparison

External scanner and ablation baselines measured on the same 225 cases:

| Approach | Precision | Recall | FPR | Note |
|----------|-----------|--------|-----|------|
| **xss-specialist (full pipeline)** | **1.000** | **1.000** | **0.000** | Browser-oracle verified |
| Reflection-only scanner | 0.62 | 0.95 | 0.97 | Flags anything that echoes input |
| Encoding-aware scanner | 0.87 | 0.41 | 0.11 | Checks if `<>"'` survive encoding |
| Nuclei (signature-based) | N/A | 0.000 | 0.000 | Template matching; not designed for custom endpoints |

The browser oracle is the decisive quality layer: without it, the best configuration still has 11% false positives. With it, all 68 safe cases are correctly dismissed.

---

## Distribution

**How is the dataset distributed?**
- Source code: Apache-2.0 licensed repository
- Docker image: `docker compose up testapp scorer` serves the test app and scoring API
- Frozen spec: `benchmarks/live_v2/spec.json` with SHA-256 hash

**Is there a license?**
Apache License 2.0.

---

## Maintenance

**Who maintains the dataset?**
The xss-specialist project contributors.

**How is versioning handled?**
The benchmark spec is frozen with a SHA-256 hash. Any change to the case set produces a new hash, making it impossible to silently modify the benchmark. The spec version is `XSS-LiveBench-v2`.

**Will the dataset be updated?**
New categories or cases will produce a new version (`v3`, etc.) with a new hash. The v2 spec remains frozen for reproducibility of published results.

---

## Ethical Considerations

**Does the dataset contain offensive content?**
The dataset contains XSS payloads (JavaScript injection strings) that are inherently adversarial. These payloads are standard security testing artifacts used in every penetration testing engagement.

**Could the dataset be misused?**
The payloads and techniques represented are well-known and publicly documented (OWASP, PortSwigger, HackTricks). The benchmark itself runs entirely against a localhost test application and cannot be pointed at external targets without deliberate modification.

**Authorization requirements:**
All paths to active testing in the broader xss-specialist project are gated behind explicit scope and authorization checks. The benchmark itself requires no authorization as it tests only the local test application.

---

## Known Limitations

| Limitation | Impact |
|-----------|--------|
| No blind/out-of-band XSS | Cannot evaluate tools that detect payloads firing in different sessions |
| No real framework rendering | Vue/React/Angular cases simulate with innerHTML, not actual framework compilation |
| No WAF/CDN layer | Does not test evasion against Cloudflare, ModSecurity, AWS WAF |
| No authentication flows | No login, session tokens, CSRF interaction, OAuth callback injection |
| No REST/GraphQL API XSS | No JSON response injection or GraphQL query reflection |
| No file upload XSS | No PDF/SVG upload triggering execution on render |
| Chromium only | mXSS and namespace confusion cases may have different ground truth on Firefox/Safari |
| 225 cases | Confidence intervals on per-category metrics can be wide for small categories |
| Simulated WebSocket | WebSocket cases use hash delivery, not actual WebSocket frames |
| Localhost only | Does not measure network-level timing or latency effects |
