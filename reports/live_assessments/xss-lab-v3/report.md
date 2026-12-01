# Live XSS Assessment — http://127.0.0.1:8888

For authorized security testing only. Oracle is authoritative for CONFIRMED; model confidence never upgrades a finding.

## Target summary

- **target:** http://127.0.0.1:8888
- **routes discovered:** 12
- **js routes discovered:** 10
- **inputs discovered:** 93
- **candidates tested:** 93
- **confirmed:** 13
- **likely:** 0
- **inconclusive:** 0
- **not vulnerable:** 80
- **requests made:** 251
- **out of scope blocked:** 0
- **coverage limitations:** Synthetic/authorized scope only; POST bodies and headers probed only when enabled; execution requiring user interaction (hover/click) may yield LIKELY not CONFIRMED.

## Findings (CONFIRMED / LIKELY)

### F-000 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/1
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/1?q=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xzbc4ffa90%27%5D%3D1%22%3E` (marker `xzbc4ffa90`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-001 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/2
- **Method / Parameter:** POST / `name`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/2` (marker `xz2a044273`, note: html_text img-onerror)
- **Evidence refs:** —

### F-002 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/2
- **Method / Parameter:** POST / `message`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/2` (marker `xz4610022d`, note: html_text img-onerror)
- **Evidence refs:** —

### F-003 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/4
- **Method / Parameter:** GET / `color`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/4?color=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz7abe0e4b%27%5D%3D1%22%3E` (marker `xz7abe0e4b`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-004 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/5
- **Method / Parameter:** GET / `username`
- **Execution context:** js_string
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/5?username=xz798d6ca7%3C%2Fscript%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz798d6ca7%27%5D%3D1%22%3E` (marker `xz798d6ca7`, note: script close + img)
- **Evidence refs:** —

### F-005 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/6
- **Method / Parameter:** GET / `url`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/6?url=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz7fe057e6%27%5D%3D1%22%3E` (marker `xz7fe057e6`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-006 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/7
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/7?q=%3C%2FSCRIPT%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xzdbd62092%27%5D%3D1%22%3E` (marker `xzdbd62092`, note: evasion attr case-bypass script close)
- **Evidence refs:** —

### F-007 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/8
- **Method / Parameter:** POST / `name`
- **Execution context:** html_attr
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/8` (marker `xz0c60d81d`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-008 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/8
- **Method / Parameter:** POST / `bio`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/8` (marker `xz67b1a8ce`, note: html_text img-onerror)
- **Evidence refs:** —

### F-009 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/8
- **Method / Parameter:** POST / `website`
- **Execution context:** html_attr
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/8` (marker `xzff32b1db`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-010 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/9
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/9?q=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xzf902551c%27%5D%3D1%22%3E` (marker `xzf902551c`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-011 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/10
- **Method / Parameter:** GET / `q`
- **Execution context:** js_string
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/10?q=xzec6339f8%3C%2Fscript%3E%3Cimg%20src%3Dx%20onerror%3Dwindow.__X.xzec6339f8%3D1%3E` (marker `xzec6339f8`, note: script close + img(noquote))
- **Evidence refs:** —

### F-015 — CONFIRMED (dom)
- **URL:** http://127.0.0.1:8888/scenario/3
- **Method / Parameter:** GET / `#`
- **Execution context:** dom_html
- **Source → Sink:** URL fragment (DOM) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/3#%3Cspan%3Exzd3e2768e%3C%2Fspan%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xzd3e2768e%27%5D%3D1%22%3E` (marker `xzd3e2768e`, note: html_text img-onerror)
- **Evidence refs:** —

## All candidate outcomes

| finding | status | url | param | context | browser |
|---|---|---|---|---|---|
| F-000 | CONFIRMED | http://127.0.0.1:8888/scenario/1 | `q` | html_attr | executed |
| F-001 | CONFIRMED | http://127.0.0.1:8888/scenario/2 | `name` | html_text | executed |
| F-002 | CONFIRMED | http://127.0.0.1:8888/scenario/2 | `message` | html_text | executed |
| F-003 | CONFIRMED | http://127.0.0.1:8888/scenario/4 | `color` | html_attr | executed |
| F-004 | CONFIRMED | http://127.0.0.1:8888/scenario/5 | `username` | js_string | executed |
| F-005 | CONFIRMED | http://127.0.0.1:8888/scenario/6 | `url` | html_attr | executed |
| F-006 | CONFIRMED | http://127.0.0.1:8888/scenario/7 | `q` | html_attr | executed |
| F-007 | CONFIRMED | http://127.0.0.1:8888/scenario/8 | `name` | html_attr | executed |
| F-008 | CONFIRMED | http://127.0.0.1:8888/scenario/8 | `bio` | html_text | executed |
| F-009 | CONFIRMED | http://127.0.0.1:8888/scenario/8 | `website` | html_attr | executed |
| F-010 | CONFIRMED | http://127.0.0.1:8888/scenario/9 | `q` | html_attr | executed |
| F-011 | CONFIRMED | http://127.0.0.1:8888/scenario/10 | `q` | js_string | executed |
| F-015 | CONFIRMED | http://127.0.0.1:8888/scenario/3 | `#` | dom_html | executed |
| F-012 | NOT_VULNERABLE | http://127.0.0.1:8888 | `#` | unknown | not-executed |
| F-013 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `#` | unknown | not-executed |
| F-014 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `#` | unknown | not-executed |
| F-016 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `#` | unknown | not-executed |
| F-017 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `#` | unknown | not-executed |
| F-018 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `#` | unknown | not-executed |
| F-019 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `#` | unknown | not-executed |
| F-020 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `#` | unknown | not-executed |
| F-021 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `#` | unknown | not-executed |
| F-022 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `#` | unknown | not-executed |
| F-023 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `#` | unknown | not-executed |
| F-024 | NOT_VULNERABLE | http://127.0.0.1:8888 | `bio` | unknown | not-executed |
| F-025 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `bio` | unknown | not-executed |
| F-026 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `bio` | unknown | not-executed |
| F-027 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `bio` | unknown | not-executed |
| F-028 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `bio` | unknown | not-executed |
| F-029 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `bio` | unknown | not-executed |
| F-030 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `bio` | unknown | not-executed |
| F-031 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `bio` | unknown | not-executed |
| F-032 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `bio` | unknown | not-executed |
| F-033 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `bio` | unknown | not-executed |
| F-034 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `bio` | unknown | not-executed |
| F-035 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `bio` | unknown | not-executed |
| F-036 | NOT_VULNERABLE | http://127.0.0.1:8888 | `color` | unknown | not-executed |
| F-037 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `color` | unknown | not-executed |
| F-038 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `color` | unknown | not-executed |
| F-039 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `color` | unknown | not-executed |
| F-040 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `color` | unknown | not-executed |
| F-041 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `color` | unknown | not-executed |
| F-042 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `color` | unknown | not-executed |
| F-043 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `color` | unknown | not-executed |
| F-044 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `color` | unknown | not-executed |
| F-045 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `color` | unknown | not-executed |
| F-046 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `color` | unknown | not-executed |
| F-047 | NOT_VULNERABLE | http://127.0.0.1:8888 | `message` | unknown | not-executed |
| F-048 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `message` | unknown | not-executed |
| F-049 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `message` | unknown | not-executed |
| F-050 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `message` | unknown | not-executed |
| F-051 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `message` | unknown | not-executed |
| F-052 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `message` | unknown | not-executed |
| F-053 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `message` | unknown | not-executed |
| F-054 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `message` | unknown | not-executed |
| F-055 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `message` | unknown | not-executed |
| F-056 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `message` | unknown | not-executed |
| F-057 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `message` | unknown | not-executed |
| F-058 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `message` | unknown | not-executed |
| F-059 | NOT_VULNERABLE | http://127.0.0.1:8888 | `url` | unknown | not-executed |
| F-060 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `url` | unknown | not-executed |
| F-061 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `url` | unknown | not-executed |
| F-062 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `url` | unknown | not-executed |
| F-063 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `url` | unknown | not-executed |
| F-064 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `url` | unknown | not-executed |
| F-065 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `url` | unknown | not-executed |
| F-066 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `url` | unknown | not-executed |
| F-067 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `url` | unknown | not-executed |
| F-068 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `url` | unknown | not-executed |
| F-069 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `url` | unknown | not-executed |
| F-070 | NOT_VULNERABLE | http://127.0.0.1:8888 | `username` | unknown | not-executed |
| F-071 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `username` | unknown | not-executed |
| F-072 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `username` | unknown | not-executed |
| F-073 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `username` | unknown | not-executed |
| F-074 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `username` | unknown | not-executed |
| F-075 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `username` | unknown | not-executed |
| F-076 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `username` | unknown | not-executed |
| F-077 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `username` | unknown | not-executed |
| F-078 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `username` | unknown | not-executed |
| F-079 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `username` | unknown | not-executed |
| F-080 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `username` | unknown | not-executed |
| F-081 | NOT_VULNERABLE | http://127.0.0.1:8888 | `website` | unknown | not-executed |
| F-082 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `website` | unknown | not-executed |
| F-083 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `website` | unknown | not-executed |
| F-084 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `website` | unknown | not-executed |
| F-085 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `website` | unknown | not-executed |
| F-086 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `website` | unknown | not-executed |
| F-087 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `website` | unknown | not-executed |
| F-088 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `website` | unknown | not-executed |
| F-089 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `website` | unknown | not-executed |
| F-090 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `website` | unknown | not-executed |
| F-091 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `website` | unknown | not-executed |
| F-092 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `website` | unknown | not-executed |
