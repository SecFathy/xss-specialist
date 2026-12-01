# Live XSS Assessment — http://127.0.0.1:8888/

For authorized security testing only. Oracle is authoritative for CONFIRMED; model confidence never upgrades a finding.

## Target summary

- **target:** http://127.0.0.1:8888/
- **routes discovered:** 27
- **js routes discovered:** 28
- **inputs discovered:** 434
- **candidates tested:** 254
- **confirmed:** 17
- **likely:** 6
- **inconclusive:** 1
- **not vulnerable:** 230
- **requests made:** 600
- **out of scope blocked:** 9
- **coverage limitations:** Synthetic/authorized scope only; POST bodies and headers probed only when enabled; execution requiring user interaction (hover/click) may yield LIKELY not CONFIRMED.

## Findings (CONFIRMED / LIKELY)

### F-002 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/1
- **Method / Parameter:** GET / `name`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/1?name=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz38e8c7e1%27%5D%3D1%22%3E` (marker `xz38e8c7e1`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-003 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/2
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/2?q=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz69cfb0ad%27%5D%3D1%22%3E` (marker `xz69cfb0ad`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-006 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/5
- **Method / Parameter:** GET / `msg`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/5?msg=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz9b61f8f6%27%5D%3D1%22%3E` (marker `xz9b61f8f6`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-007 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/6
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/6?q=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xzd7af46fe%27%5D%3D1%22%3E` (marker `xzd7af46fe`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-008 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/8
- **Method / Parameter:** POST / `author`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/8` (marker `xz3e17fa58`, note: html_text img-onerror)
- **Evidence refs:** —

### F-009 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/8
- **Method / Parameter:** POST / `comment`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/8` (marker `xzf3935846`, note: html_text img-onerror)
- **Evidence refs:** —

### F-010 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/9
- **Method / Parameter:** POST / `uid`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/9` (marker `xzc745e431`, note: html_text img-onerror)
- **Evidence refs:** —

### F-011 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/9
- **Method / Parameter:** POST / `name`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/9` (marker `xz08dea2f8`, note: html_text img-onerror)
- **Evidence refs:** —

### F-012 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/9
- **Method / Parameter:** POST / `bio`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/9` (marker `xz208935ba`, note: html_text img-onerror)
- **Evidence refs:** —

### F-013 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/9
- **Method / Parameter:** POST / `website`
- **Execution context:** html_attr
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/9` (marker `xzd16dbb70`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-016 — CONFIRMED (dom)
- **URL:** http://127.0.0.1:8888/scenario/13
- **Method / Parameter:** GET / `lang`
- **Execution context:** dom_html
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/13?lang=%3Cspan%3Exz62ae8ac9%3C%2Fspan%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz62ae8ac9%27%5D%3D1%22%3E` (marker `xz62ae8ac9`, note: html_text img-onerror)
- **Evidence refs:** —

### F-019 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/19
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/19?q=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xze6e725e3%27%5D%3D1%22%3E` (marker `xze6e725e3`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-022 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/21
- **Method / Parameter:** POST / `svg`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/21` (marker `xz7fca4e58`, note: html_text img-onerror)
- **Evidence refs:** —

### F-023 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/api/user
- **Method / Parameter:** GET / `name`
- **Execution context:** html_text
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/api/user?name=%3Cspan%3Exz68a45d10%3C%2Fspan%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz68a45d10%27%5D%3D1%22%3E` (marker `xz68a45d10`, note: html_text img-onerror)
- **Evidence refs:** —

### F-024 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/23
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/23?q=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz0fb2ebcb%27%5D%3D1%22%3E` (marker `xz0fb2ebcb`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-025 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/24
- **Method / Parameter:** POST / `content`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/24` (marker `xz8340c58e`, note: html_text img-onerror)
- **Evidence refs:** —

### F-040 — CONFIRMED (dom)
- **URL:** http://127.0.0.1:8888/scenario/12
- **Method / Parameter:** GET / `#`
- **Execution context:** dom_html
- **Source → Sink:** URL fragment (DOM) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/12#<span>xz4b215898</span><img src=x onerror="window.__X['xz4b215898']=1">` (marker `xz4b215898`, note: html_text img-onerror)
- **Evidence refs:** —

### F-001 — LIKELY (reflected)
- **URL:** http://127.0.0.1:8888/api/jsonp?callback
- **Method / Parameter:** GET / `callback`
- **Execution context:** html_text
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** not-executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.60
- **Impact:** Untrusted input reaches a live context without verified-safe encoding.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/api/jsonp?callback=xz4d34730d` (marker `xz4d34730d`, note: harmless reflection marker)
- **Evidence refs:** —

### F-004 — LIKELY (reflected)
- **URL:** http://127.0.0.1:8888/scenario/3
- **Method / Parameter:** GET / `url`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** not-executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.60
- **Impact:** Untrusted input reaches a live context without verified-safe encoding.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/3?url=xz91fb9ec5` (marker `xz91fb9ec5`, note: harmless reflection marker)
- **Evidence refs:** —

### F-005 — LIKELY (reflected)
- **URL:** http://127.0.0.1:8888/scenario/4
- **Method / Parameter:** GET / `username`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** not-executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.60
- **Impact:** Untrusted input reaches a live context without verified-safe encoding.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/4?username=xz685f4d19` (marker `xz685f4d19`, note: harmless reflection marker)
- **Evidence refs:** —

### F-014 — LIKELY (reflected)
- **URL:** http://127.0.0.1:8888/scenario/10
- **Method / Parameter:** POST / `content`
- **Execution context:** html_text
- **Source → Sink:** POST form field → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** not-executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.60
- **Impact:** Untrusted input reaches a live context without verified-safe encoding.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/10` (marker `xz49e14b1f`, note: harmless reflection marker)
- **Evidence refs:** —

### F-017 — LIKELY (reflected)
- **URL:** http://127.0.0.1:8888/scenario/17
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** not-executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.60
- **Impact:** Untrusted input reaches a live context without verified-safe encoding.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/17?q=xz580a001f` (marker `xz580a001f`, note: harmless reflection marker)
- **Evidence refs:** —

### F-018 — LIKELY (reflected)
- **URL:** http://127.0.0.1:8888/scenario/18
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET parameter → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** not-executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.60
- **Impact:** Untrusted input reaches a live context without verified-safe encoding.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/18?q=xz86bf4520` (marker `xz86bf4520`, note: harmless reflection marker)
- **Evidence refs:** —

## All candidate outcomes

| finding | status | url | param | context | browser |
|---|---|---|---|---|---|
| F-002 | CONFIRMED | http://127.0.0.1:8888/scenario/1 | `name` | html_attr | executed |
| F-003 | CONFIRMED | http://127.0.0.1:8888/scenario/2 | `q` | html_attr | executed |
| F-006 | CONFIRMED | http://127.0.0.1:8888/scenario/5 | `msg` | html_attr | executed |
| F-007 | CONFIRMED | http://127.0.0.1:8888/scenario/6 | `q` | html_attr | executed |
| F-008 | CONFIRMED | http://127.0.0.1:8888/scenario/8 | `author` | html_text | executed |
| F-009 | CONFIRMED | http://127.0.0.1:8888/scenario/8 | `comment` | html_text | executed |
| F-010 | CONFIRMED | http://127.0.0.1:8888/scenario/9 | `uid` | html_text | executed |
| F-011 | CONFIRMED | http://127.0.0.1:8888/scenario/9 | `name` | html_text | executed |
| F-012 | CONFIRMED | http://127.0.0.1:8888/scenario/9 | `bio` | html_text | executed |
| F-013 | CONFIRMED | http://127.0.0.1:8888/scenario/9 | `website` | html_attr | executed |
| F-016 | CONFIRMED | http://127.0.0.1:8888/scenario/13 | `lang` | dom_html | executed |
| F-019 | CONFIRMED | http://127.0.0.1:8888/scenario/19 | `q` | html_attr | executed |
| F-022 | CONFIRMED | http://127.0.0.1:8888/scenario/21 | `svg` | html_text | executed |
| F-023 | CONFIRMED | http://127.0.0.1:8888/api/user | `name` | html_text | executed |
| F-024 | CONFIRMED | http://127.0.0.1:8888/scenario/23 | `q` | html_attr | executed |
| F-025 | CONFIRMED | http://127.0.0.1:8888/scenario/24 | `content` | html_text | executed |
| F-040 | CONFIRMED | http://127.0.0.1:8888/scenario/12 | `#` | dom_html | executed |
| F-001 | LIKELY | http://127.0.0.1:8888/api/jsonp?callback | `callback` | html_text | not-executed |
| F-004 | LIKELY | http://127.0.0.1:8888/scenario/3 | `url` | html_attr | not-executed |
| F-005 | LIKELY | http://127.0.0.1:8888/scenario/4 | `username` | html_attr | not-executed |
| F-014 | LIKELY | http://127.0.0.1:8888/scenario/10 | `content` | html_text | not-executed |
| F-017 | LIKELY | http://127.0.0.1:8888/scenario/17 | `q` | html_attr | not-executed |
| F-018 | LIKELY | http://127.0.0.1:8888/scenario/18 | `q` | html_attr | not-executed |
| F-253 | INCONCLUSIVE | http://127.0.0.1:8888/scenario/11 | `msg` | unknown | blocked |
| F-000 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `tab` | unknown | not-executed |
| F-015 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `file` | unknown | not-executed |
| F-020 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `pin` | unknown | not-executed |
| F-021 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `btn` | unknown | not-executed |
| F-026 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `pin` | unknown | not-executed |
| F-027 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `btn` | unknown | not-executed |
| F-028 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `#` | unknown | not-executed |
| F-029 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `#` | unknown | not-executed |
| F-030 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `#` | unknown | not-executed |
| F-031 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `#` | unknown | not-executed |
| F-032 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `#` | unknown | not-executed |
| F-033 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `#` | unknown | not-executed |
| F-034 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `#` | unknown | not-executed |
| F-035 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `#` | unknown | not-executed |
| F-036 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `#` | unknown | not-executed |
| F-037 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `#` | unknown | not-executed |
| F-038 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `#` | unknown | not-executed |
| F-039 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `#` | unknown | not-executed |
| F-041 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `#` | unknown | not-executed |
| F-042 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `#` | unknown | not-executed |
| F-043 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `#` | unknown | not-executed |
| F-044 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `#` | unknown | not-executed |
| F-045 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `#` | unknown | not-executed |
| F-046 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `#` | unknown | not-executed |
| F-047 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `#` | unknown | not-executed |
| F-048 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `#` | unknown | not-executed |
| F-049 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/21 | `#` | unknown | not-executed |
| F-050 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/22 | `#` | unknown | not-executed |
| F-051 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/23 | `#` | unknown | not-executed |
| F-052 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/24 | `#` | unknown | not-executed |
| F-053 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `#` | unknown | not-executed |
| F-054 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `#` | unknown | not-executed |
| F-055 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `author` | unknown | not-executed |
| F-056 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `author` | unknown | not-executed |
| F-057 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `author` | unknown | not-executed |
| F-058 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `author` | unknown | not-executed |
| F-059 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `author` | unknown | not-executed |
| F-060 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `author` | unknown | not-executed |
| F-061 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `author` | unknown | not-executed |
| F-062 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `author` | unknown | not-executed |
| F-063 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `author` | unknown | not-executed |
| F-064 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `author` | unknown | not-executed |
| F-065 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `author` | unknown | not-executed |
| F-066 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `author` | unknown | not-executed |
| F-067 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/12 | `author` | unknown | not-executed |
| F-068 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `author` | unknown | not-executed |
| F-069 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `author` | unknown | not-executed |
| F-070 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `author` | unknown | not-executed |
| F-071 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `author` | unknown | not-executed |
| F-072 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `author` | unknown | not-executed |
| F-073 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `author` | unknown | not-executed |
| F-074 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `author` | unknown | not-executed |
| F-075 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `author` | unknown | not-executed |
| F-076 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/21 | `author` | unknown | not-executed |
| F-077 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/22 | `author` | unknown | not-executed |
| F-078 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/23 | `author` | unknown | not-executed |
| F-079 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/24 | `author` | unknown | not-executed |
| F-080 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `author` | unknown | not-executed |
| F-081 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `author` | unknown | not-executed |
| F-082 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `bio` | unknown | not-executed |
| F-083 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `bio` | unknown | not-executed |
| F-084 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `bio` | unknown | not-executed |
| F-085 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `bio` | unknown | not-executed |
| F-086 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `bio` | unknown | not-executed |
| F-087 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `bio` | unknown | not-executed |
| F-088 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `bio` | unknown | not-executed |
| F-089 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `bio` | unknown | not-executed |
| F-090 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `bio` | unknown | not-executed |
| F-091 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `bio` | unknown | not-executed |
| F-092 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `bio` | unknown | not-executed |
| F-093 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `bio` | unknown | not-executed |
| F-094 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/12 | `bio` | unknown | not-executed |
| F-095 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `bio` | unknown | not-executed |
| F-096 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `bio` | unknown | not-executed |
| F-097 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `bio` | unknown | not-executed |
| F-098 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `bio` | unknown | not-executed |
| F-099 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `bio` | unknown | not-executed |
| F-100 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `bio` | unknown | not-executed |
| F-101 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `bio` | unknown | not-executed |
| F-102 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `bio` | unknown | not-executed |
| F-103 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/21 | `bio` | unknown | not-executed |
| F-104 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/22 | `bio` | unknown | not-executed |
| F-105 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/23 | `bio` | unknown | not-executed |
| F-106 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/24 | `bio` | unknown | not-executed |
| F-107 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `bio` | unknown | not-executed |
| F-108 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `bio` | unknown | not-executed |
| F-109 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `code` | unknown | not-executed |
| F-110 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `code` | unknown | not-executed |
| F-111 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `code` | unknown | not-executed |
| F-112 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `code` | unknown | not-executed |
| F-113 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `code` | unknown | not-executed |
| F-114 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `code` | unknown | not-executed |
| F-115 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `code` | unknown | not-executed |
| F-116 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `code` | unknown | not-executed |
| F-117 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `code` | unknown | not-executed |
| F-118 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `code` | unknown | not-executed |
| F-119 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `code` | unknown | not-executed |
| F-120 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `code` | unknown | not-executed |
| F-121 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/12 | `code` | unknown | not-executed |
| F-122 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `code` | unknown | not-executed |
| F-123 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `code` | unknown | not-executed |
| F-124 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `code` | unknown | not-executed |
| F-125 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `code` | unknown | not-executed |
| F-126 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `code` | unknown | not-executed |
| F-127 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `code` | unknown | not-executed |
| F-128 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `code` | unknown | not-executed |
| F-129 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `code` | unknown | not-executed |
| F-130 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/21 | `code` | unknown | not-executed |
| F-131 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/22 | `code` | unknown | not-executed |
| F-132 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/23 | `code` | unknown | not-executed |
| F-133 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/24 | `code` | unknown | not-executed |
| F-134 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `code` | unknown | not-executed |
| F-135 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `code` | unknown | not-executed |
| F-136 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `comment` | unknown | not-executed |
| F-137 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `comment` | unknown | not-executed |
| F-138 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `comment` | unknown | not-executed |
| F-139 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `comment` | unknown | not-executed |
| F-140 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `comment` | unknown | not-executed |
| F-141 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `comment` | unknown | not-executed |
| F-142 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `comment` | unknown | not-executed |
| F-143 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `comment` | unknown | not-executed |
| F-144 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `comment` | unknown | not-executed |
| F-145 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `comment` | unknown | not-executed |
| F-146 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `comment` | unknown | not-executed |
| F-147 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `comment` | unknown | not-executed |
| F-148 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/12 | `comment` | unknown | not-executed |
| F-149 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `comment` | unknown | not-executed |
| F-150 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `comment` | unknown | not-executed |
| F-151 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `comment` | unknown | not-executed |
| F-152 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `comment` | unknown | not-executed |
| F-153 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `comment` | unknown | not-executed |
| F-154 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `comment` | unknown | not-executed |
| F-155 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `comment` | unknown | not-executed |
| F-156 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `comment` | unknown | not-executed |
| F-157 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/21 | `comment` | unknown | not-executed |
| F-158 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/22 | `comment` | unknown | not-executed |
| F-159 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/23 | `comment` | unknown | not-executed |
| F-160 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/24 | `comment` | unknown | not-executed |
| F-161 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `comment` | unknown | not-executed |
| F-162 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `comment` | unknown | not-executed |
| F-163 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `content` | unknown | not-executed |
| F-164 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `content` | unknown | not-executed |
| F-165 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `content` | unknown | not-executed |
| F-166 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `content` | unknown | not-executed |
| F-167 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `content` | unknown | not-executed |
| F-168 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `content` | unknown | not-executed |
| F-169 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `content` | unknown | not-executed |
| F-170 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `content` | unknown | not-executed |
| F-171 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `content` | unknown | not-executed |
| F-172 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `content` | unknown | not-executed |
| F-173 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `content` | unknown | not-executed |
| F-174 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `content` | unknown | not-executed |
| F-175 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/12 | `content` | unknown | not-executed |
| F-176 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `content` | unknown | not-executed |
| F-177 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `content` | unknown | not-executed |
| F-178 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `content` | unknown | not-executed |
| F-179 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `content` | unknown | not-executed |
| F-180 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `content` | unknown | not-executed |
| F-181 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `content` | unknown | not-executed |
| F-182 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `content` | unknown | not-executed |
| F-183 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `content` | unknown | not-executed |
| F-184 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/21 | `content` | unknown | not-executed |
| F-185 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/22 | `content` | unknown | not-executed |
| F-186 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/23 | `content` | unknown | not-executed |
| F-187 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/24 | `content` | unknown | not-executed |
| F-188 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `content` | unknown | not-executed |
| F-189 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `content` | unknown | not-executed |
| F-190 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `file` | unknown | not-executed |
| F-191 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `file` | unknown | not-executed |
| F-192 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `file` | unknown | not-executed |
| F-193 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `file` | unknown | not-executed |
| F-194 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `file` | unknown | not-executed |
| F-195 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `file` | unknown | not-executed |
| F-196 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `file` | unknown | not-executed |
| F-197 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `file` | unknown | not-executed |
| F-198 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `file` | unknown | not-executed |
| F-199 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `file` | unknown | not-executed |
| F-200 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `file` | unknown | not-executed |
| F-201 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `file` | unknown | not-executed |
| F-202 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/12 | `file` | unknown | not-executed |
| F-203 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `file` | unknown | not-executed |
| F-204 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `file` | unknown | not-executed |
| F-205 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `file` | unknown | not-executed |
| F-206 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `file` | unknown | not-executed |
| F-207 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `file` | unknown | not-executed |
| F-208 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `file` | unknown | not-executed |
| F-209 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `file` | unknown | not-executed |
| F-210 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `file` | unknown | not-executed |
| F-211 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/21 | `file` | unknown | not-executed |
| F-212 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/22 | `file` | unknown | not-executed |
| F-213 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/23 | `file` | unknown | not-executed |
| F-214 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/24 | `file` | unknown | not-executed |
| F-215 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `file` | unknown | not-executed |
| F-216 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `file` | unknown | not-executed |
| F-217 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `lang` | unknown | not-executed |
| F-218 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `lang` | unknown | not-executed |
| F-219 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `lang` | unknown | not-executed |
| F-220 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `lang` | unknown | not-executed |
| F-221 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `lang` | unknown | not-executed |
| F-222 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `lang` | unknown | not-executed |
| F-223 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `lang` | unknown | not-executed |
| F-224 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `lang` | unknown | not-executed |
| F-225 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `lang` | unknown | not-executed |
| F-226 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `lang` | unknown | not-executed |
| F-227 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `lang` | unknown | not-executed |
| F-228 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `lang` | unknown | not-executed |
| F-229 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/12 | `lang` | unknown | not-executed |
| F-230 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `lang` | unknown | not-executed |
| F-231 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `lang` | unknown | not-executed |
| F-232 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `lang` | unknown | not-executed |
| F-233 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `lang` | unknown | not-executed |
| F-234 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `lang` | unknown | not-executed |
| F-235 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `lang` | unknown | not-executed |
| F-236 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `lang` | unknown | not-executed |
| F-237 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/21 | `lang` | unknown | not-executed |
| F-238 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/22 | `lang` | unknown | not-executed |
| F-239 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/23 | `lang` | unknown | not-executed |
| F-240 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/24 | `lang` | unknown | not-executed |
| F-241 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `lang` | unknown | not-executed |
| F-242 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `lang` | unknown | not-executed |
| F-243 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `msg` | unknown | not-executed |
| F-244 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `msg` | unknown | not-executed |
| F-245 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `msg` | unknown | not-executed |
| F-246 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `msg` | unknown | not-executed |
| F-247 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `msg` | unknown | not-executed |
| F-248 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `msg` | unknown | not-executed |
| F-249 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `msg` | unknown | not-executed |
| F-250 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `msg` | unknown | not-executed |
| F-251 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `msg` | unknown | not-executed |
| F-252 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `msg` | unknown | not-executed |
