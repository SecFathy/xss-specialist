# Live XSS Assessment — http://127.0.0.1:8888/

For authorized security testing only. Oracle is authoritative for CONFIRMED; model confidence never upgrades a finding.

## Target summary

- **target:** http://127.0.0.1:8888/
- **routes discovered:** 27
- **js routes discovered:** 28
- **inputs discovered:** 338
- **candidates tested:** 125
- **confirmed:** 9
- **likely:** 4
- **inconclusive:** 0
- **not vulnerable:** 112
- **requests made:** 300
- **out of scope blocked:** 0
- **coverage limitations:** Synthetic/authorized scope only; POST bodies and headers probed only when enabled; execution requiring user interaction (hover/click) may yield LIKELY not CONFIRMED.

## Findings (CONFIRMED / LIKELY)

### F-012 — CONFIRMED (dom)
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
- **Reproduction:** `http://127.0.0.1:8888/scenario/12#<span>xz18b02f70</span><img src=x onerror="window.__X['xz18b02f70']=1">` (marker `xz18b02f70`, note: html_text img-onerror)
- **Evidence refs:** —

### F-032 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/1
- **Method / Parameter:** GET / `name`
- **Execution context:** html_attr
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/1?name=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz9ddf5d12%27%5D%3D1%22%3E` (marker `xz9ddf5d12`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-033 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/2
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/2?q=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xzdcad83f1%27%5D%3D1%22%3E` (marker `xzdcad83f1`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-036 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/5
- **Method / Parameter:** GET / `msg`
- **Execution context:** html_attr
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/5?msg=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz0938706c%27%5D%3D1%22%3E` (marker `xz0938706c`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-037 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/6
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/6?q=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xzddfa2730%27%5D%3D1%22%3E` (marker `xzddfa2730`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-046 — CONFIRMED (dom)
- **URL:** http://127.0.0.1:8888/scenario/13
- **Method / Parameter:** GET / `lang`
- **Execution context:** dom_html
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/13?lang=%3Cspan%3Exz5a393c61%3C%2Fspan%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xz5a393c61%27%5D%3D1%22%3E` (marker `xz5a393c61`, note: html_text img-onerror)
- **Evidence refs:** —

### F-049 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/19
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/19?q=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xzc15dc373%27%5D%3D1%22%3E` (marker `xzc15dc373`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-053 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/api/user
- **Method / Parameter:** GET / `name`
- **Execution context:** html_text
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/api/user?name=%3Cspan%3Exza5e6365a%3C%2Fspan%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xza5e6365a%27%5D%3D1%22%3E` (marker `xza5e6365a`, note: html_text img-onerror)
- **Evidence refs:** —

### F-054 — CONFIRMED (reflected)
- **URL:** http://127.0.0.1:8888/scenario/23
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.99
- **Impact:** Executable script in the page origin: session/DOM access, action-on-behalf.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/23?q=%22%3E%3Cimg%20src%3Dx%20onerror%3D%22window.__X%5B%27xze6a4c1f7%27%5D%3D1%22%3E` (marker `xze6a4c1f7`, note: quoted(dq) attr breakout)
- **Evidence refs:** —

### F-028 — LIKELY (reflected)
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
- **Reproduction:** `http://127.0.0.1:8888/api/jsonp?callback=xz6c2aba97` (marker `xz6c2aba97`, note: harmless reflection marker)
- **Evidence refs:** —

### F-034 — LIKELY (reflected)
- **URL:** http://127.0.0.1:8888/scenario/3
- **Method / Parameter:** GET / `url`
- **Execution context:** html_attr
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** not-executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.60
- **Impact:** Untrusted input reaches a live context without verified-safe encoding.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/3?url=xz19ec94b3` (marker `xz19ec94b3`, note: harmless reflection marker)
- **Evidence refs:** —

### F-035 — LIKELY (reflected)
- **URL:** http://127.0.0.1:8888/scenario/4
- **Method / Parameter:** GET / `username`
- **Execution context:** html_attr
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** not-executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.60
- **Impact:** Untrusted input reaches a live context without verified-safe encoding.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/4?username=xz2ac9f100` (marker `xz2ac9f100`, note: harmless reflection marker)
- **Evidence refs:** —

### F-047 — LIKELY (reflected)
- **URL:** http://127.0.0.1:8888/scenario/17
- **Method / Parameter:** GET / `q`
- **Execution context:** html_attr
- **Source → Sink:** GET form field (text) → —
- **Existing sanitizer:** none observed
- **Sanitizer identity verification:** none observed
- **Browser verification:** not-executed (oracle-authoritative for CONFIRMED)
- **Confidence:** 0.60
- **Impact:** Untrusted input reaches a live context without verified-safe encoding.
- **Remediation:** Contextual output encoding at the sink; use a verified-safe sanitizer (exact known API) or a safe DOM API (textContent).
- **Reproduction:** `http://127.0.0.1:8888/scenario/17?q=xz78fe2d55` (marker `xz78fe2d55`, note: harmless reflection marker)
- **Evidence refs:** —

## All candidate outcomes

| finding | status | url | param | context | browser |
|---|---|---|---|---|---|
| F-012 | CONFIRMED | http://127.0.0.1:8888/scenario/12 | `#` | dom_html | executed |
| F-032 | CONFIRMED | http://127.0.0.1:8888/scenario/1 | `name` | html_attr | executed |
| F-033 | CONFIRMED | http://127.0.0.1:8888/scenario/2 | `q` | html_attr | executed |
| F-036 | CONFIRMED | http://127.0.0.1:8888/scenario/5 | `msg` | html_attr | executed |
| F-037 | CONFIRMED | http://127.0.0.1:8888/scenario/6 | `q` | html_attr | executed |
| F-046 | CONFIRMED | http://127.0.0.1:8888/scenario/13 | `lang` | dom_html | executed |
| F-049 | CONFIRMED | http://127.0.0.1:8888/scenario/19 | `q` | html_attr | executed |
| F-053 | CONFIRMED | http://127.0.0.1:8888/api/user | `name` | html_text | executed |
| F-054 | CONFIRMED | http://127.0.0.1:8888/scenario/23 | `q` | html_attr | executed |
| F-028 | LIKELY | http://127.0.0.1:8888/api/jsonp?callback | `callback` | html_text | not-executed |
| F-034 | LIKELY | http://127.0.0.1:8888/scenario/3 | `url` | html_attr | not-executed |
| F-035 | LIKELY | http://127.0.0.1:8888/scenario/4 | `username` | html_attr | not-executed |
| F-047 | LIKELY | http://127.0.0.1:8888/scenario/17 | `q` | html_attr | not-executed |
| F-000 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `#` | unknown | not-executed |
| F-001 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `#` | unknown | not-executed |
| F-002 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `#` | unknown | not-executed |
| F-003 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `#` | unknown | not-executed |
| F-004 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `#` | unknown | not-executed |
| F-005 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `#` | unknown | not-executed |
| F-006 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `#` | unknown | not-executed |
| F-007 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `#` | unknown | not-executed |
| F-008 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `#` | unknown | not-executed |
| F-009 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `#` | unknown | not-executed |
| F-010 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `#` | unknown | not-executed |
| F-011 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `#` | unknown | not-executed |
| F-013 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `#` | unknown | not-executed |
| F-014 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `#` | unknown | not-executed |
| F-015 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `#` | unknown | not-executed |
| F-016 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `#` | unknown | not-executed |
| F-017 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `#` | unknown | not-executed |
| F-018 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `#` | unknown | not-executed |
| F-019 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `#` | unknown | not-executed |
| F-020 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `#` | unknown | not-executed |
| F-021 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/21 | `#` | unknown | not-executed |
| F-022 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/22 | `#` | unknown | not-executed |
| F-023 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/23 | `#` | unknown | not-executed |
| F-024 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/24 | `#` | unknown | not-executed |
| F-025 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `#` | unknown | not-executed |
| F-026 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `tab` | unknown | not-executed |
| F-027 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15?tab=#home | `#` | unknown | not-executed |
| F-029 | NOT_VULNERABLE | http://127.0.0.1:8888/api/jsonp?callback | `#` | unknown | not-executed |
| F-030 | NOT_VULNERABLE | http://127.0.0.1:8888/api/user | `#` | unknown | not-executed |
| F-031 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8/clear | `#` | unknown | not-executed |
| F-038 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `author` | unknown | not-executed |
| F-039 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `comment` | unknown | not-executed |
| F-040 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `uid` | unknown | not-executed |
| F-041 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `name` | unknown | not-executed |
| F-042 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `bio` | unknown | not-executed |
| F-043 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `website` | unknown | not-executed |
| F-044 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `content` | unknown | not-executed |
| F-045 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `file` | unknown | not-executed |
| F-048 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `q` | html_attr | not-executed |
| F-050 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `pin` | unknown | not-executed |
| F-051 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/20 | `btn` | unknown | not-executed |
| F-052 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/21 | `svg` | unknown | not-executed |
| F-055 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/24 | `content` | unknown | not-executed |
| F-056 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `pin` | unknown | not-executed |
| F-057 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/25 | `btn` | unknown | not-executed |
| F-058 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `author` | unknown | not-executed |
| F-059 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `author` | unknown | not-executed |
| F-060 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `author` | unknown | not-executed |
| F-061 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `author` | unknown | not-executed |
| F-062 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `author` | unknown | not-executed |
| F-063 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `author` | unknown | not-executed |
| F-064 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `author` | unknown | not-executed |
| F-065 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `author` | unknown | not-executed |
| F-066 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `author` | unknown | not-executed |
| F-067 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `author` | unknown | not-executed |
| F-068 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `author` | unknown | not-executed |
| F-069 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `author` | unknown | not-executed |
| F-070 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/12 | `author` | unknown | not-executed |
| F-071 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `author` | unknown | not-executed |
| F-072 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `author` | unknown | not-executed |
| F-073 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `author` | unknown | not-executed |
| F-074 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `author` | unknown | not-executed |
| F-075 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `author` | unknown | not-executed |
| F-076 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `author` | unknown | not-executed |
| F-077 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `author` | unknown | not-executed |
| F-078 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `bio` | unknown | not-executed |
| F-079 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `bio` | unknown | not-executed |
| F-080 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `bio` | unknown | not-executed |
| F-081 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `bio` | unknown | not-executed |
| F-082 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `bio` | unknown | not-executed |
| F-083 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `bio` | unknown | not-executed |
| F-084 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `bio` | unknown | not-executed |
| F-085 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `bio` | unknown | not-executed |
| F-086 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `bio` | unknown | not-executed |
| F-087 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `bio` | unknown | not-executed |
| F-088 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `bio` | unknown | not-executed |
| F-089 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `bio` | unknown | not-executed |
| F-090 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/12 | `bio` | unknown | not-executed |
| F-091 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `bio` | unknown | not-executed |
| F-092 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `bio` | unknown | not-executed |
| F-093 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `bio` | unknown | not-executed |
| F-094 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `bio` | unknown | not-executed |
| F-095 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `bio` | unknown | not-executed |
| F-096 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `bio` | unknown | not-executed |
| F-097 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `bio` | unknown | not-executed |
| F-098 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `code` | unknown | not-executed |
| F-099 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `code` | unknown | not-executed |
| F-100 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `code` | unknown | not-executed |
| F-101 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `code` | unknown | not-executed |
| F-102 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `code` | unknown | not-executed |
| F-103 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `code` | unknown | not-executed |
| F-104 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `code` | unknown | not-executed |
| F-105 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/7 | `code` | unknown | not-executed |
| F-106 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/8 | `code` | unknown | not-executed |
| F-107 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/9 | `code` | unknown | not-executed |
| F-108 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/10 | `code` | unknown | not-executed |
| F-109 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/11 | `code` | unknown | not-executed |
| F-110 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/12 | `code` | unknown | not-executed |
| F-111 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/13 | `code` | unknown | not-executed |
| F-112 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/14 | `code` | unknown | not-executed |
| F-113 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/15 | `code` | unknown | not-executed |
| F-114 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/16 | `code` | unknown | not-executed |
| F-115 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/17 | `code` | unknown | not-executed |
| F-116 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/18 | `code` | unknown | not-executed |
| F-117 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/19 | `code` | unknown | not-executed |
| F-118 | NOT_VULNERABLE | http://127.0.0.1:8888/ | `comment` | unknown | not-executed |
| F-119 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/1 | `comment` | unknown | not-executed |
| F-120 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/2 | `comment` | unknown | not-executed |
| F-121 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/3 | `comment` | unknown | not-executed |
| F-122 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/4 | `comment` | unknown | not-executed |
| F-123 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/5 | `comment` | unknown | not-executed |
| F-124 | NOT_VULNERABLE | http://127.0.0.1:8888/scenario/6 | `comment` | unknown | not-executed |
