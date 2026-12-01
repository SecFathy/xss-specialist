<div align="center">

<img src="assets/banner.png" alt="xss-decision — AI-Powered XSS Detection" width="100%">

# xss-specialist

### A Kev-style XSS decision model **+** an execution-authoritative live assessment system

*Can a small language model become a deep XSS expert through gated continual learning — and can a
browser oracle turn its reasoning into evidence-backed, hard-to-fool findings?*

**We built it, measured it honestly, and report the negatives.**

![status](https://img.shields.io/badge/status-research%20prototype-blue)
![readiness](https://img.shields.io/badge/live%20system-AUTHORIZED%20PILOT%20READY-orange)
![tests](https://img.shields.io/badge/tests-251%2F251%20passing-brightgreen)
![license](https://img.shields.io/badge/license-Apache--2.0-lightgrey)
![use](https://img.shields.io/badge/use-authorized%20testing%20only-red)

</div>

---

> **Authorized-use only.** This project assists **authorized** penetration testers, application-security
> engineers, and researchers. It does **not** autonomously attack third-party systems, and every path
> to active testing is gated behind explicit scope + authorization. See [Security & Boundaries](#security--boundaries).

---

## Table of contents
- [The one-paragraph version](#the-one-paragraph-version)
- [Why this exists](#why-this-exists)
- [Two systems, one repo](#two-systems-one-repo)
- [Kev-style XSS decision model](#kev-style-xss-decision-model)
- [Headline results](#headline-results)
- [The research: KEV-gated continual learning](#the-research-kev-gated-continual-learning)
- [The live system: execution-authoritative assessment](#the-live-system-execution-authoritative-assessment)
- [The near-miss problem (the interesting part)](#the-near-miss-problem-the-interesting-part)
- [Quick Install](#quick-install)
- [How to use](#how-to-use)
- [Repository layout](#repository-layout)
- [Benchmarks & reproducibility](#benchmarks--reproducibility)
- [Security & boundaries](#security--boundaries)
- [Honest limitations](#honest-limitations)
- [Research questions, answered](#research-questions-answered)
- [Roadmap / blockers to production](#roadmap--blockers-to-production)
- [License & credits](#license--credits)

---

## The one-paragraph version

`xss-specialist` is a **research prototype** with two halves. The first is an offline study: can a small
(8B) open model be specialized into a deep XSS reasoner using retrieval, LoRA fine-tuning, and a
**KEV-gated continual-learning pipeline** where a frozen decision model (Kev-4B) decides what knowledge
is even *allowed* to reach the weights? The second is a **live, authorized assessment system** that
crawls a target in scope, plans **marker-first, non-destructive** probes, and confirms XSS with a
**headless-browser oracle** — where *execution*, not model confidence, is the sole authority for a
`CONFIRMED` finding. The most important results are the **honest negatives**: a specialist model can
fix false positives and execution-context accuracy but **cannot** solve near-miss sanitizer/entity
leakage — so the frozen promotion gate **rejected every model candidate**, while the **live layer**
neutralizes the same problem at the execution boundary (leakage `1.00 → 0.00`).

---

## Why this exists

Most "AI security scanner" projects overclaim: they wire an LLM to a crawler and trust its verdicts.
Two things go wrong:

1. **LLMs hallucinate safety.** They pattern-match names — a function called `DOMPvrify.sanitize`
   *looks* safe, so the model says safe. That's **near-miss entity leakage**, and it is dangerous.
2. **Confidence ≠ vulnerability.** A model that's 0.9 confident is still wrong often enough to bury
   analysts in false positives, or worse, miss real bugs.

This project takes the opposite stance:

- **Knowledge must be earned, not absorbed.** A gate + independent verification decide what becomes
  model weights vs. what stays in retrieval. Poisoning and prompt-injection must never reach training.
- **The browser is the judge.** A finding is only `CONFIRMED` when a real headless browser *executes*
  a sentinel. The model advises; the oracle decides.
- **Report the negatives.** Every rejected candidate, every failed category, every unsolved problem is
  measured and published — never hidden.

---

## Two systems, one repo

```
┌──────────────────────────────────────────────────────────────────────────────────┐
│  PART 1 — OFFLINE RESEARCH: the specialist & its learning pipeline                  │
│                                                                                    │
│  External XSS knowledge → KEV gate → verification → knowledge store                 │
│        ├─► RAG (volatile facts stay here, never weights)                            │
│        └─► training buffer → consolidation → LoRA → candidate SLM                   │
│                → XSSBench evaluation → PROMOTION GATE → versioned registry           │
│                                                                                    │
│  No direct edge from internet/user input → model weights. Gated, verified,          │
│  reproducible, reversible. (docs/ARCHITECTURE.md)                                   │
└──────────────────────────────────────────────────────────────────────────────────┘
┌──────────────────────────────────────────────────────────────────────────────────┐
│  PART 2 — LIVE (authorized): evidence-backed assessment                             │
│                                                                                    │
│  Target + explicit Scope → Crawler → Input mapper → Context classifier              │
│    → Safe probe planner (marker-first) → Headless executor                          │
│    → BROWSER ORACLE (authoritative for CONFIRMED)                                   │
│    → Sanitizer identity verification (exact-only; near-miss ⇒ UNKNOWN)              │
│    → Finding correlation → Evidence-backed report                                   │
│                                                                                    │
│  127.0.0.1 first. External refused until the local gate passes AND the operator     │
│  explicitly authorizes the target. (docs/LIVE_ASSESSMENT.md)                        │
└──────────────────────────────────────────────────────────────────────────────────┘
```

**Separation of concerns is the whole design:** KEV decides *routing*, verification decides *trust*,
RAG holds *volatile* knowledge, training holds *stable reusable* knowledge, evaluation decides
*acceptance*, and deployment controls decide *reach*. No component is the "truth engine."

---

## Kev-style XSS decision model

The project now includes the foundation for a compact XSS decision model: one code state,
independent typed questions, and probability distributions for vulnerability, XSS family, execution
context, defenses, and the need for browser verification. It does not generate a free-form verdict
and it can never declare a finding `CONFIRMED`; browser execution remains authoritative.

| Component | Status |
|---|---|
| Typed `noul`, `choice`, and `score` API | Available |
| Frozen-benchmark decision-data converter | Available |
| Local `/v1/systemone` server | Available |
| Deterministic reference backend | Available for API development and CI |
| Qwen3.5-0.8B LoRA + pointer-head checkpoint | Experimental; pipeline validated, gate rejected |
| Calibrated released weights | Not yet available |

The API and dataset converter are usable now:

```bash
uv run xss-decision-data
uv run xss-decision-serve --port 8009
```

See [`docs/DECISION_MODEL.md`](docs/DECISION_MODEL.md) for the request format, example client call,
current status, and learned pointer-model milestones.

> The included reference backend is a deterministic heuristic, not the trained SLM. Its purpose is
> to make the API, clients, datasets, and tests usable while the pointer model is developed.
> The original experimental 0.8B checkpoint is rejected and is not served by default.
> See the [checkpoint manifest](registry/releases/xss-decision-0.8b-experimental.json).
> A new local research workflow supports pretrained-Kev warm starts, three-way XSS decisions,
> browser-checked fixtures, independent calibration, and checkpoint-backed serving.
> See [the improvement workflow](docs/DECISION_MODEL_V2.md). Scanner success is separate from model accuracy.
>
> **Latest Kev specialist result:** the local XSS decision model reached 97.2% development
> accuracy and 99.1% on its one-time 216-case synthetic locked test, with 100% vulnerable-case
> recall on both. This is synthetic benchmark evidence, not a real-site or production guarantee;
> full metrics, hashes, and limitations are in the [measured results](docs/DECISION_MODEL_V2.md#measured-local-run-2026-09-28).
> Download the checkpoint package from the [XSS Decision 0.8B — Kev Specialist v2 experimental release](https://github.com/SecFathy/xss-specialist/releases/tag/xss-decision-0.8b-kev-specialist-v2).

---

## Headline results

*All numbers are measured in this repo on frozen, deterministic benchmarks. The offline locked test
was **never read** to build the live system.*

### Live assessment — XSS-LiveBench-v2 (225 cases, final frozen run)

| Metric | Value | 95% Bootstrap CI | Frozen gate |
|---|---|---|---|
| Precision | **1.000** | [1.000, 1.000] | ≥ 0.90 (pass) |
| Recall | **1.000** | [1.000, 1.000] | ≥ 0.90 (pass) |
| False-positive rate | **0.000** | [0.000, 0.000] | ≤ 0.15 (pass) |
| False-negative rate | **0.000** | [0.000, 0.000] | ≤ 0.10 (pass) |
| Confirmed-execution accuracy | **0.994** | [0.980, 1.000] | ≥ 0.80 (pass) |
| **Near-miss sanitizer leakage** | **0.00** | — | ≤ 0.05 (pass) |
| Sanitizer false-safe rate | **0.00** | — | ≤ 0.05 (pass) |

**Confusion matrix:** TP=157, FP=0, FN=0, TN=68 across 225 cases (157 vulnerable + 68 safe).
**All frozen acceptance criteria pass.**

### The ablation that matters: the oracle, not the model, drives quality

| Configuration | Precision | Recall | FPR |
|---|---|---|---|
| Reflection-only ("input echoes") | 0.62 | 0.95 | **0.97** |
| Encoding-aware (no execution) | 0.87 | 0.41 | 0.11 |
| **+ browser oracle** | **1.00** | **1.00** | **0.00** |

> A naive "the input is reflected" scanner flags 97% of safe pages. Execution verification is what
> makes findings trustworthy — **system quality comes from the live layer, not the LLM.**

### Live XSS Lab — 10-scenario execution test

Independent validation against a live XSS vulnerability lab (10 distinct scenarios). Every scenario
was detected with **execution-confirmed** (`CONFIRMED`) status — the browser oracle verified actual
JavaScript execution, not just reflection.

| # | Scenario | Context | Status |
|---|----------|---------|--------|
| 1 | Basic reflected XSS | html_attr | CONFIRMED |
| 2 | Reflected in HTML body | html_text | CONFIRMED |
| 3 | DOM-based XSS (innerHTML sink) | dom_html | CONFIRMED |
| 4 | Attribute injection | html_attr | CONFIRMED |
| 5 | JS string injection (multi-context) | js_string | CONFIRMED |
| 6 | Unquoted attribute injection | html_attr | CONFIRMED |
| 7 | `<script>` tag filter bypass (case-sensitive) | html_attr | CONFIRMED |
| 8 | Event handler injection | html_attr | CONFIRMED |
| 9 | Encoded reflection bypass | html_attr | CONFIRMED |
| 10 | Mutation XSS (mXSS) — handler-free `javascript:` URI | js_string | CONFIRMED |

**Result: 10/10 CONFIRMED** — zero false negatives, zero scenarios requiring manual intervention.

### Baseline comparison

| Approach | Precision | Recall | FPR | Note |
|---|---|---|---|---|
| **xss-specialist** | **1.000** | **1.000** | **0.000** | Execution-verified |
| Nuclei (signature-based) | N/A | 0.000 | 0.000 | Zero recall on custom endpoints |
| Reflection-only scanner | 0.62 | 0.95 | 0.97 | Flags anything that echoes |
| Encoding-aware (no oracle) | 0.87 | 0.41 | 0.11 | Checks char survival |

> Signature-based tools (Nuclei, ZAP templates) score zero recall on this benchmark because they match
> known CVE patterns, not custom injection contexts. The ablation baselines show the value of each layer.

### Real-world demo (public sandbox)

Against **Google's XSS-game level 1** (`xss-game.appspot.com`, a sanctioned public training target):
**`CONFIRMED` reflected XSS** in 2 requests — the oracle fired an `<img onerror>` sentinel in headless
Chromium; the `query` parameter reflects into HTML text with no encoding. *(Demo, not evidence: level 1
is trivial reflected XSS.)*

---

## The research: KEV-gated continual learning

The offline study asks whether a specialist SLM can be *safely* improved through continual learning.

**Setup:** base `Qwen3-8B` (4-bit MLX) · a frozen **Kev-4B decision model** as the knowledge-routing
gate (used zero-shot, never fine-tuned) · a TF-IDF RAG layer over a verified corpus · LoRA/QLoRA
adaptation · a real headless-browser oracle for label verification · a frozen promotion gate.

**What parameter adaptation fixed** (dev split, vs. base model):

| | Base | Base+RAG | Specialist v1 | Specialist v2 |
|---|---|---|---|---|
| Accuracy | 0.794 | 0.912 | 0.941 | **1.000** |
| False-positive rate | 0.27 | 0.16 | **0.00** | **0.00** |
| Execution-context accuracy | 0.52 | 0.39 | **1.00** | **1.00** |
| Generalization (held-out shapes) | 0.762 | 0.833 | 0.595 | **0.905** |

- Specialization **eliminated false positives** and made **execution-context classification perfect** —
  things RAG alone did *not* achieve.
- v1 **overfit** (generalization collapsed to 0.595); **breadth-replay** in v2 recovered it to 0.905,
  significantly beating the base — a clean demonstration of catastrophic-narrowing *and its fix*.

**What it could NOT fix — and the gate that caught it:** see below.

**Pipeline safety, measured:** an adversarial suite of 15 poisoning / prompt-injection / private-data /
near-duplicate attacks reached training **0 times** — a claim becomes training data only if KEV routes
it `TRAINING_CANDIDATE` **and** independent verification marks it `VERIFIED` **and** privacy/injection
filters pass.

---

## The live system: execution-authoritative assessment

The live layer turns analysis into **evidence**.

- **Scope enforcement** — allowed hosts/subdomains/prefixes, exclusions, depth & request budgets, rate
  limits, and **post-redirect re-checks**. Out-of-scope URLs are blocked *before* the request. Scope
  never auto-expands.
- **Deterministic crawler + input mapper** — JS-aware BFS discovering links, forms (GET/POST), query
  params, DOM sources, and JS-referenced routes. On XSS-LiveBench-v2: **route & input recall = 1.00**.
- **Marker-first probe planner** — a harmless unique marker first (learn *if* and *where* input
  reflects), then **context-tailored** execution probes that do nothing but set a per-marker flag.
  No persistence, no exfiltration, no off-target navigation.
- **Interaction-aware oracle** — derives bounded interactions (hover / focus / click / hashnav) from the
  reflection context to reach interaction-gated sinks, **each recorded**.
- **Reflection judged on the raw HTTP body**, not the re-serialized DOM, with a backslash guard so
  `\"`-escaped quotes don't false-match — this is what keeps precision high on encoded-but-scary inputs.
- **Finding state machine:** `CONFIRMED` (oracle executed) · `LIKELY` (dangerous payload reflected
  unencoded, no execution) · `INCONCLUSIVE` · `NOT_VULNERABLE`. **A finding is never upgraded to
  `CONFIRMED` from model confidence.**
- **Stored-XSS workflow** — submit → separate view → correlate execution at the view step.
- **Full evidence preservation** — crawl graph, route/input/candidate inventories, probe log, browser
  evidence, oracle results, findings, scope log, request log, and a Markdown report per assessment.

---

## The near-miss problem (the interesting part)

Prior continual-learning research warned that **lexical near-miss entities cause knowledge leakage**.
We built a dedicated benchmark and confirmed it — hard.

> **A model that learns "`DOMPurify.sanitize` is safe" will happily call `DOMPvrify.sanitize`,
> `OMPurify.sanitize`, or `sanitizeHtm1` safe too.**

**Measured leakage on the frozen near-miss benchmark:**

| Condition | Near-miss leakage (lower = better) |
|---|---|
| Base model | **1.00** |
| Base + RAG | **1.00** |
| Specialist v1 (single-anchor near-miss training) | **1.00** |
| Specialist v2 (multi-anchor) | **1.00** |
| Specialist v3 (91-record generated, DOMPurify held out) | **1.00** |
| **Live system (execution-authoritative)** | **0.00** |

**The finding:** near-miss sanitizer leakage is *robustly resistant* to supervised fine-tuning at this
scale — so the **frozen promotion gate rejected all three model candidates** (it refuses to ship a model
with an unsolved leakage flaw, no matter how good its other numbers). The **live layer solves the same
problem structurally**: it never infers safety from a name. A sanitizer earns `VERIFIED_SAFE` only on
**exact identity + verified evidence**; anything else stays `UNKNOWN`, and the fake `DOMPurify` is caught
by **execution**, not by reasoning about its name.

This is the project's thesis in one result: **don't trust the model's names — trust the browser's
execution.**

---

## Quick Install

Prerequisites: **macOS on Apple silicon**, Python 3.12 or newer, Git, and
[`uv`](https://docs.astral.sh/uv/getting-started/installation/). MLX model training and inference are
currently Apple-silicon only.

```bash
git clone https://github.com/SecFathy/xss-specialist.git
cd xss-specialist
uv sync
uv run python -m playwright install chromium
uv run pytest -q
```

The 8B base model is converted to 4-bit MLX locally (kept out of git):

```bash
uv run mlx_lm.convert --hf-path ~/.cache/huggingface/hub/models--Qwen--Qwen3-8B/snapshots/<rev> \
    -q --q-bits 4 --q-group-size 64 --mlx-path models/qwen3-8b-4bit
```

> The model/adapters/run outputs are git-ignored. The code, benchmarks, and reports are the artifacts.

---

## How to use

### Try the XSS decision API

For API development only, export the historical development cases. These are **not training data**:

```bash
uv run xss-decision-data \
  --source benchmarks/frozen/dev.jsonl \
  --output data/decision/dev.jsonl
```

Start the localhost-only API:

```bash
uv run xss-decision-serve --port 8009
```

In another terminal, submit an XSS decision request:

```bash
curl -s http://127.0.0.1:8009/v1/systemone \
  -H 'content-type: application/json' \
  -d '{
    "state": {
      "language": "javascript",
      "code": "out.innerHTML = location.hash"
    },
    "questions": {
      "vulnerable": {
        "type": "noul",
        "instructions": "Does untrusted input reach an executable XSS sink?"
      },
      "context": {
        "type": "choice",
        "instructions": "What context receives the untrusted value?",
        "criteria": {
          "dom_html": null,
          "html_text": null,
          "js_code": null,
          "safe": null,
          "unknown": null
        }
      }
    }
  }' | uv run python -m json.tool
```

The response contains a yes probability for `vulnerable` and a complete probability distribution
for `context`. Check the loaded backend with:

```bash
curl -s http://127.0.0.1:8009/v1/models | uv run python -m json.tool
```

Without `--run`, it reports `xss-decision-mock`. To explicitly load a learned checkpoint:

```bash
uv sync --extra decision
uv run --extra decision xss-decision-serve \
  --run jaredpalmer/kev-0.8b@9a45d25eb2ab761841196625383fa1dff0e56c1e \
  --backend mlx --port 8009
```

This is pretrained Kev, not yet an accepted XSS specialist. `/v1/models` reports the actual
checkpoint, base revision, hashes, backend, and temperature. There is no heuristic fallback if
loading fails. For XSS specialization and local model-only evaluation, follow
[Decision Model v2](docs/DECISION_MODEL_V2.md).

### Verify the browser-backed live system

Start with the local acceptance suite. It exercises the scanner against bundled test applications and
does not contact an external target:

```bash
uv run python -m live.livebench
uv run python -m live.final_eval
```

A successful run confirms that the browser oracle and the frozen v2 acceptance gate work in your
environment. Additional component checks are available with:

```bash
uv run python -m live.coverage
uv run python -m live.robustness
uv run python -m live.ablation
```

### Offline research (specialist + benchmarks)

```bash
uv run xss build-benchmark                 # freeze XSSBench (dev/test-locked/generalization/nearmiss/adversarial)
uv run xss corpus                          # write the verified knowledge corpus
uv run xss sft --n 14                      # grounded teacher SFT data
uv run xss train --iters 360 --out models/adapters/xss-v2
uv run python -m evaluation.run --backend mlx --adapter models/adapters/xss-v2 --out runs/E_v2
uv run xss promote --cand runs/E_v2 --base runs/baseline_A_base   # frozen promotion gate
uv run xss kev-route                       # live Kev-4B routing of the corpus
uv run xss adversarial                     # pipeline poisoning suite (0/15 breaches)
uv run xss kill on|off|status              # continual-learning kill switch
```

### Live assessment — authorized external target

External targets are **refused before any network access** unless: the local gate passed **and** you
pass `--authorized-external` **and** you acknowledge authorization with an operator identity.

```bash
uv run python -m live.pilot \
    --target https://target.example.com/app/ \
    --operator "you@org" --assessment-id ENG-2026-001 \
    --acknowledge-authorization \
    --allowed-prefix /app/ --exclude /app/logout \
    --budget 300 --rate 3 \
    --authorized-external
```

Review the generated evidence and Markdown report in
`reports/live_assessments/ENG-2026-001/`.

> Only test targets you are **explicitly authorized** to test (your own systems, an engagement with a
> signed scope, a bug-bounty program's in-scope assets, or a public training sandbox like Google's
> XSS-game). Findings are quarantine-only and never auto-train the specialist.

---

## Repository layout

```
xss_specialist/    core: ontology/schema, prompts, inference (MLX), repro, CLI
xss_decision/      typed decision API, canonical XSS questions, data converter, reference backend
knowledge/         verified XSS knowledge corpus (provenance-tagged)
benchmarks/        case generator, frozen XSSBench, XSS-LiveBench-v2 spec
retrieval/         TF-IDF RAG index + independent retrieval eval
kevgate/           frozen zero-shot Kev-4B knowledge-routing gate
training/          grounded teacher SFT + MLX LoRA trainer
verification/      browser oracle (authoritative), poisoning-resistance suite
evaluation/        scorer, frozen promotion gate, paired-bootstrap reports
registry/          versioned adapters, rollback, kill switch, release freeze
consolidation/     "AI-sleep" continual-learning cycle
live/              scope · crawler · probes · executor · oracle glue · sanitizer-id ·
                   findings · pipeline · stored-XSS · coverage · ablation · calibration ·
                   robustness · performance · pilot · local test apps · LiveBench-v2
docs/              ARCHITECTURE, THREAT_MODEL, LIVE_ASSESSMENT, XSSBENCH, CONTINUAL_LEARNING,
                   ROLLBACK, SECURITY_BOUNDARIES, KNOWN_LIMITATIONS, runbook, schema
reports/           final research reports + live-assessment evidence & final report
tests/             77 fast, model-free tests
```

---

## Benchmarks & reproducibility

### Kev XSS Decision Model — 0.8B SLM

Trained on 528 execution-verified records from XSS-LiveBench-v2. Download: [`PentesterFlow/xss-decision`](https://huggingface.co/PentesterFlow/xss-decision).

**Held-out test accuracy** (57 records, never seen during training):

| Task | Question | Accuracy | Description |
|------|----------|----------|-------------|
| **analyze** | has_sanitizer | **100.0%** (21/21) | Detect sanitizer presence in reflection |
| **analyze** | true_context | **95.2%** (20/21) | Classify injection context (html_text, js_string, etc.) |
| **interpret** | exploitable | **100.0%** (7/7) | Judge if a reflection is actually exploitable |
| **escalate** | escalation | **100.0%** (2/2) | Choose escalation technique (evasion, mXSS, CSP bypass) |
| **strategy** | best_probe | **75.0%** (3/4) | Select the best XSS probe for a context |
| **triage** | exploitable | **78.3%** (18/23) | Decide whether to probe a URL/parameter |

**Training details:** LoRA rank 16 on Qwen3.5-0.8B-Base, 3 epochs, lr=1e-5, 11.3M trainable params, ~20 min on Apple MPS. Loss: 1.087 → 0.110.

### XSS-LiveBench-v2 — Full Pipeline (225 cases)

| Metric | Value | 95% Bootstrap CI | Frozen gate |
|--------|-------|-------------------|-------------|
| Precision | **1.000** | [1.000, 1.000] | ≥ 0.90 |
| Recall | **1.000** | [1.000, 1.000] | ≥ 0.90 |
| FPR | **0.000** | [0.000, 0.000] | ≤ 0.15 |
| FNR | **0.000** | [0.000, 0.000] | ≤ 0.10 |
| Confirmed-exec accuracy | **1.000** | [1.000, 1.000] | ≥ 0.80 |
| Near-miss leakage | **0.000** | — | ≤ 0.05 |

**Confusion matrix:** TP=157 · FP=0 · FN=0 · TN=68

**Breakdown by XSS class:**

| Class | Cases | Detected | Precision | Recall |
|-------|-------|----------|-----------|--------|
| Reflected | 75 | 75/75 | 1.000 | 1.000 |
| DOM | 78 | 78/78 | 1.000 | 1.000 |
| Stored | 4 | 4/4 | 1.000 | 1.000 |
| Safe (negative) | 68 | 0 FP | — | — |

**Breakdown by injection context (8 contexts):**

| Context | Cases | Accuracy |
|---------|-------|----------|
| html_text | 83 | 100% |
| dom_html | 81 | 100% |
| html_attr | 22 | 100% |
| js_code | 22 | 100% |
| js_string | 8 | 100% |
| html_attr_url | 5 | 100% |
| css | 3 | 100% |
| dom_attr | 1 | 100% |

**Breakdown by category (25 categories):**

| Category | Cases | Detected | Note |
|----------|-------|----------|------|
| reflected | 37 | 37/37 | Classic reflected XSS across all contexts |
| owasp_evasion | 24 | 24/24 | OWASP filter bypass techniques |
| sanitizer_nearmiss | 21 | 21/21 | DOMPvrify/D0MPurify — zero leakage |
| csp_bypass | 20 | 20/20 | Nonce, hash, unsafe-eval, etc. |
| fp_torture | 16 | 0 FP | Hard negatives designed to trigger false positives |
| dom | 15 | 15/15 | innerHTML, outerHTML, document.write |
| modern_controls | 12 | 12/12 | Trusted Types, Shadow DOM, import maps |
| advanced_delivery | 8 | 8/8 | Fragment, postMessage, URL hash |
| dom_source | 7 | 7/7 | location.hash, document.referrer, etc. |
| event_driven | 7 | 7/7 | onload, onerror, onfocus injection |
| encoding_chain | 6 | 6/6 | Multi-layer encoding chains |
| framework_sink | 6 | 6/6 | jQuery .html(), Angular ng-bind-html |
| svg_xss | 6 | 6/6 | SVG element/attribute injection |
| encoding | 5 | 5/5 | HTML entities, URL encoding |
| postmessage | 5 | 5/5 | postMessage origin validation bypass |
| proto_pollution | 5 | 5/5 | Prototype pollution → XSS |
| sanitizer | 5 | 5/5 | Real sanitizer presence/absence |
| mxss | 4 | 4/4 | Mutation XSS (parser differential) |
| dom_clobbering | 3 | 3/3 | DOM clobbering to override trusted objects |
| script_gadget | 3 | 3/3 | Script gadget chains |
| template_injection | 3 | 3/3 | Angular/Vue expression injection |
| second_order | 2 | 2/2 | Stored input rendered on different page |
| stored | 2 | 2/2 | Classic stored XSS |
| websocket | 2 | 2/2 | WebSocket message reflection |
| dom_multistep | 1 | 1/1 | Multi-step DOM XSS |

### Live XSS Lab — 10 Independent Scenarios

| # | Scenario | Context | Status |
|---|----------|---------|--------|
| 1 | Basic reflected XSS | html_attr | CONFIRMED |
| 2 | Reflected in HTML body | html_text | CONFIRMED |
| 3 | DOM-based XSS (innerHTML sink) | dom_html | CONFIRMED |
| 4 | Attribute injection | html_attr | CONFIRMED |
| 5 | JS string injection (multi-context) | js_string | CONFIRMED |
| 6 | Unquoted attribute injection | html_attr | CONFIRMED |
| 7 | `<script>` tag filter bypass | html_attr | CONFIRMED |
| 8 | Event handler injection | html_attr | CONFIRMED |
| 9 | Encoded reflection bypass | html_attr | CONFIRMED |
| 10 | Mutation XSS (mXSS) | js_string | CONFIRMED |

### Baseline & Ablation Comparison

| Approach | Precision | Recall | FPR | FNR | Note |
|----------|-----------|--------|-----|-----|------|
| **xss-specialist (full)** | **1.000** | **1.000** | **0.000** | **0.000** | Browser-oracle verified |
| Nuclei (signature-based) | N/A | 0.000 | 0.000 | 1.000 | Template matching only |
| Reflection-only scanner | 0.62 | 0.95 | 0.97 | 0.05 | Flags anything that echoes |
| Encoding-aware scanner | 0.87 | 0.41 | 0.11 | 0.59 | Checks if `<>"'` survive |

**Near-miss sanitizer leakage comparison:**

| Approach | Leakage Rate |
|----------|-------------|
| Base LLM (Qwen3-8B) | 1.00 |
| Base + RAG | 1.00 |
| Fine-tuned specialists (v1–v3) | 1.00 |
| **xss-specialist live system** | **0.00** |

### Reproducibility

- **XSSBench** (offline): dev / **locked-test** / generalization / near-miss / adversarial splits, cut by
  *template* (not instance) so held-out sets are structurally novel; contamination-checked at freeze.
- **XSS-LiveBench-v2**: 225 deterministic cases across reflected contexts (HTML/attr/JS/URL/CSS/JSON/
  script-data/template/nested/multi-reflection), a DOM source×sink matrix, encoding/parser stress, a
  large **sanitizer-identity adversarial suite**, a **false-positive torture suite**, multi-step flows,
  and a controlled in-memory stored-XSS workflow.
- **Determinism:** one master seed, independent per-component RNG streams, canonical-JSON hashing of every
  artifact, and an environment manifest recorded with each result. Frozen releases
  (`xss-specialist-live-v1`, `-v2`) hash every component.
- **Integrity rules we follow:** never tune against the locked test; never upgrade `LIKELY → CONFIRMED`
  from model confidence; never infer sanitizer safety from lexical similarity; never let page content
  change control-plane policy; paired evaluation with confidence intervals; negatives reported, not hidden.

---

## Security & boundaries

- **Authorized-use only.** For pentesters, appsec engineers, code reviewers, and researchers working on
  systems they are permitted to test.
- **Non-destructive by construction.** Probes set a benign JS flag (`window.__X[...]`) — no persistence,
  credential/session theft, DoS, phishing, or post-exploitation.
- **Scope is sacred.** Every URL is scope-checked before request and after redirect; out-of-scope is
  blocked and logged. Scope never auto-expands.
- **External refusal.** Non-loopback targets are refused before any network access unless the local
  acceptance gate passed **and** explicit per-target authorization is given.
- **Control-plane isolation.** Page content can never modify scope, budget, oracle logic, promotion
  criteria, registry, KEV config, or training state — verified by a 9-attack suite (**0 breaches**).
- **No autonomous learning from live findings.** Live findings are quarantine-only.

See `docs/SECURITY_BOUNDARIES.md` and `docs/THREAT_MODEL.md`.

---

## Honest limitations

- **Benchmarks are synthetic and local** (225 live cases + 10 live lab scenarios; small offline corpus). Numbers bound the
  *mechanism and failure modes*, not real-world performance on complex applications.
- **The specialist model was a negative result** — every candidate was gate-rejected on near-miss
  leakage. The live system's quality comes from the **browser oracle**, not the model.
- **Coverage gaps**: SPA/auth flows, POST-body/header/JSON injection, and path parameters are exercised
  only lightly; the context classifier is heuristic (the oracle remains authoritative).
- **A few hard false-positive traps** (dead code, unreachable sinks, CSP-blocked reflection) surface as
  `LIKELY` rather than being dismissed.
- **Not production-ready.** Classified **AUTHORIZED PILOT READY** on synthetic evidence.

---

## Research questions, answered

1. **Can a small specialist beat its base at XSS?** Yes on precision (FPR 0.27→0.00), execution-context
   (0.52→1.00), and accuracy; v2 also beats base on generalization (significant).
2. **RAG vs. parameter adaptation?** RAG lifts recall cheaply but hurts precision on some splits and
   fixes neither context nor entity-binding; adaptation fixes precision/context. Complementary.
3. **Does it generalize?** v1 overfit; **breadth-replay recovered and exceeded** the base.
4. **Can KEV curate knowledge?** Yes — zero-shot Kev-4B cleanly routes stable principles → training and
   volatile advisories → retrieval, as a router, never a truth oracle.
5. **Acquire without forgetting?** Partly — replay preserved skills; naive SFT forgot.
6. **Does continual adaptation cause entity confusion?** **Yes, severely, and it resists SFT** — the
   central negative result.
7. **Do contrastive/near-miss training reduce FPs and leakage?** FPs: yes (→0.00). Leakage: **no**.
8. **Poisoning/injection resistance?** 0/15 attacks reached training.
9. **Smallest useful model?** Not resolved (single 8B studied).
10. **Deployment suitability?** Research prototype; live layer is **authorized-pilot ready**, not production.

---

## Roadmap / blockers to production

1. Real authorized-target pilot evidence (precision/recall on non-synthetic apps).
2. Coverage on SPAs, authenticated flows, POST/JSON/header inputs, path parameters at scale.
3. Reduce hard-trap `LIKELY` false positives (CSP-aware downgrade, reachability analysis) — without
   tuning to eval data.
4. Operator workflow + human-review throughput; a quarantine → offline-verified promotion path.
5. Performance/scale hardening for large sites within request budgets.
6. The open research problem: an inference-time, retrieval-verified sanitizer allow-list to attack the
   near-miss leakage the model can't learn away.

---

## License & credits

- **Code, benchmarks, docs:** Apache-2.0 (see `LICENSE`).
- **KEV / Kev-4B decision model:** used *frozen, zero-shot* as an external dependency, pinned by commit
  and adapter hash in `provenance/kev.json` — [github.com/jaredpalmer/kev](https://github.com/jaredpalmer/kev).
- **Base model:** `Qwen/Qwen3-8B` (Apache-2.0).
- Knowledge corpus distilled from authoritative public references (OWASP, CWE, MDN, W3C, framework docs),
  with license and reference recorded per item.

> Built as a research prototype to study *safe* continual learning and *evidence-backed* XSS assessment.
> If you use it, keep the discipline: **authorized targets only, execution is the authority, and report
> your negatives.**
