# How to Use the XSS Specialist

Three ways to use this project — pick the one that fits your workflow.

---

## 1. Quick Start: Live Scanner (Full Pipeline)

The fastest path to scanning a target. No model download needed — the pipeline uses the browser oracle for execution-verified results.

```bash
# Install
git clone https://github.com/PentesterFlow/xss-specialist.git
cd xss-specialist
uv sync
uv run python -m playwright install chromium

# Scan a local target
uv run python -m live.assess \
    --target http://127.0.0.1:8080 \
    --name my-scan

# Results saved to reports/live_assessments/my-scan/
```

**What happens:** The pipeline crawls the target, discovers inputs, injects context-aware probes, and verifies every finding with a headless Chromium browser. Only execution-confirmed XSS is reported.

### Scan Options

```bash
# Parallel scanning (faster)
uv run python -m live.assess \
    --target http://127.0.0.1:8080 \
    --name my-scan \
    --parallel 4

# Deep crawl (discovers more routes)
uv run python -m live.assess \
    --target http://127.0.0.1:8080 \
    --name my-scan \
    --deep-crawl

# SARIF output (for IDE/CI integration)
uv run python -m live.assess \
    --target http://127.0.0.1:8080 \
    --name my-scan \
    --sarif reports/results.sarif

# With the trained Kev model for smarter triage
uv run python -m live.assess \
    --target http://127.0.0.1:8080 \
    --name my-scan \
    --kev runs/kev-xss-v2/checkpoint
```

### External Targets

External (non-localhost) targets require explicit authorization:

```bash
# First, pass the local acceptance evaluation
uv run python -m live.evaluate

# Then scan with authorization flag
uv run python -m live.assess \
    --target https://your-authorized-target.com \
    --name external-scan \
    --authorized
```

---

## 2. Trained Model: Kev XSS Decision SLM

The 0.8B parameter model makes real-time XSS decisions. Use it standalone or integrated into the pipeline.

### Prerequisites

```bash
# The model requires Python 3.12 or 3.13 (PyTorch constraint)
python3.12 -m venv .venv-train
source .venv-train/bin/activate
pip install "kev @ git+https://github.com/jaredpalmer/kev.git@6d02f5d066cd34958dfd15ffa5d2f6f0f4c21a63"
```

### Python API

```python
from xss_decision.learned import LearnedBackend

# Load the model (~242ms per inference on Apple MPS)
backend = LearnedBackend("runs/kev-xss-v2/checkpoint", device="mps")

# --- Task 1: Triage ---
# "Should we probe this URL for XSS?"
result = backend.predict({
    "state": {
        "task": "triage",
        "url": "/search",
        "parameter": "q",
        "delivery": "query",
        "context": "html_text",
        "method": "GET"
    },
    "questions": {
        "exploitable": {
            "type": "noul",
            "criteria": {
                "true": "High likelihood of reflection into a dangerous context",
                "false": "Low likelihood — encoded, filtered, or structural param"
            }
        }
    }
})
print(result["probabilities"]["exploitable"])
# {"true": 0.854, "false": 0.146}

# --- Task 2: Analyze Context ---
# "What injection context is this?"
result = backend.predict({
    "state": {
        "task": "analyze",
        "context_window": '<div>Hello MARKER</div>',
        "auto_classified_as": "html_text"
    },
    "questions": {
        "true_context": {
            "type": "choice",
            "criteria": {
                "html_text": "Marker is in HTML body text",
                "html_attr": "Marker is inside a quoted HTML attribute",
                "js_string": "Marker is inside a JavaScript string literal",
                "js_code": "Marker is inside JavaScript code",
                "dom_html": "Marker reaches a DOM HTML sink",
                "css": "Marker is inside CSS",
                "html_comment": "Marker is inside an HTML comment",
                "svg": "Marker is inside SVG markup"
            }
        },
        "has_sanitizer": {
            "type": "noul",
            "criteria": {
                "true": "A sanitizer or encoder is applied to the value",
                "false": "No sanitizer detected"
            }
        }
    }
})
print(result["probabilities"]["true_context"])
# {"html_text": 0.94, "html_attr": 0.02, ...}

# --- Task 3: Interpret Results ---
# "Is this reflection actually exploitable?"
result = backend.predict({
    "state": {
        "task": "interpret",
        "reflection_context": "html_text",
        "context_window": '<div>Hello <img src=x onerror=alert(1)></div>',
        "reflected": True,
        "raw_reflected": True,
        "executed": False
    },
    "questions": {
        "exploitable": {
            "type": "noul",
            "criteria": {
                "true": "Exploitable — would execute with interaction or different payload",
                "false": "Not exploitable — encoding is comprehensive"
            }
        }
    }
})
print(result["probabilities"]["exploitable"])
# {"true": 0.91, "false": 0.09}

# --- Task 4: Strategy ---
# "Which probe technique should we try?"
result = backend.predict({
    "state": {
        "task": "strategy",
        "reflection_context": "js_string",
        "context_window": "var user = 'MARKER';",
        "has_csp": False
    },
    "questions": {
        "best_probe": {
            "type": "choice",
            "criteria": {
                "default img-onerror": "Standard <img onerror> payload",
                "js-code execution probe": "Direct JS execution (for js_code context)",
                "script close + img": "</script><img onerror> breakout",
                "srcdoc entity img-onerror": "srcdoc with HTML entity encoding"
            }
        }
    }
})
print(result["probabilities"]["best_probe"])

# --- Task 5: Escalate ---
# "What escalation technique to try next?"
result = backend.predict({
    "state": {
        "task": "escalate",
        "reflection_context": "html_attr",
        "context_window": '<input value="MARKER">',
        "probes_tried": 2,
        "reflected_count": 2,
        "raw_reflected": False,
        "probes_encoded": True
    },
    "questions": {
        "escalation": {
            "type": "choice",
            "criteria": {
                "evasion": "Try OWASP evasion with alternative tags/events",
                "mxss": "Try mutation XSS (parser differential) payloads",
                "csp_bypass": "Try CSP bypass techniques"
            }
        }
    }
})
print(result["probabilities"]["escalation"])
# {"evasion": 0.78, "mxss": 0.15, "csp_bypass": 0.07}
```

### HTTP API Server

```bash
# Start the decision API with the trained model
python -m xss_decision.serve --run runs/kev-xss-v2/checkpoint --port 8009

# Or with the heuristic backend (no model needed)
python -m xss_decision.serve --port 8009
```

```bash
# Query the API
curl -X POST http://127.0.0.1:8009/v1/systemone \
  -H "Content-Type: application/json" \
  -d '{
    "state": {
      "task": "triage",
      "url": "/search",
      "parameter": "q",
      "delivery": "query",
      "context": "html_text",
      "method": "GET"
    },
    "questions": {
      "exploitable": {
        "type": "noul",
        "criteria": {
          "true": "High likelihood of reflection into a dangerous context",
          "false": "Low likelihood"
        }
      }
    }
  }'

# Check loaded model
curl http://127.0.0.1:8009/v1/models
```

---

## 3. Benchmark: Run XSS-LiveBench-v2

Evaluate your own scanner or reproduce our results.

### With Docker

```bash
docker compose up testapp scorer
# Test app runs on http://127.0.0.1:8899
# Scoring API runs on http://127.0.0.1:8898
```

### Run the Benchmark

```bash
# Full 225-case benchmark
uv run python -m live.livebench \
    --spec benchmarks/live_v2/spec.json \
    --out reports/my-benchmark \
    --timeout 5000

# Output:
#   precision=1.000 recall=1.000 fpr=0.000 fnr=0.000
#   TP=157 FP=0 FN=0 TN=68
```

### Submit Your Own Scanner's Results

```bash
# POST results to the scoring API
curl -X POST http://127.0.0.1:8898/submit \
  -H "Content-Type: application/json" \
  -d '{"findings": [{"url": "/r/html_text", "parameter": "q", "confirmed": true}]}'
```

---

## 4. Train Your Own Model

Re-train the Kev model on fresh data or customize for your environment.

### Generate Training Data

```bash
# Run the benchmark — training records are exported automatically
uv run python -m live.livebench \
    --spec benchmarks/live_v2/spec.json \
    --out reports/live_assessments/livebench_v2 \
    --timeout 5000

# Training data appears at:
# reports/live_assessments/livebench_v2/kev_training.jsonl (528 records)
```

### Preprocess and Train

```bash
# Fix any label-criteria mismatches
python -m xss_decision.preprocess_live_training \
    --input reports/live_assessments/livebench_v2/kev_training.jsonl \
    --output reports/live_assessments/livebench_v2/kev_training_preprocessed.jsonl

# Train (requires Python 3.12 + kev)
source .venv-train/bin/activate
python -m xss_decision.train_kev_live \
    --data reports/live_assessments/livebench_v2/kev_training_preprocessed.jsonl \
    --out runs/kev-xss-v3 \
    --epochs 3 --lr 1e-5 --device mps
```

### Evaluate the Checkpoint

```bash
# Test on held-out data
python -m xss_decision.evaluate \
    --suite runs/kev-xss-v3/suite \
    --run runs/kev-xss-v3/checkpoint \
    --split test \
    --out runs/kev-xss-v3/eval \
    --allow-test

# Use it in the scanner
uv run python -m live.assess \
    --target http://127.0.0.1:8080 \
    --name model-test \
    --kev runs/kev-xss-v3/checkpoint
```

---

## Project Structure

```
xss-specialist/
├── live/                    # Live assessment pipeline
│   ├── assess.py            # CLI entry point
│   ├── pipeline.py          # Core: marker → context → probe → verify
│   ├── crawler.py           # Route + input discovery
│   ├── probes.py            # Context-aware probe generation
│   ├── mxss.py              # Mutation XSS probes
│   └── executor.py          # Headless Chromium executor
├── xss_decision/            # Decision model
│   ├── serve.py             # HTTP API server
│   ├── learned.py           # Kev model inference
│   ├── backend.py           # Heuristic reference backend
│   ├── train_kev_live.py    # Training on live data
│   └── evaluate.py          # Model evaluation
├── verification/
│   └── browser_oracle.py    # Chromium execution verifier
├── benchmarks/
│   └── live_v2/spec.json    # Frozen 225-case benchmark
├── runs/
│   └── kev-xss-v2/          # Trained model checkpoint
└── reports/                 # Assessment results
```

---

## Requirements

| Component | Python | Key Dependencies |
|-----------|--------|-----------------|
| Live scanner | 3.12+ | playwright, httpx, pydantic |
| Decision API | 3.12+ | fastapi, uvicorn |
| Model training | 3.12/3.13 | kev, torch, transformers, peft |
| Benchmark | 3.12+ | numpy |
