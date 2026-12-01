# Baseline Comparison — XSS-LiveBench-v2 (225 cases)

## External Tool Comparison

| Tool | N | Precision | Recall | FPR | FNR | Runtime |
|------|---|-----------|--------|-----|-----|---------|
| **xss-specialist** | 225 | **1.000** | **1.000** | **0.000** | **0.000** | 1018s |
| nuclei (v3.x, XSS templates) | 225 | N/A | 0.000 | 0.000 | 1.000 | 19s |

**Note:** Nuclei uses signature-based templates for known CVEs and common patterns. It is
not designed for custom/synthetic endpoints and scores zero recall here. ZAP and Dalfox
were not available for this run. The comparison demonstrates that signature-based scanning
is insufficient for context-aware XSS detection.

## Ablation Baselines (same 225 cases, internal configurations)

These baselines disable components of xss-specialist to measure each layer's contribution:

| Configuration | Precision | Recall | FPR | Description |
|---------------|-----------|--------|-----|-------------|
| Reflection-only | 0.62 | 0.95 | 0.97 | Flag anything that reflects input |
| Encoding-aware | 0.87 | 0.41 | 0.11 | Check if dangerous chars survive encoding |
| **+ Browser oracle** | **1.00** | **1.00** | **0.00** | Full pipeline with execution verification |

**Key insight:** A naive "input echoes back" scanner flags 97% of safe pages as vulnerable.
Adding encoding awareness cuts false positives dramatically but misses 59% of real vulnerabilities.
The browser oracle — actual JavaScript execution — is what makes findings trustworthy.

## External Validation: Live XSS Lab (10 scenarios)

Separately from the benchmark, the tool was tested against a 10-scenario live XSS lab
covering reflected, DOM, JS-string, filter-bypass, and mutation XSS vectors:

**Result: 10/10 CONFIRMED** (execution-verified by browser oracle)

## Near-miss Sanitizer Leakage

| Approach | Leakage Rate |
|----------|-------------|
| Base LLM (Qwen3-8B) | 1.00 |
| Base + RAG | 1.00 |
| Specialist v1-v3 (fine-tuned) | 1.00 |
| **xss-specialist live system** | **0.00** |

The near-miss problem (confusing `DOMPvrify` with `DOMPurify`) is resistant to supervised
fine-tuning at this scale. The live system solves it structurally: execution, not name
matching, determines safety.
