"""Kev: decision model as the core real-time XSS testing engine.

This is what makes xss-specialist novel. No other scanner uses a trained decision
model to drive the testing loop. The architecture:

    Kev decides → Browser oracle confirms

Kev is the brain. It sees the full context — URL structure, reflection window,
encoding behavior, WAF responses, CSP headers — and makes five real-time decisions
that no static ruleset can:

1. TRIAGE: Which candidates are worth testing? (budget-aware prioritization)
2. ANALYZE: What does this reflection context mean? (semantic understanding)
3. STRATEGY: Which probe will work HERE? (context-aware payload selection)
4. ESCALATE: Standard failed — what's the bypass path? (adaptive escalation)
5. INTERPRET: Is this result exploitable? (ambiguous result resolution)

The browser oracle is the ground truth — it confirms or denies execution.
But Kev is what gets you there in 3 probes instead of 30.

Without Kev loaded, the pipeline falls back to fixed-order heuristics.
With Kev, it becomes an adaptive, learning system.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("xss.kev")

_backend = None
_session_stats = {"queries": 0, "latency_ms": 0.0, "decisions": []}


@dataclass
class KevDecision:
    """A real-time decision from the Kev engine."""
    task: str
    answer: str = ""
    confidence: float = 0.5
    probabilities: dict = field(default_factory=dict)
    latency_ms: float = 0.0
    reasoning: str = ""

    @property
    def is_confident(self) -> bool:
        return self.confidence >= 0.7


# ---------------------------------------------------------------------------
# Engine lifecycle
# ---------------------------------------------------------------------------

def load_kev(checkpoint: str | None = None, device: str = "mps",
             backend: str = "auto") -> bool:
    """Load the Kev decision engine. Returns True if loaded."""
    global _backend
    if checkpoint is None:
        log.debug("No Kev checkpoint — running with heuristic fallback")
        return False
    try:
        from xss_decision.learned import LearnedBackend
        _backend = LearnedBackend(checkpoint, device=device, backend=backend)
        log.info("Kev engine loaded: %s", _backend.model_name)
        return True
    except Exception as e:
        log.warning("Kev engine failed to load: %s", e)
        _backend = None
        return False


def is_loaded() -> bool:
    return _backend is not None


def session_stats() -> dict:
    return dict(_session_stats)


def _decide(state: dict, questions: dict) -> dict | None:
    """Core decision request to the Kev engine."""
    if _backend is None:
        return None
    try:
        from xss_decision.schema import DecisionRequest, Question
        req = DecisionRequest(
            state=state,
            questions={qid: Question(**q) for qid, q in questions.items()},
        )
        t0 = time.perf_counter()
        result = _backend.answer(req)
        ms = (time.perf_counter() - t0) * 1000
        _session_stats["queries"] += 1
        _session_stats["latency_ms"] += ms
        return result
    except Exception as e:
        log.debug("Kev decision failed: %s", e)
        return None


def _extract_noul_prob(result: dict | None, qid: str, default: float = 0.5) -> float:
    """P(true) for a noul answer. Kev returns ``{"type": "noul", "noul": p}``."""
    if not result:
        return default
    ans = (result.get("answers") or {}).get(qid) or {}
    val = ans.get("noul", ans.get("probability", default))
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _extract_choice(result: dict | None, qid: str, default: str = "") -> tuple[str, float, dict]:
    """(choice, confidence, probabilities) for a choice answer.
    Kev returns ``{"type": "choice", "choice": k, "confidence": c, "probabilities": {...}}``."""
    if not result:
        return default, 0.5, {}
    ans = (result.get("answers") or {}).get(qid) or {}
    probs = ans.get("probabilities") or {}
    choice = ans.get("choice", ans.get("answer", default)) or default
    conf = ans.get("confidence", ans.get("probability"))
    if conf is None:
        conf = probs.get(choice, 0.5) if choice else 0.5
    return choice, float(conf), probs


# ---------------------------------------------------------------------------
# Decision 1: TRIAGE — which candidates are worth testing?
# ---------------------------------------------------------------------------

def triage(candidates: list[dict]) -> list[dict]:
    """Rank candidates by exploitability likelihood. Budget-aware: test the
    most promising candidates first so a tight budget finds vulns faster."""
    if not is_loaded() or not candidates:
        return candidates

    scored = []
    for cand in candidates:
        state = _candidate_state(cand)
        state["task"] = "triage"
        result = _decide(state, {
            "exploitable": {
                "type": "noul",
                "instructions": (
                    "Given this input's URL pattern, parameter name, delivery method, "
                    "and HTTP method — is it likely to be exploitable for XSS? Consider: "
                    "parameters named 'q', 'search', 'query', 'name', 'msg', 'redirect', "
                    "'url', 'callback' are historically high-signal. GET query parameters "
                    "reflecting in html_text are the most common confirmed XSS."
                ),
                "criteria": {
                    "true": "High likelihood of reflection into a dangerous context",
                    "false": "Low likelihood — numeric ID, CSRF token, or structural param",
                },
            }
        })
        prob = _extract_noul_prob(result, "exploitable")
        scored.append((prob, cand))
        _session_stats["decisions"].append({
            "task": "triage", "param": cand.get("parameter", ""),
            "score": round(prob, 3)})

    scored.sort(key=lambda x: x[0], reverse=True)
    return [c for _, c in scored]


# ---------------------------------------------------------------------------
# Decision 2: ANALYZE — what does the reflection context mean?
# ---------------------------------------------------------------------------

def analyze_context(context_window: str, marker: str,
                    auto_context: str) -> KevDecision:
    """Semantic analysis of a reflection context window. Goes beyond regex
    classification to understand: is the marker inside a framework template?
    A JSON blob? A dynamically-constructed script? An SVG foreignObject?"""
    if not is_loaded():
        return KevDecision(task="analyze", answer=auto_context, confidence=0.5)

    state = {
        "task": "analyze",
        "context_window": context_window[:3000],
        "marker": marker,
        "auto_classified_as": auto_context,
    }
    result = _decide(state, {
        "true_context": {
            "type": "choice",
            "instructions": (
                "The scanner auto-classified this reflection context. Analyze the "
                "surrounding HTML/JS and determine the TRUE context. The auto-classifier "
                "uses regex; you can see semantic structure it misses."
            ),
            "criteria": {
                "html_text": "Marker is in HTML body text — tag injection possible",
                "html_attr": "Marker is inside a quoted HTML attribute value",
                "html_attr_unquoted": "Marker is in an unquoted attribute — space breaks out",
                "js_string": "Marker is inside a JavaScript string literal",
                "js_code": "Marker is in raw JavaScript code context (eval, template)",
                "dom_html": "Marker appears only after JS execution (DOM sink)",
                "svg": "Marker is inside an SVG element (namespace rules apply)",
                "mathml": "Marker is inside MathML (parser differential possible)",
                "css": "Marker is inside a style block or attribute",
                "html_comment": "Marker is inside an HTML comment",
                "template": "Marker is inside a client-side template expression",
            },
        },
        "has_sanitizer": {
            "type": "noul",
            "instructions": (
                "Does the context window show evidence of a sanitizer, encoder, or filter "
                "processing the input? Look for: entity encoding (&lt; &amp;), stripped tags, "
                "DOMPurify, sanitize(), htmlspecialchars patterns, WAF signatures."
            ),
        },
        "has_framework": {
            "type": "noul",
            "instructions": (
                "Is a JavaScript framework controlling the rendering? Look for: React (ReactDOM, "
                "dangerouslySetInnerHTML), Angular (ng-bind, {{}}, $sce), Vue (v-html, {{}}), "
                "jQuery (.html(), .append()), Handlebars/Mustache, lodash _.template."
            ),
        },
    })
    if result and "answers" in result:
        choice, conf, probs = _extract_choice(result, "true_context", auto_context)
        return KevDecision(
            task="analyze",
            answer=choice,
            confidence=conf,
            probabilities=probs,
            latency_ms=result.get("latency_ms", 0),
        )
    return KevDecision(task="analyze", answer=auto_context, confidence=0.5)


# ---------------------------------------------------------------------------
# Decision 3: STRATEGY — which probe will work here?
# ---------------------------------------------------------------------------

def select_strategy(context: str, context_window: str,
                    available_probes: list[str],
                    csp_has: bool = False, waf_blocked: bool = False) -> list[str]:
    """Real-time probe selection. This is where Kev's training pays off:
    it has seen thousands of context→probe→outcome tuples and knows which
    payload succeeds in which context."""
    if not is_loaded() or not available_probes:
        return available_probes

    state = {
        "task": "strategy",
        "reflection_context": context,
        "context_window": context_window[:2000],
        "has_csp": csp_has,
        "waf_blocked": waf_blocked,
        "num_probes_available": len(available_probes),
    }
    result = _decide(state, {
        "best_probe": {
            "type": "choice",
            "instructions": (
                "You are selecting the execution probe most likely to achieve JavaScript "
                "execution in this exact context. Consider: the reflection position, "
                "surrounding tags, any encoding patterns visible, and whether the context "
                "allows tag injection vs attribute breakout vs script injection."
            ),
            "criteria": {note: note for note in available_probes},
        }
    })
    if result and "answers" in result:
        probs = result["answers"].get("best_probe", {}).get("probabilities", {})
        if probs:
            ranked = sorted(probs.keys(), key=lambda k: probs.get(k, 0), reverse=True)
            _session_stats["decisions"].append({
                "task": "strategy", "context": context,
                "top_pick": ranked[0], "confidence": probs.get(ranked[0], 0)})
            return ranked
    return available_probes


# ---------------------------------------------------------------------------
# Decision 4: ESCALATE — what's the bypass path?
# ---------------------------------------------------------------------------

def decide_escalation(context: str, context_window: str,
                      probe_results: list[dict]) -> KevDecision:
    """Standard probes failed. Kev decides the optimal escalation path based on
    what it observed: were probes reflected but not executed (filter)? Blocked
    entirely (WAF)? Reflected encoded (sanitizer)? Each pattern points to a
    different bypass strategy."""
    if not is_loaded():
        return KevDecision(task="escalate")

    reflected_count = sum(1 for p in probe_results if p.get("reflected_html"))
    raw_reflected = any(p.get("raw_reflected") for p in probe_results)
    blocked = any(p.get("status") in (403, 406) for p in probe_results)
    encoded = reflected_count > 0 and not raw_reflected

    state = {
        "task": "escalate",
        "reflection_context": context,
        "context_window": context_window[:2000],
        "probes_tried": len(probe_results),
        "reflected_count": reflected_count,
        "raw_reflected": raw_reflected,
        "probes_encoded": encoded,
        "blocked_by_waf": blocked,
        "probe_notes": [p.get("probe_note", "") for p in probe_results[:5]],
    }
    result = _decide(state, {
        "escalation": {
            "type": "choice",
            "instructions": (
                "Standard probes failed to execute. Based on what happened — encoding "
                "patterns, WAF blocks, reflection behavior — choose the optimal bypass."
            ),
            "criteria": {
                "evasion": "Tag/event filter detected — try OWASP evasion with alternative elements",
                "mxss": "Sanitizer detected — try mutation XSS (parser differential) payloads",
                "waf": "WAF blocked — fingerprint it and try WAF-specific bypass payloads",
                "csp_bypass": "CSP blocked execution — try CSP-specific bypass (JSONP, base-uri, etc.)",
                "taint": "No clear filter — trace the data flow with JS taint tracking",
                "prototype_pollution": "Framework detected — try prototype pollution to reach a sink",
                "skip": "No viable exploitation path — save budget for other candidates",
            },
        }
    })
    if result and "answers" in result:
        choice, prob, probs = _extract_choice(result, "escalation")
        decision = KevDecision(
            task="escalate", answer=choice, confidence=prob,
            probabilities=probs,
            latency_ms=result.get("latency_ms", 0),
            reasoning=f"Kev: {choice} (p={prob:.2f}, "
                      f"{'encoded' if encoded else 'raw'}, "
                      f"{'blocked' if blocked else 'passed'})",
        )
        _session_stats["decisions"].append({
            "task": "escalate", "choice": choice, "confidence": round(prob, 3)})
        return decision
    return KevDecision(task="escalate")


# ---------------------------------------------------------------------------
# Decision 5: INTERPRET — is this result exploitable?
# ---------------------------------------------------------------------------

def interpret_result(context: str, context_window: str,
                     probe_note: str, browser_evidence: dict) -> KevDecision:
    """Resolve ambiguous browser results. Sometimes the oracle gives a LIKELY
    (reflection happened but execution wasn't confirmed). Kev analyzes the
    full context to determine: is this actually exploitable with interaction?
    Should we try a different interaction? Is the finding real or noise?"""
    if not is_loaded():
        return KevDecision(task="interpret")

    state = {
        "task": "interpret",
        "reflection_context": context,
        "context_window": context_window[:2000],
        "probe_note": probe_note,
        "reflected_html": browser_evidence.get("reflected_html", False),
        "raw_reflected": browser_evidence.get("raw_reflected", False),
        "executed": browser_evidence.get("executed", False),
        "console_errors": browser_evidence.get("console", [])[:3],
        "status_code": browser_evidence.get("status", 200),
    }
    result = _decide(state, {
        "exploitable": {
            "type": "noul",
            "instructions": (
                "The browser oracle did not confirm execution, but the probe reflected. "
                "Based on the full context — where the payload landed, what was encoded, "
                "what wasn't — is this actually exploitable? Consider: would user "
                "interaction (hover, click, focus) trigger it? Does it need a specific "
                "browser? Is there an encoding that blocks THIS payload but not all payloads?"
            ),
        },
        "next_action": {
            "type": "choice",
            "instructions": "What should the scanner try next?",
            "criteria": {
                "try_interaction": "Payload needs user interaction to fire — try hover/click/focus",
                "try_different_payload": "Encoding blocks this payload — try an alternative",
                "try_different_context": "Wrong context assumption — reclassify and retry",
                "mark_likely": "Exploitable but can't confirm automatically — mark LIKELY",
                "mark_safe": "Not exploitable — encoding is comprehensive",
            },
        },
    })
    if result and "answers" in result:
        action, _, action_probs = _extract_choice(result, "next_action")
        return KevDecision(
            task="interpret",
            answer=action,
            confidence=_extract_noul_prob(result, "exploitable"),
            probabilities=action_probs,
            latency_ms=result.get("latency_ms", 0),
        )
    return KevDecision(task="interpret")


# ---------------------------------------------------------------------------
# Training data capture
# ---------------------------------------------------------------------------

def _candidate_state(cand: dict) -> dict:
    return {
        "url": _url_pattern(cand.get("url", "")),
        "parameter": cand.get("parameter", ""),
        "delivery": cand.get("delivery", "query"),
        "context": cand.get("context", "unknown"),
        "method": cand.get("method", "GET"),
    }


def build_training_example(candidate: dict, marker_ev: dict,
                           exec_evs: list[dict], finding: Any) -> dict:
    """Capture the full decision context from a completed assessment.
    Every field here is a feature the Kev model can train on."""
    context_window = marker_ev.get("context_window", "")
    winning_probe = ""
    for ev in exec_evs:
        if ev.get("executed"):
            winning_probe = ev.get("probe_note", "")
            break

    return {
        "url_pattern": _url_pattern(candidate.get("url", "")),
        "parameter": candidate.get("parameter", ""),
        "delivery": candidate.get("delivery", "query"),
        "method": candidate.get("method", "GET"),
        "context": candidate.get("context", "unknown"),
        "context_window": context_window[:4000],
        "reflected": bool(marker_ev.get("reflected_html") or marker_ev.get("reflected_dom")),
        "raw_reflected": bool(marker_ev.get("raw_reflected")),
        "has_csp": bool(_get_csp_flag(candidate)),
        "probes_tried": len(exec_evs),
        "probes_reflected": sum(1 for e in exec_evs if e.get("reflected_html")),
        "probes_executed": sum(1 for e in exec_evs if e.get("executed")),
        "winning_probe": winning_probe,
        "status": getattr(finding, "status", "UNKNOWN"),
        "xss_class": getattr(finding, "xss_class", "unknown"),
        "confirmed": getattr(finding, "status", "") == "CONFIRMED",
        "interactions": candidate.get("interactions", []),
        "probe_notes": [e.get("probe_note", "") for e in exec_evs if e.get("probe_note")],
    }


def _get_csp_flag(candidate: dict) -> bool:
    csp = candidate.get("csp_analysis")
    if csp is None:
        return False
    if isinstance(csp, dict):
        return bool(csp.get("has_csp"))
    return bool(getattr(csp, "has_csp", False))


def _url_pattern(url: str) -> str:
    from urllib.parse import urlparse
    p = urlparse(url)
    path_parts = [seg if not seg.isdigit() else "<id>" for seg in p.path.split("/")]
    return "/".join(path_parts)


def export_training_data(examples: list[dict], output_path: str) -> int:
    """Export labeled training data for all 5 Kev decision tasks.

    The livebench is the richest source: 225 labeled cases with full context
    windows, probe outcomes, and browser-oracle ground truth. Each example
    generates 1-5 training records depending on what happened.
    """
    from pathlib import Path

    records = []
    for ex in examples:
        # Task 1: TRIAGE — is this candidate worth testing?
        records.append({
            "state": {
                "task": "triage",
                "url": ex["url_pattern"],
                "parameter": ex["parameter"],
                "delivery": ex["delivery"],
                "context": ex["context"],
                "method": ex["method"],
            },
            "questions": {
                "exploitable": {
                    "type": "noul",
                    "label": ex["confirmed"] or ex["status"] == "LIKELY",
                    "criteria": {
                        "true": "High likelihood of reflection into a dangerous context",
                        "false": "Low likelihood — encoded, filtered, or structural param",
                    },
                }
            },
        })

        # Task 2: ANALYZE — context classification ground truth
        if ex["context"] != "unknown":
            records.append({
                "state": {
                    "task": "analyze",
                    "context_window": ex["context_window"],
                    "auto_classified_as": ex["context"],
                },
                "questions": {
                    "true_context": {
                        "type": "choice",
                        "label": ex["context"],
                        "criteria": {
                            "html_text": "Marker is in HTML body text",
                            "html_attr": "Marker is inside a quoted HTML attribute",
                            "html_attr_unquoted": "Marker is in an unquoted attribute",
                            "js_string": "Marker is inside a JavaScript string literal",
                            "js_code": "Marker is in raw JavaScript code context",
                            "dom_html": "Marker appears only after JS execution (DOM sink)",
                            "svg": "Marker is inside an SVG element",
                            "css": "Marker is inside a style block or attribute",
                            "html_comment": "Marker is inside an HTML comment",
                            "template": "Marker is inside a client-side template expression",
                        },
                    },
                    "has_sanitizer": {
                        "type": "noul",
                        "label": not ex["raw_reflected"] and ex["reflected"],
                    },
                },
            })

        # Task 3: STRATEGY — which probe won?
        if ex["winning_probe"] and ex["probe_notes"] and len(ex["probe_notes"]) >= 2:
            records.append({
                "state": {
                    "task": "strategy",
                    "reflection_context": ex["context"],
                    "context_window": ex["context_window"],
                    "has_csp": ex.get("has_csp", False),
                },
                "questions": {
                    "best_probe": {
                        "type": "choice",
                        "label": ex["winning_probe"],
                        "criteria": {note: note for note in ex["probe_notes"]},
                    }
                },
            })

        # Task 4: ESCALATE — what bypass strategy worked?
        if ex["probes_tried"] > 1 and ex["winning_probe"]:
            escalation = _classify_escalation(ex["winning_probe"])
            if escalation != "skip":
                records.append({
                    "state": {
                        "task": "escalate",
                        "reflection_context": ex["context"],
                        "context_window": ex["context_window"][:1000],
                        "probes_tried": ex["probes_tried"],
                        "reflected_count": ex["probes_reflected"],
                        "raw_reflected": ex["raw_reflected"],
                        "probes_encoded": ex["probes_reflected"] > 0 and not ex["raw_reflected"],
                    },
                    "questions": {
                        "escalation": {
                            "type": "choice",
                            "label": escalation,
                            "criteria": {
                                "evasion": "Try OWASP evasion with alternative tags/events",
                                "mxss": "Try mutation XSS (parser differential) payloads",
                                "waf": "Fingerprint and bypass the WAF",
                                "csp_bypass": "Try CSP-specific bypass",
                                "taint": "Use JS taint tracking for indirect flows",
                                "prototype_pollution": "Try prototype pollution to reach a sink",
                                "skip": "No viable path — skip this candidate",
                            },
                        }
                    },
                })

        # Task 5: INTERPRET — ground truth for ambiguous results
        if ex["status"] == "LIKELY" or (ex["reflected"] and not ex["confirmed"]):
            records.append({
                "state": {
                    "task": "interpret",
                    "reflection_context": ex["context"],
                    "context_window": ex["context_window"][:1000],
                    "reflected": ex["reflected"],
                    "raw_reflected": ex["raw_reflected"],
                    "executed": ex["confirmed"],
                },
                "questions": {
                    "exploitable": {
                        "type": "noul",
                        "label": ex["confirmed"] or ex["status"] == "LIKELY",
                        "criteria": {
                            "true": "Exploitable — would execute with interaction or different payload",
                            "false": "Not exploitable — encoding is comprehensive",
                        },
                    },
                },
            })

    Path(output_path).write_text(
        "\n".join(json.dumps(r, separators=(",", ":")) for r in records) + "\n"
    )
    log.info("Exported %d training records (%d examples) to %s",
             len(records), len(examples), output_path)
    return len(records)


def _classify_escalation(probe_note: str) -> str:
    note = probe_note.lower()
    if "evasion" in note or "owasp" in note:
        return "evasion"
    elif "mxss" in note or "mutation" in note or "namespace" in note or "foster" in note:
        return "mxss"
    elif "waf" in note:
        return "waf"
    elif "csp" in note or "bypass" in note:
        return "csp_bypass"
    elif "taint" in note:
        return "taint"
    elif "proto" in note or "pollution" in note:
        return "prototype_pollution"
    return "skip"
