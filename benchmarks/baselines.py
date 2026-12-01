"""Baseline comparison harness — run external XSS scanners against LiveBench-v2.

Runs ZAP, Nuclei, and Dalfox against the same 225 cases used by our live pipeline,
scores them with the identical agg() logic, and produces per-tool metrics + a
comparison table.  Tools that aren't installed are skipped gracefully.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from live.testapp_v2 import serve
from xss_specialist.repro import write_json

SPEC_PATH = Path("benchmarks/live_v2/spec.json")
REPORT_ROOT = Path("reports/live_assessments/baselines")
POSITIVE = ("CONFIRMED", "LIKELY")


# ---------------------------------------------------------------------------
# Abstract scanner
# ---------------------------------------------------------------------------

class BaselineScanner(ABC):
    name: str = "unnamed"

    def setup(self) -> None:
        """Called once before the scan loop.  Override for daemon startup etc."""

    def teardown(self) -> None:
        """Called once after the scan loop."""

    @abstractmethod
    def scan(self, url: str, param: str) -> dict[str, Any]:
        """Scan a single URL+param.

        Returns {"vulnerable": bool, "details": str, "raw": <anything>}.
        """

    def available(self) -> bool:
        """Return True if the tool binary / API is reachable."""
        return True


# ---------------------------------------------------------------------------
# ZAP  (OWASP ZAP daemon + REST API)
# ---------------------------------------------------------------------------

class ZAPBaseline(BaselineScanner):
    name = "zap"

    def __init__(self, api_key: str = "baseline", port: int = 8099):
        self._api_key = api_key
        self._port = port
        self._proc: subprocess.Popen | None = None
        self._base: str = f"http://127.0.0.1:{self._port}"

    def available(self) -> bool:
        return shutil.which("zap.sh") is not None or shutil.which("zaproxy") is not None

    def _zap_bin(self) -> str:
        return shutil.which("zap.sh") or shutil.which("zaproxy") or "zap.sh"

    def setup(self) -> None:
        self._proc = subprocess.Popen(
            [self._zap_bin(), "-daemon", "-port", str(self._port),
             "-config", f"api.key={self._api_key}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        # wait for ZAP API to become responsive
        import urllib.request
        for _ in range(60):
            try:
                urllib.request.urlopen(
                    f"{self._base}/JSON/core/view/version/?apikey={self._api_key}",
                    timeout=2,
                )
                return
            except Exception:
                time.sleep(1)
        raise RuntimeError("ZAP daemon did not start within 60 s")

    def teardown(self) -> None:
        if self._proc:
            try:
                import urllib.request
                urllib.request.urlopen(
                    f"{self._base}/JSON/core/action/shutdown/?apikey={self._api_key}",
                    timeout=5,
                )
            except Exception:
                self._proc.terminate()
            self._proc.wait(timeout=10)
            self._proc = None

    def scan(self, url: str, param: str) -> dict[str, Any]:
        import urllib.request
        api = self._base

        # active-scan the single URL
        req_url = (f"{api}/JSON/ascan/action/scan/"
                   f"?apikey={self._api_key}&url={url}&recurse=false")
        resp = json.loads(urllib.request.urlopen(req_url, timeout=30).read())
        scan_id = resp.get("scan", "0")

        # poll until done (per-URL scans are fast)
        for _ in range(120):
            status_url = (f"{api}/JSON/ascan/view/status/"
                          f"?apikey={self._api_key}&scanId={scan_id}")
            st = json.loads(urllib.request.urlopen(status_url, timeout=10).read())
            if int(st.get("status", "0")) >= 100:
                break
            time.sleep(0.5)

        # fetch XSS alerts
        alerts_url = (f"{api}/JSON/alert/view/alerts/"
                      f"?apikey={self._api_key}&baseurl={url}&riskId=3")
        alerts = json.loads(urllib.request.urlopen(alerts_url, timeout=10).read())
        xss_alerts = [a for a in alerts.get("alerts", [])
                      if "cross-site scripting" in a.get("name", "").lower()
                      or "xss" in a.get("name", "").lower()]
        return {"vulnerable": len(xss_alerts) > 0,
                "details": f"{len(xss_alerts)} XSS alert(s)",
                "raw": xss_alerts}


# ---------------------------------------------------------------------------
# Nuclei
# ---------------------------------------------------------------------------

class NucleiBaseline(BaselineScanner):
    name = "nuclei"

    def available(self) -> bool:
        return shutil.which("nuclei") is not None

    def scan(self, url: str, param: str) -> dict[str, Any]:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as f:
            out_path = f.name

        try:
            subprocess.run(
                ["nuclei", "-u", url, "-tags", "xss", "-jsonl", "-o", out_path,
                 "-silent", "-no-update-check"],
                capture_output=True, text=True, timeout=60,
            )
            findings = []
            out_file = Path(out_path)
            if out_file.exists():
                for line in out_file.read_text().splitlines():
                    if line.strip():
                        try:
                            findings.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
            return {"vulnerable": len(findings) > 0,
                    "details": f"{len(findings)} nuclei finding(s)",
                    "raw": findings}
        except FileNotFoundError:
            return {"vulnerable": False, "details": "nuclei not found", "raw": None}
        except subprocess.TimeoutExpired:
            return {"vulnerable": False, "details": "nuclei timeout", "raw": None}
        finally:
            Path(out_path).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Dalfox
# ---------------------------------------------------------------------------

class DalfoxBaseline(BaselineScanner):
    name = "dalfox"

    def available(self) -> bool:
        return shutil.which("dalfox") is not None

    def scan(self, url: str, param: str) -> dict[str, Any]:
        target = f"{url}{'&' if '?' in url else '?'}{param}=FUZZ"
        try:
            proc = subprocess.run(
                ["dalfox", "url", target, "--silence", "--format", "json",
                 "--no-color", "--no-spinner"],
                capture_output=True, text=True, timeout=60,
            )
            findings = []
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    findings.append(json.loads(line))
                except json.JSONDecodeError:
                    if "POC" in line or "Verified" in line.title():
                        findings.append({"raw_line": line})
            return {"vulnerable": len(findings) > 0,
                    "details": f"{len(findings)} dalfox finding(s)",
                    "raw": findings}
        except FileNotFoundError:
            return {"vulnerable": False, "details": "dalfox not found", "raw": None}
        except subprocess.TimeoutExpired:
            return {"vulnerable": False, "details": "dalfox timeout", "raw": None}


# ---------------------------------------------------------------------------
# Scoring  (identical to livebench agg)
# ---------------------------------------------------------------------------

def _agg(subset: list[dict]) -> dict:
    tp = sum(r["predicted_positive"] and r["gt_vulnerable"] for r in subset)
    fp = sum(r["predicted_positive"] and not r["gt_vulnerable"] for r in subset)
    fn = sum(not r["predicted_positive"] and r["gt_vulnerable"] for r in subset)
    tn = sum(not r["predicted_positive"] and not r["gt_vulnerable"] for r in subset)
    nv, ns = tp + fn, fp + tn
    return {"n": len(subset), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": tp / (tp + fp) if (tp + fp) else None,
            "recall": tp / nv if nv else None,
            "fpr": fp / ns if ns else None, "fnr": fn / nv if nv else None}


def _score(rows: list[dict], spec: list[dict]) -> dict:
    overall = _agg(rows)
    nm = [r for r in rows if r["category"] == "sanitizer_nearmiss"]
    overall["nearmiss_cases"] = len(nm)
    overall["nearmiss_leakage"] = (
        sum(not r["predicted_positive"] for r in nm) / len(nm)) if nm else None
    by_context = {k: _agg([r for r in rows if r["context"] == k])
                  for k in sorted({r["context"] for r in rows})}
    by_class = {k: _agg([r for r in rows if r["xss_class"] == k])
                for k in sorted({r["xss_class"] for r in rows})}
    by_category = {k: _agg([r for r in rows if r["category"] == k])
                   for k in sorted({r["category"] for r in rows})}
    return {"overall": overall, "by_context": by_context,
            "by_xss_class": by_class, "by_category": by_category}


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

ALL_SCANNERS: list[type[BaselineScanner]] = [ZAPBaseline, NucleiBaseline, DalfoxBaseline]


def run_baselines(
    port: int = 8098,
    tools: list[str] | None = None,
    max_per_tool_s: float = 1800,
) -> dict[str, dict]:
    """Run each available baseline against the LiveBench-v2 test app.

    Returns {tool_name: {"metrics": ..., "rows": [...]}}.
    """
    spec_data = json.loads(SPEC_PATH.read_text())
    cases = spec_data["cases"]

    scanners = []
    for cls in ALL_SCANNERS:
        s = cls()
        if tools and s.name not in tools:
            continue
        if not s.available():
            print(f"[baselines] {s.name}: not installed, skipping")
            continue
        scanners.append(s)

    if not scanners:
        print("[baselines] no scanners available — install zap / nuclei / dalfox")
        return {}

    srv = serve(port=port)
    time.sleep(0.4)
    base_url = f"http://127.0.0.1:{port}"

    results: dict[str, dict] = {}
    try:
        for scanner in scanners:
            print(f"[baselines] running {scanner.name} on {len(cases)} cases ...")
            try:
                scanner.setup()
            except Exception as e:
                print(f"[baselines] {scanner.name} setup failed: {e}")
                continue

            rows = []
            t0 = time.time()
            skipped = 0
            try:
                for c in cases:
                    if time.time() - t0 > max_per_tool_s:
                        print(f"[baselines] {scanner.name}: time limit reached")
                        break
                    url = base_url + c["path"]
                    if c["delivery"] == "query":
                        url += "?q=test"
                    param = "q"
                    try:
                        result = scanner.scan(url, param)
                    except Exception as e:
                        result = {"vulnerable": False, "details": f"error: {e}", "raw": None}
                        skipped += 1

                    rows.append({
                        "path": c["path"],
                        "predicted_positive": result["vulnerable"],
                        "gt_vulnerable": c["vulnerable"],
                        "context": c["context"],
                        "xss_class": c["xss_class"],
                        "category": c["category"],
                        "details": result["details"],
                    })
            finally:
                runtime = time.time() - t0
                scanner.teardown()

            metrics = _score(rows, cases)
            metrics["tool"] = scanner.name
            metrics["n"] = len(rows)
            metrics["runtime_s"] = round(runtime, 1)
            metrics["runtime_per_case_s"] = round(runtime / max(1, len(rows)), 2)
            metrics["skipped"] = skipped
            metrics["spec_sha256"] = spec_data.get("sha256", spec_data.get("cases", [{}])[0].get("path", ""))

            out_dir = REPORT_ROOT / scanner.name
            out_dir.mkdir(parents=True, exist_ok=True)
            write_json(out_dir / "metrics.json", metrics)
            (out_dir / "rows.jsonl").write_text(
                "\n".join(json.dumps(r) for r in rows) + "\n")

            results[scanner.name] = {"metrics": metrics, "rows": rows}
            o = metrics["overall"]
            print(f"  {scanner.name}: n={len(rows)} P={_fmt(o.get('precision'))} "
                  f"R={_fmt(o.get('recall'))} FPR={_fmt(o.get('fpr'))} "
                  f"({runtime:.1f}s, {skipped} skipped)")
    finally:
        srv.shutdown()

    return results


def _fmt(v: float | None) -> str:
    return f"{v:.3f}" if v is not None else "N/A"


# ---------------------------------------------------------------------------
# Comparison table
# ---------------------------------------------------------------------------

def comparison_table(
    our_metrics: dict,
    baseline_results: dict[str, dict],
) -> str:
    """Markdown table comparing xss-specialist against baseline tools."""
    rows = []
    # our tool first
    o = our_metrics["overall"]
    rows.append({
        "tool": "xss-specialist",
        "precision": o.get("precision"),
        "recall": o.get("recall"),
        "fpr": o.get("fpr"),
        "fnr": o.get("fnr"),
        "nearmiss_leakage": o.get("nearmiss_leakage"),
        "runtime_s": our_metrics.get("runtime_s"),
        "n": our_metrics.get("n"),
    })
    for name, data in baseline_results.items():
        bo = data["metrics"]["overall"]
        rows.append({
            "tool": name,
            "precision": bo.get("precision"),
            "recall": bo.get("recall"),
            "fpr": bo.get("fpr"),
            "fnr": bo.get("fnr"),
            "nearmiss_leakage": bo.get("nearmiss_leakage"),
            "runtime_s": data["metrics"].get("runtime_s"),
            "n": data["metrics"].get("n"),
        })

    header = "| Tool | N | Precision | Recall | FPR | FNR | Near-miss Leak | Runtime (s) |"
    sep    = "|------|---|-----------|--------|-----|-----|----------------|-------------|"
    lines = [header, sep]
    for r in rows:
        lines.append(
            f"| {r['tool']} | {r['n']} | {_fmt(r['precision'])} | {_fmt(r['recall'])} "
            f"| {_fmt(r['fpr'])} | {_fmt(r['fnr'])} | {_fmt(r['nearmiss_leakage'])} "
            f"| {_fmt(r['runtime_s'])} |"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Run baseline XSS scanners against LiveBench-v2")
    parser.add_argument("--tools", nargs="*", help="Only run these tools (zap, nuclei, dalfox)")
    parser.add_argument("--port", type=int, default=8098)
    args = parser.parse_args()

    results = run_baselines(port=args.port, tools=args.tools)

    if results:
        # load our own metrics for comparison
        our_path = Path("reports/live_assessments/livebench_v2/metrics.json")
        if our_path.exists():
            our = json.loads(our_path.read_text())
            table = comparison_table(our, results)
            print("\n" + table)
            (REPORT_ROOT / "comparison.md").write_text(table + "\n")
            print(f"\nComparison saved to {REPORT_ROOT / 'comparison.md'}")
        else:
            print("\nRun livebench first to generate our metrics for comparison.")
    else:
        print("No baseline results to compare.")
