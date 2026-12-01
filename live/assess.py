"""Top-level authorized live-assessment orchestrator + CLI.

Flow: Scope -> crawl -> map inputs -> assess each candidate (marker -> context -> exec -> oracle ->
finding) -> save evidence + report. Refuses any EXTERNAL (non-loopback) target unless the local
acceptance evaluation has passed (a gate file written by `live.evaluate`). Never auto-expands scope.
Live findings are NOT fed to training — they go only to a quarantine queue.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from urllib.parse import urlparse

from live.crawler import crawl, map_inputs
from live.report import save_assessment
from live.scope import Enforcer, Scope

_ACCEPT_GATE = Path("reports/live_assessments/local_eval/metrics.json")


def _is_loopback(url: str) -> bool:
    h = urlparse(url).hostname or ""
    return h in ("127.0.0.1", "localhost", "::1")


def local_eval_passed() -> bool:
    if not _ACCEPT_GATE.exists():
        return False
    try:
        return bool(json.loads(_ACCEPT_GATE.read_text()).get("ACCEPTED"))
    except Exception:
        return False


def run_assessment(scope: Scope, name: str, *,
                   parallel: int = 0, sarif_path: str = "",
                   callback_host: str = "", callback_port: int = 9090,
                   kev_train_path: str = "",
                   deep_crawl: bool = False, stealth: bool = True) -> dict:
    if not _is_loopback(scope.base_url):
        if not local_eval_passed():
            raise SystemExit("REFUSED: external target requires a PASSED local acceptance evaluation "
                             "(run `python -m live.evaluate`). Not touching an external target.")
        if not scope.authorized_external:
            raise SystemExit("REFUSED: external (non-loopback) target requires explicit per-target "
                             "authorization (Scope.authorized_external=True). Not touching it.")

    cb_server = None
    if callback_host:
        from live.callback import CallbackServer
        cb_server = CallbackServer(host=callback_host, port=callback_port)
        cb_server.start()

    enf = Enforcer(scope)

    if deep_crawl:
        from live.deep_crawler import crawl_deep, map_inputs_deep
        crawl_result = crawl_deep(enf, stealth=stealth)
        candidates = map_inputs_deep(crawl_result)
    else:
        crawl_result = crawl(enf)
        candidates = map_inputs(crawl_result)

    caps = {}
    if kev_train_path:
        caps["kev_training"] = True

    if parallel > 1:
        from live.parallel import assess_target_parallel
        assess_result = assess_target_parallel(candidates, enf, workers=parallel)
    else:
        from live.pipeline import assess_target
        assess_result = assess_target(candidates, enf, caps=caps)

    if cb_server:
        cb_server.stop()

    Path("reports/live_assessments").mkdir(parents=True, exist_ok=True)
    saved = save_assessment(name, scope, enf, crawl_result, candidates, assess_result)
    (Path(saved["dir"]) / "QUARANTINE.txt").write_text(
        "Live findings are for review only. They MUST NOT be used to train the specialist "
        "automatically. Promotion of any knowledge requires the offline verified pipeline.\n")

    if sarif_path:
        from live.sarif import write_sarif
        findings = [r["finding"] for r in assess_result["results"]]
        write_sarif(findings, sarif_path)
        saved["sarif"] = sarif_path

    if kev_train_path and assess_result.get("kev_examples"):
        from live.kev_advisor import export_training_data
        n = export_training_data(assess_result["kev_examples"], kev_train_path)
        saved["kev_training_records"] = n
        saved["kev_training_path"] = kev_train_path

    return saved


def main():
    ap = argparse.ArgumentParser(prog="xss-live",
                                 description="Browser-oracle-authoritative XSS scanner")
    ap.add_argument("--target", required=True, help="target URL to scan")
    ap.add_argument("--name", default="assessment")
    ap.add_argument("--max-depth", type=int, default=3)
    ap.add_argument("--max-requests", type=int, default=300)
    ap.add_argument("--rate", type=float, default=5.0)
    ap.add_argument("--allowed-prefix", action="append", default=[])
    ap.add_argument("--exclude", action="append", default=[])
    ap.add_argument("--authorized-external", action="store_true",
                    help="explicit per-target authorization to test a non-loopback host")
    ap.add_argument("--parallel", type=int, default=0,
                    help="number of parallel workers (0=sequential)")
    ap.add_argument("--sarif", default="",
                    help="write SARIF 2.1.0 report to this path")
    ap.add_argument("--cookies", default="", help="cookie string: name=val; name2=val2")
    ap.add_argument("--cookie-file", default="", help="Netscape/Burp cookie file")
    ap.add_argument("--bearer", default="", help="Bearer token for Authorization header")
    ap.add_argument("--header", default="",
                    help="extra headers: 'Key: Value;; Key2: Value2'")
    ap.add_argument("--callback-host", default="",
                    help="OOB callback server host (enables blind XSS detection)")
    ap.add_argument("--callback-port", type=int, default=9090)
    ap.add_argument("--kev", default="",
                    help="Kev checkpoint path — enables the decision model engine for "
                         "real-time triage, context analysis, strategy, and escalation")
    ap.add_argument("--kev-train", default="",
                    help="export Kev training data to this JSONL path")
    ap.add_argument("--deep", action="store_true",
                    help="use Scrapling deep crawler for comprehensive parameter discovery")
    ap.add_argument("--no-stealth", action="store_true",
                    help="disable stealth mode in deep crawler (use basic HTTP fetcher)")
    a = ap.parse_args()

    # Load Kev model if specified
    if a.kev:
        from live.kev_advisor import load_kev
        load_kev(a.kev)

    auth_cfg = None
    if a.cookies or a.cookie_file or a.bearer or a.header:
        from live.auth import build_auth_config
        domain = urlparse(a.target).hostname or ""
        auth_cfg = build_auth_config(
            cookies=a.cookies, cookie_file=a.cookie_file,
            bearer=a.bearer, header=a.header, domain=domain,
        )

    scope = Scope(base_url=a.target, allowed_prefixes=a.allowed_prefix or None,
                  excluded_paths=a.exclude, max_depth=a.max_depth,
                  max_requests=a.max_requests, rate_limit_rps=a.rate,
                  authorized_external=a.authorized_external)
    if auth_cfg:
        auth_cfg.apply_to_scope(scope)

    saved = run_assessment(scope, a.name, parallel=a.parallel,
                           sarif_path=a.sarif,
                           callback_host=a.callback_host,
                           callback_port=a.callback_port,
                           kev_train_path=a.kev_train,
                           deep_crawl=a.deep,
                           stealth=not a.no_stealth)
    print(json.dumps(saved["summary"], indent=2))
    print("artifacts ->", saved["dir"])
    if saved.get("sarif"):
        print("SARIF ->", saved["sarif"])
    if a.kev_train:
        print("Kev training ->", a.kev_train)


if __name__ == "__main__":
    main()
