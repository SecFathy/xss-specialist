"""Live XSS assessment system — browser-oracle-authoritative scanning."""

from live.assess import run_assessment
from live.findings import Finding
from live.scope import Enforcer, Scope

__all__ = ["run_assessment", "Finding", "Scope", "Enforcer"]

# Lazy imports for new subsystems — avoid loading heavy deps at import time
def __getattr__(name):
    if name == "CallbackServer":
        from live.callback import CallbackServer
        return CallbackServer
    if name == "findings_to_sarif":
        from live.sarif import findings_to_sarif
        return findings_to_sarif
    if name == "build_auth_config":
        from live.auth import build_auth_config
        return build_auth_config
    if name == "assess_target_parallel":
        from live.parallel import assess_target_parallel
        return assess_target_parallel
    raise AttributeError(f"module 'live' has no attribute {name!r}")
