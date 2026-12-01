# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in xss-specialist, please report it responsibly:

1. **Do not** open a public GitHub issue
2. Email **secfathy@proton.me** with a description of the vulnerability
3. Include steps to reproduce if possible
4. Allow reasonable time for a fix before public disclosure

## Scope

Security reports are welcome for:

- Vulnerabilities in the scanner that could allow scope bypass (testing out-of-scope targets)
- Control-plane injection (page content modifying scanner behavior, scope, or training state)
- Bypasses of the authorization gates for external targets
- Issues in the decision API that could leak data or allow unauthorized access
- Dependencies with known vulnerabilities

## Design Principles

The project follows these security principles by design:

- **Scope is sacred.** Every URL is checked before request and after redirect. Scope never auto-expands.
- **The browser is the judge.** Findings are `CONFIRMED` only by browser execution, never by model confidence.
- **No autonomous learning from live findings.** Live results are quarantine-only.
- **Control-plane isolation.** Page content cannot modify scope, budget, oracle logic, or training state.
- **Non-destructive probes.** Probes set a benign JS flag only -- no persistence, credential theft, or exfiltration.

See [`docs/SECURITY_BOUNDARIES.md`](docs/SECURITY_BOUNDARIES.md) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the full security model.
