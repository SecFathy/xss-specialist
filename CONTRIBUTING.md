# Contributing to xss-specialist

Thank you for considering contributing to xss-specialist.

## Development Setup

```bash
git clone https://github.com/SecFathy/xss-specialist.git
cd xss-specialist
uv sync --group dev
uv run python -m playwright install chromium
uv run pytest tests/ -q
```

## Running Tests

```bash
make test
```

All 174 tests are model-free and network-free. They run on any platform without MLX or PyTorch.

## Code Style

- Follow existing patterns in the codebase
- Keep functions focused and small
- Lazy-import heavy dependencies (MLX, PyTorch) so the core scanner stays lightweight
- Never upgrade a finding to `CONFIRMED` from model confidence -- only the browser oracle does that

## Pull Requests

1. Fork the repo and create a feature branch from `main`
2. Add tests for new functionality
3. Ensure `make test` passes
4. Write a clear PR description explaining what and why

## Security

If you discover a security vulnerability, please report it responsibly. See [SECURITY.md](SECURITY.md).

## Authorized Use

This project assists authorized security testing only. Contributions must not add capabilities for unauthorized testing, autonomous attack on third-party systems, credential theft, data exfiltration, or evasion of scope controls.

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.
