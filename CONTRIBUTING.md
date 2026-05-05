# Contributing

## Development Setup

1. Install toolchains: Node.js 20+, Python 3.10+, Rust stable, Go 1.22+.
2. Create a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

3. Install JavaScript dependencies:

```bash
npm ci
```

## Required Validation Before PR

Run all checks locally before opening a pull request:

```bash
npm test
.venv/bin/pytest tests/test_vault.py -q
cargo test -q
(cd sdk/go && go test ./...)
npm run conformance:test
npm run security:audit
npm run deterministic:verify
npm run perf:soak
```

## Security and Dependency Policy

- Do not bypass lockfiles.
- Keep `package-lock.json` and `Cargo.lock` in sync.
- Dependency vulnerabilities at high/critical severity must be fixed before merge.

## Pull Request Guidance

- Keep scope focused and minimal.
- Add or update tests for behavior changes.
- Update README when commands, guarantees, or architecture change.
