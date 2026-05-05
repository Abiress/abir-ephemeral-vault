# Publishing Guide

## Python Package

1. Build source and wheel distributions:

```bash
.venv/bin/python -m pip install build
.venv/bin/python -m build
```

2. Upload to PyPI:

```bash
.venv/bin/python -m pip install twine
.venv/bin/python -m twine upload dist/*
```

## Rust Crate

1. Verify crate metadata and package:

```bash
cargo package
cargo publish --dry-run
```

2. Publish:

```bash
cargo publish
```

## Pre-Publish Checklist

- All tests pass across Python, Rust, Go, and JavaScript.
- Conformance tests pass.
- Dependency and lockfile audit passes.
- Deterministic verification passes.
- README and governance docs are up to date.
