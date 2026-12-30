# Contributing

Thank you for contributing to `custody-taint`.

## Development Setup

Run these commands to build the Rust worker and install test tools:

```bash
pip install -e ".[dev]"
cargo build --release --manifest-path rust/Cargo.toml
cp rust/target/release/custody-taint-worker src/custody_taint/_bin/custody-taint-worker
chmod +x src/custody_taint/_bin/custody-taint-worker
```

## Verification Gates

Run every check before opening a pull request:

```bash
cargo test --manifest-path rust/Cargo.toml
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
pytest -W error -q
ruff check src tests
mypy --strict src
custody-taint-mcp --self-test
```

## Engineering Rules

- Keep `[project].dependencies` empty (`[]`) in `pyproject.toml`.
- Keep `[dependencies]` empty in `rust/Cargo.toml` and keep `#![forbid(unsafe_code)]` enabled.
- Maintain exact 1:1 canonical JSON and SHA-256 receipt parity between Rust and `--no-rust`.
- Keep cyclomatic complexity at or below 10 per function with zero circular imports.
