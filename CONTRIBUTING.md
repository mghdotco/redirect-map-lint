# Contributing to redirect-map-lint

Contributions, parser fixes, and new lint rules are welcome!

## Development Checks

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Guidelines

- Keep `[dependencies]` empty unless there is a compelling reason.
- Add unit or CLI tests for every parser fix or lint rule.
- Follow standard `rustfmt` formatting.
