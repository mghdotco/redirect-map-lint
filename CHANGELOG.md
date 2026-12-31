# Changelog

## v1.0.1 — 2026-12-31

### Fixed

- Preserve URL fragments (`#...`) inside Nginx redirect targets while still stripping whitespace-preceded `#` comments.
- Parse Nginx `location` modifiers `~`, `~*`, and `^~` in addition to `=`.
- Clear destination strings for Apache terminal status directives (`404`/`410`/`451`) even when extra tokens follow the source path.

## v1.0.0 — 2026-12-25

Initial release of **redirect-map-lint**.

- Zero-dependency Rust CLI and library supporting `_redirects`, CSV, Apache `.htaccess` (including `Redirect 410`/`gone`), and Nginx redirect configs.
- Lint checks for loops, self-redirects, chains, duplicates, invalid status codes, unsafe schemes, open redirects, host allowlists, wildcard shadowing, trailing-slash conflicts, and temporary redirects.
- Built-in chain flattener (`--flatten`) and hop-by-hop path simulator (`--test`) with `:splat` support.
- `text`, `json`, and `github` Actions annotation outputs plus `--strict` mode.
