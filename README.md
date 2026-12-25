# redirect-map-lint

**Zero-dependency Rust CLI and library to lint, flatten, and simulate HTTP redirect maps across Netlify/Cloudflare `_redirects`, CSV, Apache `.htaccess`, and Nginx configs.**

[![CI](https://github.com/mghdotco/redirect-map-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/mghdotco/redirect-map-lint/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Rust 1.75+](https://img.shields.io/badge/Rust-1.75%2B-orange.svg)](https://www.rust-lang.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-22c55e.svg)](#features)

Built and maintained by **[MGH.CO](https://mghdotco.ir)** — Custom web development, technical SEO, Core Web Vitals, and AI-search (GEO/AEO) optimization.

## Why?

Site migrations and refactors routinely ship broken redirect maps: multi-hop chains that waste crawl budget, redirect loops that take pages offline, wildcard rules placed above specific URLs, conflicting duplicate entries, or unsafe open redirects. `redirect-map-lint` validates your rules locally or in CI with zero external crate dependencies.

## Features

- **Zero dependencies** — pure Rust standard library, instant compilation.
- **Multi-format parsing** (with auto-detection):
  - Netlify / Cloudflare Pages `_redirects`
  - CSV (`source,destination,status` with quoted field support)
  - Apache `.htaccess` (`Redirect`, `RedirectPermanent`, `RedirectTemp`, `RedirectMatch`, `410`/`gone`)
  - Nginx (`rewrite ... permanent|redirect;` and `location` + `return`)
- **Actionable lint rules**: `self-redirect`, `redirect-loop`, `redirect-chain`, `duplicate-source`, `invalid-status`, `unsafe-scheme`, `open-redirect`, `disallowed-host`, `wildcard-shadowing`, `trailing-slash-conflict`, `missing-leading-slash`, `missing-destination`, `prefer-permanent`, and `fragment-in-destination`.
- **Chain flattener (`--flatten`)** — outputs direct, chain-free `_redirects` rules.
- **Path simulator (`--test <path>`)** — traces exact hop-by-hop resolution including `:splat` wildcards.
- **CI-ready outputs** — `text`, `json`, and `github` (GitHub Actions annotations), plus `--strict`.

## Quick Start

```bash
# Build from source
git clone https://github.com/mghdotco/redirect-map-lint.git
cd redirect-map-lint
cargo build --release

# Lint a clean redirect map strictly
./target/release/redirect-map-lint --strict examples/valid._redirects

# Detect loops, chains, open redirects, and emit JSON
./target/release/redirect-map-lint --output json examples/issues._redirects

# Flatten redirect chains directly to final destinations
./target/release/redirect-map-lint --flatten examples/sample.csv

# Simulate how a request path resolves
./target/release/redirect-map-lint --test /old-blog/rust examples/valid._redirects

# GitHub Actions annotations with host allowlist and permanent-redirect check
./target/release/redirect-map-lint \
  --output github \
  --prefer-permanent \
  --allowed-hosts mghdotco.ir \
  _redirects
```

## CLI Options

| Option | Description |
| --- | --- |
| `--format-in <auto\|redirects\|csv\|htaccess\|nginx>` | Input syntax (default: `auto`) |
| `--output <text\|json\|github>` | Report format (default: `text`) |
| `--strict` | Treat warnings as failures (exit code `1`) |
| `--prefer-permanent` | Warn when `302` or `307` temporary redirects are used |
| `--allowed-hosts <h1,h2>` | Flag absolute redirects targeting hosts outside the allowlist |
| `--flatten` | Print chain-free `_redirects` rules |
| `--test <path>` | Trace how an incoming URL path resolves |
| `-h, --help` | Print help |
| `-v, --version` | Print version |

**Exit codes:** `0` valid (or no loop in `--test`), `1` lint failure or loop detected, `2` CLI usage or file I/O error.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

[MIT](./LICENSE) © 2026 [MGH.CO](https://mghdotco.ir) — Technical SEO, site migration, Core Web Vitals, and GEO/AEO services at [mghdotco.ir/audit](https://mghdotco.ir/audit/).
