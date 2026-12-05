# Changelog

All notable changes to mcpcheck are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Zero-compile release packaging via `dist-workspace.toml`, `.github/workflows/release.yml` (macOS `arm64`/`x86_64`, Linux `x86_64`, and Windows `x86_64` archives, SHA-256 checksums, shell/PowerShell installers, and Homebrew tap automation), and `[package.metadata.binstall]` in `Cargo.toml`.
- Community governance files: `CHANGELOG.md`, `CONTRIBUTING.md`, root `SECURITY.md`, GitHub issue forms (`bug_report.yml`, `benchmark_receipt.yml`, `feature_request.yml`), and `PULL_REQUEST_TEMPLATE.md`.
- Top-of-fold 3-command quickstart install and thin CLI usage snippet in `README.md`.

## [0.1.0] - 2026-11-26

### Added
- Single-binary Rust MCP conformance tester and security linter supporting `stdio` and Streamable HTTP transports.
- 13 protocol conformance checks (`MCP-*`) and 3 metadata/schema security lints (`LINT-*`) across `modern` (`2026-07-28`), `compat` (`2025-11-25`), and `auto` profiles.
- Terminal, JSON v1, and SARIF 2.1.0 reporting with `--bearer-env` credential redaction across literal, JSON-escaped, percent-encoded, and base64 encodings.
- Deterministic exit codes (`0`, `1`, `2`, `3`, `64`), 29 automated unit/integration/E2E tests, and `HOW-IT-WORKS.md` architecture guide.

[Unreleased]: https://github.com/Gavinbombay/mcpcheck/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Gavinbombay/mcpcheck/releases/tag/v0.1.0
