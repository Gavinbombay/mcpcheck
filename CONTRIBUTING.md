# Contributing to mcpcheck

Thank you for your interest in contributing to mcpcheck.

## Workflow

1. Fork the repository and create a short-lived branch from `main` (for example, `feat/your-rule` or `fix/your-bug`).
2. Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and PR titles:
   - `feat:` new conformance checks, lint rules, or CLI options
   - `fix:` bug fixes
   - `perf:` performance improvements
   - `docs:` documentation updates
   - `ci:` CI and release workflow changes
   - `chore:` maintenance and packaging tasks
3. Keep changes focused and add unit, integration, or fixture tests for new behavior.

## Local Checks Before Opening a PR

Run the full verification suite from the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

## Safety and Hygiene Requirements

- Preserve credential and bearer-echo redaction guarantees across JSON, SARIF, and verbose diagnostics.
- Never commit live tokens, private server payloads, private hostnames, or LAN IP literals.
- Keep all tracked text files free of em dashes (`U+2014`) and en dashes (`U+2013`).
- Verify no stray credentials or private paths exist before pushing.
