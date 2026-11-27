# mcpcheck Security Audit

- **Auditor:** Codex Luna (`gpt-6-luna`, `reasoning effort: high`, Cloudflare Security Audit Skill)
- **Audited baseline:** `19d296c5b8be4f16195f5fb7eff45033861a3162` (2026-11-26).
- **Scope:** Full Rust crate (`src/`, `tests/`, `scripts/`, `Cargo.toml`).

## Result

- **open_confirmed:** 0
- **open_needs_validation:** 0
- **verdict:** CLEAN_PASS

## Verified Security Controls

- **Credential redaction**: `--bearer-env` keeps secrets out of argv and shell history; `--header` values are masked as `[R]` in reports; literal, JSON-escaped, percent-encoded, and base64 echoes are scrubbed from verbose traces and diagnostics.
- **Redirect & response bounds**: HTTP redirects are disabled when custom auth headers are set; raw HTTP POST responses (JSON, SSE, errors) are capped at 16 MiB before parsing.
- **Deterministic exit codes & timeouts**: Per-request (`--timeout`) and whole-run (`--suite-timeout`) limits plus graceful `stdin` EOF shutdown before `SIGTERM` prevent hung CI runners.

## Test Verification

- `CARGO_BUILD_JOBS=2 cargo test`: **29 passed, 0 failed, 0 ignored**.
- `cargo fmt --check`: clean.
