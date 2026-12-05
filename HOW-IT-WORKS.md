# How mcpcheck Works

## Overview

`mcpcheck` is a single-binary, read-only Rust conformance tester and metadata/schema security linter for Model Context Protocol (MCP) servers. It connects to a target server over `stdio` or Streamable HTTP, executes up to 13 protocol conformance checks (`MCP-*`) and 3 security lint rules (`LINT-*`), redacts any echoed credentials, and emits terminal, `mcpcheck-report/v1` JSON, or SARIF 2.1.0 output.

## Step-by-Step Execution Flow

1. **CLI parsing and rule selection (`src/cli.rs`)**: Validates mutually exclusive target flags (`--stdio` vs `--http`), auth flags (`--bearer-env`, `--header`), timeouts (`--timeout`, `--suite-timeout`), and rule filters (`--only`, `--skip`, `--no-lint`). `--list-rules` prints all 16 rule IDs offline and exits `0`.
2. **Transport setup (`src/transport/`)**:
   - **`stdio` (`src/transport/stdio.rs`)**: Spawns the target process directly via argv (no shell interpolation; use repeatable `--arg` for verbatim arguments) and manages newline-delimited JSON-RPC framing with bounded EOF shutdown (`--shutdown-grace-ms`, default `1000ms`) before `SIGTERM`.
   - **Streamable HTTP (`src/transport/http.rs`)**: Uses `reqwest` with `rustls`, enforces a `16 MiB` response body cap on JSON, SSE, and error bodies, and disables HTTP redirects whenever custom headers or `--bearer-env` are configured.
3. **Profile resolution (`src/profile.rs`)**:
   - `modern` (`2026-07-28`, default): Runs stateless per-request `_meta`, `server/discover`, `resultType`/`CacheableResult`, and SEP-2243 HTTP header checks while forbidding `Mcp-Session-Id` and server-initiated requests.
   - `compat` (`2025-11-25`): Runs legacy `initialize` + `notifications/initialized` handshake checks.
   - `auto`: Probes `server/discover` first and falls back to `compat` if the server does not implement the modern profile.
4. **Conformance suite (`src/checks/`)**: Executes lifecycle, capability parity (`MCP-CAP-01`), paginated `tools/list` JSON Schema validation (`MCP-TOOLS-01`), resources and templates (`MCP-RES-01`), prompts (`MCP-PROMPT-01`), JSON-RPC error envelopes (`MCP-ERR-01`), timeouts (`MCP-TIME-01`), and transport framing (`MCP-STDIO-01`, `MCP-HTTP-01`).
5. **Security linting (`src/lint/`)**: Scans fetched tool/resource/prompt metadata and schemas for prompt-injection phrases (`LINT-INJECT-01`), hidden/bidi/control Unicode (`LINT-UNICODE-01`), and oversized descriptions or deeply nested schemas (`LINT-SIZE-01`).
6. **Credential redaction and reporting (`src/report/`)**: Masks configured header values as `[R]` and scrubs literal, JSON-escaped, percent-encoded, and base64 credential echoes from verbose traces and reports before writing terminal, `--json`, or `--sarif` output (to `stdout` or `--output <PATH>`).

## Key Limits and Defaults

| Setting | Flag | Default |
| --- | --- | --- |
| Protocol profile | `--profile` | `modern` (`2026-07-28`) |
| Per-request timeout | `--timeout` | `5000 ms` (`50..=300000`) |
| Whole-run wall-clock timeout | `--suite-timeout` | `30000 ms` |
| Pagination cap | `--max-pages` | `20` pages per list endpoint |
| HTTP response size cap | Built-in | `16 MiB` raw body limit |
| `LINT-SIZE-01` error limits | `--max-description-bytes` / `--max-schema-bytes` / `--max-schema-depth` / `--max-subschemas` / `--max-total-tools-bytes` | `8192 B` / `65536 B` / `16` / `256` / `524288 B` |

## Exit Codes and Diagnostics

Exit code precedence is deterministic (`64 > 3 > 1 > 2 > 0`):

- `0`: All selected conformance checks passed (or skipped) and zero lint `error` findings (`warn` allowed unless `--deny-warnings`).
- `1`: One or more `MCP-*` conformance checks failed.
- `2`: All conformance checks passed, with one or more `LINT-*` errors (or warnings under `--deny-warnings`).
- `3`: Transport failure, connection error, child crash, HTTP response over `16 MiB`, or timeout exceeded.
- `64`: Invalid CLI usage, missing or malformed `--bearer-env` value, invalid URL, or unknown rule ID.
- Pass `--verbose` to emit redacted wire-level diagnostic traces to `stderr`.

## Common Failure Modes

- **Invalid or missing bearer env var**: Passing `--bearer-env` when the environment variable is unset, empty, or contains whitespace/control characters exits immediately with code `64`. Combining `--bearer-env` with an explicit `Authorization` header is also rejected.
- **Unexpected redirects on authenticated HTTP**: Redirects are intentionally blocked when custom headers are set; point `--http` directly at the canonical endpoint URL.
- **Legacy server tested under default profile**: Servers implementing `2025-11-25` fail `MCP-DISC-01` under the default `modern` profile. Pass `--profile compat` or `--profile auto`.
- **Stdout pollution on `stdio` servers**: Writing non-JSON-RPC log lines to `stdout` fails `MCP-STDIO-01`; target servers must direct logs to `stderr`.
