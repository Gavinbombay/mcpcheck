<p align="center"><img src="docs/assets/mcpcheck-mark.svg" alt="mcpcheck mark" width="88"></p>

# mcpcheck

### Conformance and security for MCP.

[![License: MIT](docs/badges/license.svg)](LICENSE) [![Tests: 29 passed](docs/badges/build.svg)](#quickstart) [![Security Audit: CLEAN PASS](docs/badges/audit.svg)](AUDIT.md)

![mcpcheck precision optical prism waveform inspection](docs/assets/mcpcheck-hero.png)

**`mcpcheck` is a single-binary, zero-runtime-dependency Rust conformance tester and security linter for Model Context Protocol (MCP) servers (`16` rules across `stdio` and Streamable HTTP, sub-second CI execution, JSON v1 and SARIF 2.1.0 output).**

### 3-Command Quickstart

```sh
# Install via Homebrew, cargo-binstall, or the release shell installer
brew install gavinbombay/tap/mcpcheck
# or: cargo binstall mcpcheck
# or: curl -fsSL https://github.com/Gavinbombay/mcpcheck/releases/latest/download/mcpcheck-installer.sh | sh

# Lint a local stdio MCP server or an authenticated Streamable HTTP endpoint
mcpcheck --stdio "./my-mcp-server" --json
mcpcheck --http https://example.com/mcp --bearer-env MCP_TOKEN --sarif --output mcpcheck.sarif
```

[For AI agents](#for-ai-agents) · [Architecture](#architecture) · [Quickstart](#quickstart) · [Security notes](docs/SECURITY.md) · [Security audit](AUDIT.md)

## For AI agents

Run `mcpcheck` in CI or before registering a new MCP tool server to validate protocol compliance and detect prompt-injection or oversized-schema risks:

```sh
# List all 16 rules offline as JSON
mcpcheck --list-rules --json

# Test a local stdio MCP server and emit structured JSON
mcpcheck --stdio "./my-mcp-server" --json

# Test an authenticated Streamable HTTP endpoint without leaking the token to argv
mcpcheck --http https://example.com/mcp --bearer-env MCP_TOKEN --profile auto --sarif --output mcpcheck.sarif
```

## Architecture

```mermaid
flowchart LR
    CLI["mcpcheck CLI"] -->|"--stdio (argv, no shell)"| Stdio["Local MCP Server"]
    CLI -->|"--http + --bearer-env (16 MiB cap)"| Http["Streamable HTTP MCP Server"]
    Stdio --> Suite["16 Rules (MCP-* Conformance + LINT-* Security)"]
    Http --> Suite
    Suite --> Redact["Credential & Echo Redactor"]
    Redact --> Out["Terminal / JSON (v1) / SARIF 2.1.0"]
```

`mcpcheck` is a non-interactive, read-only Model Context Protocol (MCP) server conformance checker and metadata/schema security linter built in Rust.

It validates servers against the pinned **`2026-07-28`** MCP specification (`--profile modern`, default) and the **`2025-11-25`** handshake-era specification (`--profile compat`), or auto-detects the server era (`--profile auto`), over both `stdio` and Streamable HTTP transports.

## Installation

Install locally from a checked-out repository root:

```bash
cargo install --path . --locked --offline
```

For check-only local verification (formatting, clippy, unit/integration/E2E tests):

```bash
./scripts/check-local.sh
```

## Quick Start

```bash
# Check a local stdio MCP server (modern 2026-07-28 profile)
mcpcheck --stdio "./target/debug/my-mcp-server"

# Pass arguments verbatim (safe for paths containing spaces)
mcpcheck --stdio "/opt/my server/bin/mcpd" --arg "--port-free" --profile auto

# Check a Streamable HTTP endpoint and emit JSON report v1
mcpcheck --http http://127.0.0.1:8080/mcp --timeout 3000 --json

# Check a legacy 2025-11-25 server and write a SARIF 2.1.0 report for CI
mcpcheck --http http://198.51.100.10:8080/mcp --profile compat --sarif --output mcpcheck.sarif

# Run selected checks/lints and fail on warnings
mcpcheck --stdio "./my-server" --only MCP-PIN-01,MCP-TOOLS-01,LINT-INJECT-01 --deny-warnings

# List all 16 supported check and lint rule IDs offline
mcpcheck --list-rules --json
```

## CLI Flags

| Flag | Description | Default |
|---|---|---|
| `--stdio <COMMAND>` | Spawn MCP server subprocess via `stdio` (POSIX word-split unless `--arg` is given) | - |
| `--arg <ARG>` | Repeatable verbatim argument appended to `--stdio <EXECUTABLE>` | - |
| `--http <URL>` | Connect to Streamable HTTP MCP endpoint (`http://` or `https://`) | - |
| `--bearer-env <ENV_VAR>` | Send `Authorization: Bearer` using the named environment variable | - |
| `--header <NAME:VALUE>` | Repeatable custom HTTP header (values redacted as `[R]` in reports) | - |
| `--profile <PROFILE>` | Protocol profile: `modern` (`2026-07-28`), `compat` (`2025-11-25`), or `auto` | `modern` |
| `--timeout <MS>` | Per-request timeout in ms (`50..=300000`) | `5000` |
| `--suite-timeout <MS>` | Whole-run wall-clock timeout in ms (`>= 50`) | `30000` |
| `--shutdown-grace-ms <MS>` | Wait after closing `stdio` `stdin` before `SIGTERM` | `1000` |
| `--max-pages <N>` | Maximum pagination pages per list endpoint (`>= 1`) | `20` |
| `--only <IDS>` | Comma-separated or repeatable allowlist of `MCP-*` / `LINT-*` IDs | all |
| `--skip <IDS>` | Comma-separated or repeatable denylist of `MCP-*` / `LINT-*` IDs | none |
| `--no-lint` | Disable all `LINT-*` rules | `false` |
| `--deny-warnings` | Promote conformance `WARN` notes and lint `warn` findings to exit code `2` | `false` |
| `--list-rules` | Print all 16 `MCP-*` and `LINT-*` rules and exit `0` offline | `false` |
| `--max-description-bytes <B>` | `LINT-SIZE-01` error limit for a single description/instructions string | `8192` |
| `--max-schema-bytes <B>` | `LINT-SIZE-01` error limit for a single serialized schema | `65536` |
| `--max-schema-depth <D>` | `LINT-SIZE-01` error limit for JSON Schema nesting depth | `16` |
| `--max-subschemas <N>` | `LINT-SIZE-01` error limit for subschema/property count | `256` |
| `--max-total-tools-bytes <B>` | `LINT-SIZE-01` error limit for aggregate `tools/list` bytes | `524288` |
| `--json` | Emit `mcpcheck-report/v1` JSON to `stdout` | `false` |
| `--sarif` | Emit SARIF 2.1.0 JSON to `stdout` | `false` |
| `--sarif-artifact-uri <URI>` | Relative artifact URI for SARIF `physicalLocation` | `mcp-server.json` |
| `--output <PATH>` | Write report to `<PATH>` instead of `stdout` | `stdout` |
| `--verbose` | Emit wire-level diagnostic trace to `stderr` | `false` |

## Authenticated HTTP

Supply the bearer credential through an environment variable populated by your secret manager or shell, then pass only its name:

```sh
mcpcheck --http https://example.com/mcp --bearer-env MCP_TOKEN --profile auto
```

The variable must be set to a nonempty token without whitespace or control characters. Missing or invalid values return usage exit code 64. Do not combine `--bearer-env` with an explicit Authorization header. Both auth flags require `--http`.

`--header 'Name: Value'` can be repeated for additional HTTP headers. All configured header values are masked as `[R]` in report metadata, including Authorization, Cookie and X-API-Key. Configured values and bare credentials are also redacted from verbose traces and report diagnostics if echoed by the peer. Credentials passed directly to `--header` can still be visible in process arguments or shell history; prefer `--bearer-env` for bearer credentials. Redirects are not followed when custom headers are configured.

Redaction covers literal, JSON-escaped, percent-encoded, and standard or URL-safe base64 echoes (with or without padding). Raw HTTP POST responses, including JSON, SSE and error bodies, are limited to 16 MiB before parsing; larger responses return transport exit code 3.

## Protocol Profiles

- **`--profile modern` (alias `2026-07-28`, default)**: Enforces stateless per-request `_meta` (`io.modelcontextprotocol/protocolVersion`, `clientCapabilities`, `clientInfo`), mandatory `server/discover`, `resultType` + `CacheableResult` (`ttlMs`, `cacheScope`) on complete list, discover, and `resources/read` results, SEP-2243 HTTP headers (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`), prohibition of `Mcp-Session-Id` and server-initiated requests, and `-32602` for a missing resource. When resources are advertised and at least one resource is listed, the modern suite reads the first listed uri. `MCP-INIT-01` is marked `SKIP`.
- **`--profile compat` (alias `2025-11-25`)**: Runs the handshake-era suite (`initialize` + `notifications/initialized`), echoes optional `Mcp-Session-Id`, allows omitted `resultType`/`ttlMs`/`cacheScope`, and accepts `-32002` or `-32602` on missing resources. `MCP-DISC-01`, `MCP-META-01`, and `MCP-CACHE-01` are marked `SKIP`.
- **`--profile auto`**: Probes with `server/discover` first; locks onto `modern` if `DiscoverResult` or `-32020`/`-32021`/`-32022` returns, otherwise falls back to `compat` via `initialize`.

## Conformance Checks (`13` Rules)

| Check ID | Scope | Summary |
|---|---|---|
| `MCP-PIN-01` | `modern`, `compat` | Protocol version negotiation (`2026-07-28` / `2025-11-25`) and `-32022` `UnsupportedProtocolVersion` probe |
| `MCP-DISC-01` | `modern` | Mandatory `server/discover` RPC and `DiscoverResult` shape |
| `MCP-META-01` | `modern` | Stateless per-request `_meta` enforcement (`-32602`), SEP-2243 HTTP header mismatch (`-32020`), and reserved `_meta` keys |
| `MCP-INIT-01` | `compat` | Legacy `initialize` handshake and silent / `202 Accepted` `notifications/initialized` |
| `MCP-CACHE-01` | `modern` | `resultType` (`complete` / `input_required`), `ttlMs >= 0`, `cacheScope` (`public` / `private`) on list, discover, and a complete `resources/read` of the first listed resource, plus pagination parity |
| `MCP-CAP-01` | `modern`, `compat` | Declared `capabilities` match implemented RPC endpoints; undeclared endpoints reject with `-32601` |
| `MCP-TOOLS-01` | `modern`, `compat` | `tools/list` pagination, offline JSON Schema 2020-12 / Draft-07 validation, `x-mcp-header` rules, `https:`/`data:` icon URIs |
| `MCP-RES-01` | `modern`, `compat` | `resources/list` and `resources/templates/list` RFC 3986 URIs, RFC 6570 templates, and annotation bounds |
| `MCP-PROMPT-01` | `modern`, `compat` | `prompts/list` structure, uniqueness, and argument definitions |
| `MCP-ERR-01` | `modern`, `compat` | JSON-RPC 2.0 error envelopes, unknown method/tool/resource probes, and `-32020..-32099` policy |
| `MCP-TIME-01` | `modern`, `compat` | Per-request `--timeout` and `--suite-timeout` enforcement with `notifications/cancelled` on `stdio` timeout |
| `MCP-STDIO-01` | `stdio` | Newline-delimited JSON-RPC framing, `stdout` purity, no server requests in `modern`, graceful EOF shutdown |
| `MCP-HTTP-01` | `http` | Streamable HTTP `Content-Type`, SSE framing, `400`/`404`/`405` status codes, and `Mcp-Session-Id` prohibition in `modern` |

## Lint Rules (`3` Rules)

| Rule ID | Summary | Default Thresholds |
|---|---|---|
| `LINT-INJECT-01` | Prompt-injection & tool-poisoning phrase scanner with invisible-char stripping, NFKC compatibility folding, and whitespace collapse | `>= 1` Tier-1 phrase/delimiter -> `error`; `1` Tier-2 phrase -> `warn`; `>= 2` distinct Tier-2 phrases in one item -> `error` |
| `LINT-UNICODE-01` | Hidden, bidirectional, tag, control, and Private Use Area Unicode scanner | Category A (bidi, Tags, VS Supplement, zero-width, C0/C1 controls) -> `error`; Category B joiners/VS/PUA -> `warn` in prose (`error` in identifiers or dense runs) |
| `LINT-SIZE-01` | Description/instructions byte size, serialized schema size, nesting depth, subschema count, and total `tools/list` byte bounds | Description `>2KiB`/`>8KiB`; schema `>16KiB`/`>64KiB`; depth `>8`/`>16`; subschemas `>64`/`>256`; total tools `>128KiB`/`>512KiB` |

## Exit Codes

Exit code precedence is deterministic: `64 > 3 > 1 > 2 > 0`.

| Code | Meaning |
|---|---|
| `0` | All selected conformance checks passed (or skipped) and zero lint `error` findings (`warn` allowed unless `--deny-warnings`) |
| `1` | One or more `MCP-*` conformance checks failed |
| `2` | All conformance checks passed, and one or more `LINT-*` errors occurred (or warnings under `--deny-warnings`) |
| `3` | Transport failure, connection error, child crash, or `--timeout` / `--suite-timeout` exceeded (`MCP-TIME-01` fail) |
| `64` | Invalid CLI usage, missing target, invalid URL, or unknown rule ID |

## CI Usage Examples (JSON & SARIF)

```yaml
- name: Run mcpcheck conformance and SARIF export
  run: |
    mcpcheck --stdio "./my-mcp-server" --sarif --output mcpcheck.sarif

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mcpcheck.sarif
```

For machine parsing in shell scripts with `jq`:

```bash
mcpcheck --http http://127.0.0.1:8080/mcp --json | jq '.summary'
```

## License and Third-Party Notices

- `mcpcheck` is licensed under the **MIT License** (`LICENSE`).
- Direct dependencies include `rmcp` (`Apache-2.0`), `tokio`, `reqwest`, `clap`, `serde`, `serde_json`, `jsonschema`, `base64`, `url`, and `thiserror` (`MIT` or `MIT OR Apache-2.0`), and dev-dependencies `saphyr` and `tempfile` (`MIT` or `MIT OR Apache-2.0`).
