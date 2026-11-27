# mcpcheck Design

## Purpose

`mcpcheck` is a single-binary Rust conformance tester and security linter for Model Context Protocol (MCP) servers over `stdio` and Streamable HTTP.

## Core Boundaries

- **Transport isolation**: `stdio` spawns target servers directly via argv (no shell interpolation) with bounded shutdown grace (`--shutdown-grace-ms`). Streamable HTTP enforces strict response size caps (16 MiB) and disables redirects when auth headers are present.
- **Protocol profiles**:
  - `modern` (`2026-07-28`, default): verifies stateless per-request `_meta`, `server/discover`, `resultType` + `CacheableResult`, SEP-2243 HTTP headers, and forbids `Mcp-Session-Id` / server-initiated requests.
  - `compat` (`2025-11-25`): runs handshake-era `initialize` + `notifications/initialized` checks.
  - `auto`: probes and selects the matching profile.
- **Security linting (`LINT-*`)**: Detects prompt injection vectors in tool descriptions (`LINT-INJECT-01`), oversized schemas/descriptions (`LINT-SIZE-01`), and unsafe schema shapes, emitting terminal, `mcpcheck-report/v1` JSON, or SARIF 2.1.0 output for GitHub Code Scanning.
