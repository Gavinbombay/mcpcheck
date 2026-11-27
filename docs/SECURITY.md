# Security Policy

## Trust Boundaries

- `mcpcheck` executes the target `--stdio` server command as a local child process or sends MCP requests to the configured `--http` URL. Only run `mcpcheck` against servers you intend to test.
- Prefer `--bearer-env <ENV_VAR>` over `--header 'Authorization: ...'` so bearer credentials do not appear in process lists or shell history.
- Do not combine `--bearer-env` with an explicit `Authorization` header (rejected with exit code `64`).
- `mcpcheck` redacts configured header values and bearer echoes across literal, JSON-escaped, percent-encoded, and base64 encodings before writing JSON, SARIF, or verbose diagnostics.

## Reporting a Vulnerability

Please report suspected security defects privately to the repository maintainer with reproduction steps and minimal sanitized fixtures. Never attach live tokens or private server payloads.
