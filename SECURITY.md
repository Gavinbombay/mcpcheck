# Security Policy

## Supported Versions

mcpcheck provides security fixes for the latest release on `main`.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

Please do not open a public GitHub issue for suspected security vulnerabilities.

Report suspected security defects privately via GitHub Private Vulnerability Reporting:
https://github.com/Gavinbombay/mcpcheck/security/advisories/new

Include:
- Vulnerability class (for example, redaction bypass, command injection, or DoS).
- Affected rule, transport, or CLI flag.
- Minimal sanitized reproduction steps and fixtures (never attach live tokens or private server payloads).

You will receive an acknowledgment within 48 hours and status updates while a fix is prepared.

## Trust Boundaries and Audit

- Full trust boundaries and redaction notes: [docs/SECURITY.md](docs/SECURITY.md)
- Latest security audit report: [AUDIT.md](AUDIT.md)
