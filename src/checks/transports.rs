//! Transport conformance checks (`MCP-STDIO-01` and `MCP-HTTP-01`).

use serde_json::Value;

use crate::{
    checks::{CheckId, CheckResult, CheckStatus},
    profile::EffectiveProfile,
    transport::{RawHttpProbe, WireResponse, stdio::StdioHealth},
};

/// `MCP-STDIO-01`: Evaluate `stdout` JSON purity, no server requests in modern, and clean EOF exit.
pub fn evaluate_stdio_health(health: &StdioHealth, effective: EffectiveProfile) -> CheckResult {
    let mut failures = Vec::new();
    let mut warnings = Vec::new();

    if !health.non_json_stdout_lines.is_empty() {
        failures.push(format!(
            "stdout contained {} non-JSON-RPC line(s): {:?}",
            health.non_json_stdout_lines.len(),
            health.non_json_stdout_lines[0]
        ));
    }

    if effective == EffectiveProfile::Modern && !health.server_initiated_requests.is_empty() {
        failures.push(format!(
            "modern 2026-07-28 server emitted {} server-initiated request(s) on stdout",
            health.server_initiated_requests.len()
        ));
    }

    if health.used_sigkill {
        failures
            .push("subprocess did not exit on stdin EOF or SIGTERM; SIGKILL required".to_owned());
    } else if health.used_sigterm {
        warnings.push("subprocess required SIGTERM after stdin EOF grace period".to_owned());
    }

    if !failures.is_empty() {
        CheckResult::new(
            CheckId::McpStdio01,
            CheckStatus::Fail,
            0,
            "stdio transport framing or shutdown failed",
            failures,
        )
    } else if !warnings.is_empty() {
        CheckResult::new(
            CheckId::McpStdio01,
            CheckStatus::Warn,
            0,
            "stdio transport passed with shutdown warning",
            warnings,
        )
    } else {
        CheckResult::new(
            CheckId::McpStdio01,
            CheckStatus::Pass,
            0,
            "stdout pure JSON-RPC lines; clean exit on stdin EOF",
            Vec::new(),
        )
    }
}

/// `MCP-HTTP-01`: Evaluate Streamable HTTP headers, `Content-Type`, SSE, and status codes.
pub fn evaluate_http_responses(
    effective: EffectiveProfile,
    responses: &[WireResponse],
    get_probe: Option<&RawHttpProbe>,
) -> CheckResult {
    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    let mut total_ms = 0u64;

    for resp in responses {
        total_ms += resp.duration_ms;

        if resp.method == "notifications/initialized" && resp.http_status == Some(202) {
            continue;
        }

        let ct = resp.content_type.as_deref().unwrap_or("");
        let ct_lower = ct.to_ascii_lowercase();
        let valid_ct =
            ct_lower.starts_with("application/json") || ct_lower.starts_with("text/event-stream");
        if !valid_ct {
            failures.push(format!(
                "{} returned invalid Content-Type '{}'",
                resp.method, ct
            ));
        }

        if ct_lower.starts_with("text/event-stream") {
            if let Some(parse_err) = &resp.sse_parse_error {
                failures.push(format!("{} SSE stream malformed: {parse_err}", resp.method));
            }
            if resp.payload.is_none() {
                failures.push(format!(
                    "{} SSE stream closed without a final JSON-RPC response event",
                    resp.method
                ));
            }
            if effective == EffectiveProfile::Modern && !resp.sse_server_requests.is_empty() {
                failures.push(format!(
                    "{} SSE stream emitted server-initiated request in modern profile",
                    resp.method
                ));
            }
            if resp.x_accel_buffering.as_deref() != Some("no") {
                warnings.push(format!(
                    "{} SSE response missing X-Accel-Buffering: no",
                    resp.method
                ));
            }
        }

        if effective == EffectiveProfile::Modern {
            if resp.mcp_session_id.is_some() {
                failures.push(format!(
                    "{} set forbidden Mcp-Session-Id header in modern 2026-07-28 mode",
                    resp.method
                ));
            }

            let err_code = resp
                .payload
                .as_ref()
                .and_then(|p| p.get("error"))
                .and_then(|e| e.get("code"))
                .and_then(Value::as_i64);

            if err_code == Some(-32601) && resp.http_status != Some(404) {
                failures.push(format!(
                    "{}: -32601 Method not found must return HTTP 404 Not Found in modern mode, got {:?}",
                    resp.method, resp.http_status
                ));
            }
            if matches!(err_code, Some(-32020) | Some(-32022)) && resp.http_status != Some(400) {
                failures.push(format!(
                    "{}: JSON-RPC error {} must return HTTP 400 Bad Request, got {:?}",
                    resp.method,
                    err_code.unwrap_or_default(),
                    resp.http_status
                ));
            }
        }
    }

    if let Some(probe) = get_probe {
        total_ms += probe.duration_ms;
        if effective == EffectiveProfile::Modern {
            let ct = probe
                .content_type
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            if probe.status == 200 && ct.starts_with("text/event-stream") {
                failures.push(
                    "unsolicited GET opened legacy 200 text/event-stream on modern server"
                        .to_owned(),
                );
            } else if probe.status != 405 {
                warnings.push(format!(
                    "unsolicited GET returned HTTP {} (SHOULD be 405 Method Not Allowed)",
                    probe.status
                ));
            }
        }
    }

    if !failures.is_empty() {
        CheckResult::new(
            CheckId::McpHttp01,
            CheckStatus::Fail,
            total_ms,
            "Streamable HTTP transport compliance failed",
            failures,
        )
    } else if !warnings.is_empty() {
        CheckResult::new(
            CheckId::McpHttp01,
            CheckStatus::Warn,
            total_ms,
            "Streamable HTTP transport passed with warnings",
            warnings,
        )
    } else {
        CheckResult::new(
            CheckId::McpHttp01,
            CheckStatus::Pass,
            total_ms,
            "Streamable HTTP headers, Content-Type, SSE, and status codes valid",
            Vec::new(),
        )
    }
}
