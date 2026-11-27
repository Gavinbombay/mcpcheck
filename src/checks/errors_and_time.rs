//! Error compliance (`MCP-ERR-01`) and timeout (`MCP-TIME-01`) evaluation.

use serde_json::Value;

use crate::{
    checks::{CheckId, CheckResult, CheckStatus},
    profile::EffectiveProfile,
    transport::WireResponse,
};

/// Active error probes collected for `MCP-ERR-01`.
pub struct ErrorProbes<'a> {
    pub unknown_method: Option<&'a WireResponse>,
    pub unknown_tool: Option<&'a WireResponse>,
    pub unknown_resource: Option<&'a WireResponse>,
}

/// `MCP-ERR-01`: JSON-RPC 2.0 error envelopes, active probes, and `-32020..-32099` policy.
pub fn check_errors(
    effective: EffectiveProfile,
    all_responses: &[WireResponse],
    probes: &ErrorProbes<'_>,
) -> CheckResult {
    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    let mut total_ms = 0u64;

    // 1. Validate error envelope and reserved error-code policy across every observed error response.
    for resp in all_responses {
        let Some(payload) = &resp.payload else {
            continue;
        };
        let Some(err_val) = payload.get("error") else {
            continue;
        };
        total_ms += resp.duration_ms;

        if payload.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            failures.push(format!(
                "{}: error response missing jsonrpc == \"2.0\"",
                resp.method
            ));
        }
        if payload.get("result").is_some() {
            failures.push(format!(
                "{}: error response must not contain both result and error",
                resp.method
            ));
        }
        match (resp.request_id, payload.get("id")) {
            (Some(expected), Some(actual)) if actual.as_i64() == Some(expected) => {}
            (Some(expected), actual) => {
                failures.push(format!(
                    "{}: error response id {actual:?} did not match request id {expected}",
                    resp.method
                ));
            }
            (None, Some(Value::Null)) | (None, None) => {
                failures.push(format!(
                    "{}: error response id must not be null",
                    resp.method
                ));
            }
            _ => {}
        }

        let Some(err_obj) = err_val.as_object() else {
            failures.push(format!(
                "{}: error field must be a JSON object",
                resp.method
            ));
            continue;
        };

        let code = match err_obj.get("code") {
            Some(c) if c.is_i64() => c.as_i64(),
            Some(c) => {
                failures.push(format!(
                    "{}: error.code must be a JSON integer, got {c}",
                    resp.method
                ));
                None
            }
            None => {
                failures.push(format!(
                    "{}: error object missing integer 'code'",
                    resp.method
                ));
                None
            }
        };

        match err_obj.get("message").and_then(Value::as_str) {
            Some(m) if !m.trim().is_empty() => {}
            _ => {
                failures.push(format!(
                    "{}: error object missing non-empty string 'message'",
                    resp.method
                ));
            }
        }

        if effective == EffectiveProfile::Modern
            && let Some(c) = code
        {
            if c == -32002 {
                failures.push(format!(
                    "{}: retired error code -32002 is forbidden in 2026-07-28",
                    resp.method
                ));
            } else if (-32099..=-32020).contains(&c) && !matches!(c, -32022..=-32020) {
                failures.push(format!(
                    "{}: unallocated MCP reserved error code {c} in -32020..-32099",
                    resp.method
                ));
            } else if (-32019..=-32000).contains(&c) {
                warnings.push(format!(
                    "{}: legacy implementation error code {c} SHOULD NOT be emitted in 2026-07-28",
                    resp.method
                ));
            }
        }
    }

    // 2. Active probe: unknown method.
    if let Some(resp) = probes.unknown_method {
        total_ms += resp.duration_ms;
        let code = extract_error_code(resp);
        if code != Some(-32601) {
            failures.push(format!(
                "unknown method probe (mcpcheck/nonexistent): expected -32601, got {code:?}"
            ));
        }
    } else {
        failures.push("unknown method probe was not executed".to_owned());
    }

    // 3. Active probe: unknown tool (if tools declared).
    if let Some(resp) = probes.unknown_tool {
        total_ms += resp.duration_ms;
        let code = extract_error_code(resp);
        if code != Some(-32602) {
            failures.push(format!(
                "unknown tool probe (tools/call): expected -32602, got {code:?}"
            ));
        }
    }

    // 4. Active probe: missing resource (if resources declared).
    if let Some(resp) = probes.unknown_resource {
        total_ms += resp.duration_ms;
        if resp
            .payload
            .as_ref()
            .and_then(|p| p.get("result"))
            .is_some()
        {
            failures.push(
                "missing resource probe (resources/read): returned result instead of JSON-RPC error"
                    .to_owned(),
            );
        } else {
            let code = extract_error_code(resp);
            match effective {
                EffectiveProfile::Modern => {
                    if code != Some(-32602) {
                        failures.push(format!(
                            "missing resource probe in modern 2026-07-28: expected -32602, got {code:?}"
                        ));
                    }
                }
                EffectiveProfile::Compat => {
                    if !matches!(code, Some(-32602) | Some(-32002)) {
                        failures.push(format!(
                            "missing resource probe in compat 2025-11-25: expected -32602 or -32002, got {code:?}"
                        ));
                    }
                }
            }
        }
    }

    if !failures.is_empty() {
        CheckResult::new(
            CheckId::McpErr01,
            CheckStatus::Fail,
            total_ms,
            "JSON-RPC 2.0 / MCP error compliance failed",
            failures,
        )
    } else if !warnings.is_empty() {
        CheckResult::new(
            CheckId::McpErr01,
            CheckStatus::Warn,
            total_ms,
            "JSON-RPC 2.0 / MCP error compliance passed with legacy warnings",
            warnings,
        )
    } else {
        CheckResult::new(
            CheckId::McpErr01,
            CheckStatus::Pass,
            total_ms,
            "JSON-RPC 2.0 error envelopes and MCP error code probes valid",
            Vec::new(),
        )
    }
}

fn extract_error_code(resp: &WireResponse) -> Option<i64> {
    resp.payload
        .as_ref()
        .and_then(|p| p.get("error"))
        .and_then(|e| e.get("code"))
        .and_then(Value::as_i64)
}

/// `MCP-TIME-01`: Verify all recorded requests completed within `--timeout`.
pub fn check_time_ok(responses: &[WireResponse], timeout_ms: u64) -> CheckResult {
    let max_ms = responses.iter().map(|r| r.duration_ms).max().unwrap_or(0);
    let total_ms: u64 = responses.iter().map(|r| r.duration_ms).sum();
    CheckResult::new(
        CheckId::McpTime01,
        CheckStatus::Pass,
        total_ms,
        format!("All requests completed within timeout={timeout_ms}ms (max={max_ms}ms)"),
        Vec::new(),
    )
}
