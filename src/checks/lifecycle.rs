//! Lifecycle & capability checks: `MCP-PIN-01`, `MCP-DISC-01`, `MCP-META-01`, `MCP-INIT-01`, `MCP-CACHE-01`, `MCP-CAP-01`.

use std::collections::HashSet;

use rmcp::model::{DiscoverResult, InitializeResult};
use serde_json::Value;

use crate::{
    checks::{CheckId, CheckResult, CheckStatus},
    profile::{
        COMPAT_SUPPORTED_VERSIONS, EffectiveProfile, PINNED_MODERN_VERSION,
        UNSUPPORTED_PROBE_VERSION,
    },
    transport::{TransportKind, WireResponse},
};

const KNOWN_RESERVED_META_KEYS: &[&str] = &[
    "io.modelcontextprotocol/protocolVersion",
    "io.modelcontextprotocol/clientCapabilities",
    "io.modelcontextprotocol/clientInfo",
    "io.modelcontextprotocol/serverInfo",
    "io.modelcontextprotocol/logLevel",
    "io.modelcontextprotocol/subscriptionId",
    "io.modelcontextprotocol/progressToken",
    "io.modelcontextprotocol/relatedTask",
    "io.modelcontextprotocol/tasks",
    "io.modelcontextprotocol/skills",
    "io.modelcontextprotocol/ui",
    "io.modelcontextprotocol/apps",
    "io.modelcontextprotocol/oauth-client-credentials",
];

/// Feature probe summary passed to `MCP-CAP-01`.
pub struct CapabilityProbes<'a> {
    pub tools_pages: &'a [WireResponse],
    pub resources_pages: &'a [WireResponse],
    pub prompts_pages: &'a [WireResponse],
    pub undeclared_probes: &'a [(&'static str, WireResponse)],
}

/// `MCP-PIN-01`: Protocol version negotiation and unsupported-version error contract.
pub fn check_pin(
    effective: EffectiveProfile,
    discover_resp: Option<&WireResponse>,
    pin_neg_resp: Option<&WireResponse>,
    init_resp: Option<&WireResponse>,
    negotiated_version: &mut Option<String>,
) -> CheckResult {
    match effective {
        EffectiveProfile::Modern => {
            let Some(disc) = discover_resp else {
                return CheckResult::new(
                    CheckId::McpPin01,
                    CheckStatus::Fail,
                    0,
                    "Missing server/discover response for version negotiation",
                    Vec::new(),
                );
            };
            let Some(payload) = &disc.payload else {
                return CheckResult::new(
                    CheckId::McpPin01,
                    CheckStatus::Fail,
                    disc.duration_ms,
                    "server/discover returned empty or non-JSON body",
                    Vec::new(),
                );
            };
            let Some(result_val) = payload.get("result") else {
                return CheckResult::new(
                    CheckId::McpPin01,
                    CheckStatus::Fail,
                    disc.duration_ms,
                    "server/discover did not return a JSON-RPC result",
                    vec![payload.to_string()],
                );
            };
            let supported = result_val
                .get("supportedVersions")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                .unwrap_or_default();

            if !supported.contains(&PINNED_MODERN_VERSION) {
                return CheckResult::new(
                    CheckId::McpPin01,
                    CheckStatus::Fail,
                    disc.duration_ms,
                    format!(
                        "DiscoverResult.supportedVersions does not include {PINNED_MODERN_VERSION}"
                    ),
                    vec![format!("supportedVersions: {supported:?}")],
                );
            }
            *negotiated_version = Some(PINNED_MODERN_VERSION.to_owned());

            let Some(neg) = pin_neg_resp else {
                return CheckResult::new(
                    CheckId::McpPin01,
                    CheckStatus::Fail,
                    disc.duration_ms,
                    "Missing negative version probe response",
                    Vec::new(),
                );
            };
            let mut failures = Vec::new();
            if let Some(http_status) = neg.http_status
                && http_status != 400
            {
                failures.push(format!(
                    "expected HTTP 400 on unsupported version probe, got {http_status}"
                ));
            }
            let neg_err = neg.payload.as_ref().and_then(|p| p.get("error"));
            let code = neg_err.and_then(|e| e.get("code")).and_then(Value::as_i64);
            if code != Some(-32022) {
                failures.push(format!(
                    "expected JSON-RPC error code -32022 for {UNSUPPORTED_PROBE_VERSION}, got {code:?}"
                ));
            }
            let data = neg_err.and_then(|e| e.get("data"));
            let requested = data
                .and_then(|d| d.get("requested"))
                .and_then(Value::as_str);
            if requested != Some(UNSUPPORTED_PROBE_VERSION) {
                failures.push(format!(
                    "expected error.data.requested == {UNSUPPORTED_PROBE_VERSION}, got {requested:?}"
                ));
            }
            let supported_in_err = data
                .and_then(|d| d.get("supported"))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                .unwrap_or_default();
            if !supported_in_err.contains(&PINNED_MODERN_VERSION) {
                failures.push(format!(
                    "error.data.supported missing {PINNED_MODERN_VERSION}: {supported_in_err:?}"
                ));
            }
            if supported_in_err.iter().any(|s| !is_yyyy_mm_dd(s)) {
                failures.push(format!(
                    "error.data.supported contains non-YYYY-MM-DD entry: {supported_in_err:?}"
                ));
            }

            if failures.is_empty() {
                CheckResult::new(
                    CheckId::McpPin01,
                    CheckStatus::Pass,
                    disc.duration_ms + neg.duration_ms,
                    format!("Protocol version {PINNED_MODERN_VERSION} negotiated; -32022 verified"),
                    Vec::new(),
                )
            } else {
                CheckResult::new(
                    CheckId::McpPin01,
                    CheckStatus::Fail,
                    disc.duration_ms + neg.duration_ms,
                    "Unsupported protocol version probe failed",
                    failures,
                )
            }
        }
        EffectiveProfile::Compat => {
            let Some(init) = init_resp else {
                return CheckResult::new(
                    CheckId::McpPin01,
                    CheckStatus::Fail,
                    0,
                    "Missing initialize response for compat version negotiation",
                    Vec::new(),
                );
            };
            let Some(result_val) = init.payload.as_ref().and_then(|p| p.get("result")) else {
                return CheckResult::new(
                    CheckId::McpPin01,
                    CheckStatus::Fail,
                    init.duration_ms,
                    "initialize did not return a JSON-RPC result",
                    Vec::new(),
                );
            };
            let proto = result_val
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !COMPAT_SUPPORTED_VERSIONS.contains(&proto) {
                return CheckResult::new(
                    CheckId::McpPin01,
                    CheckStatus::Fail,
                    init.duration_ms,
                    format!("Unsupported compat protocolVersion '{proto}'"),
                    vec![format!("accepted revisions: {COMPAT_SUPPORTED_VERSIONS:?}")],
                );
            }
            *negotiated_version = Some(proto.to_owned());
            CheckResult::new(
                CheckId::McpPin01,
                CheckStatus::Pass,
                init.duration_ms,
                format!("Compat protocol version {proto} negotiated via initialize"),
                Vec::new(),
            )
        }
    }
}

/// `MCP-DISC-01`: Mandatory `server/discover` RPC and `DiscoverResult` shape (`2026-07-28`).
pub fn check_discover(
    effective: EffectiveProfile,
    discover_resp: Option<&WireResponse>,
    server_name: &mut Option<String>,
) -> CheckResult {
    if effective != EffectiveProfile::Modern {
        return CheckResult::new(
            CheckId::McpDisc01,
            CheckStatus::Skip,
            0,
            "Skipped under profile=compat",
            Vec::new(),
        );
    }

    let Some(disc) = discover_resp else {
        return CheckResult::new(
            CheckId::McpDisc01,
            CheckStatus::Fail,
            0,
            "server/discover was not executed",
            Vec::new(),
        );
    };
    let Some(payload) = &disc.payload else {
        return CheckResult::new(
            CheckId::McpDisc01,
            CheckStatus::Fail,
            disc.duration_ms,
            "server/discover returned empty or non-JSON response",
            Vec::new(),
        );
    };
    if let Some(err) = payload.get("error") {
        return CheckResult::new(
            CheckId::McpDisc01,
            CheckStatus::Fail,
            disc.duration_ms,
            "server/discover returned a JSON-RPC error",
            vec![err.to_string()],
        );
    }
    let Some(result_val) = payload.get("result") else {
        return CheckResult::new(
            CheckId::McpDisc01,
            CheckStatus::Fail,
            disc.duration_ms,
            "server/discover response missing result object",
            Vec::new(),
        );
    };

    let mut failures = Vec::new();
    let mut advisory = Vec::new();
    if let Some(expected_id) = disc.request_id
        && payload.get("id").and_then(Value::as_i64) != Some(expected_id)
    {
        failures.push(format!(
            "server/discover response id {:?} did not match request id {expected_id}",
            payload.get("id")
        ));
    }

    match serde_json::from_value::<DiscoverResult>(result_val.clone()) {
        Ok(parsed) => {
            if parsed.supported_versions.is_empty() {
                failures.push("DiscoverResult.supportedVersions is empty".to_owned());
            }
            for ver in &parsed.supported_versions {
                if !is_yyyy_mm_dd(ver.as_str()) {
                    failures.push(format!(
                        "invalid protocol version format: '{}'",
                        ver.as_str()
                    ));
                }
            }
            if let Some(info) = parsed.server_info() {
                if info.name.trim().is_empty() || info.version.trim().is_empty() {
                    failures.push("serverInfo name and version must be non-empty".to_owned());
                } else {
                    *server_name = Some(info.name);
                }
            } else {
                advisory.push(
                    "WARN: result._meta['io.modelcontextprotocol/serverInfo'] omitted (SHOULD)"
                        .to_owned(),
                );
            }
        }
        Err(err) => {
            failures.push(format!(
                "failed to parse rmcp::model::DiscoverResult: {err}"
            ));
        }
    }

    if !result_val
        .get("capabilities")
        .map(Value::is_object)
        .unwrap_or(false)
    {
        failures.push("DiscoverResult.capabilities must be a JSON object".to_owned());
    }
    if let Some(instr) = result_val.get("instructions")
        && !instr.is_string()
    {
        failures.push("DiscoverResult.instructions must be a string when present".to_owned());
    }

    if failures.is_empty() {
        CheckResult::new(
            CheckId::McpDisc01,
            CheckStatus::Pass,
            disc.duration_ms,
            "server/discover returned valid DiscoverResult",
            advisory,
        )
    } else {
        CheckResult::new(
            CheckId::McpDisc01,
            CheckStatus::Fail,
            disc.duration_ms,
            "server/discover violated DiscoverResult requirements",
            failures,
        )
    }
}

/// `MCP-META-01`: Stateless per-request `_meta` enforcement and HTTP header parity (`2026-07-28`).
#[allow(clippy::too_many_arguments)]
pub fn check_meta(
    transport: TransportKind,
    effective: EffectiveProfile,
    discover_resp: Option<&WireResponse>,
    probe_missing_caps: Option<&WireResponse>,
    probe_missing_ver: Option<&WireResponse>,
    probe_header_ver_mismatch: Option<&WireResponse>,
    probe_header_method_mismatch: Option<&WireResponse>,
    all_responses: &[WireResponse],
    advertised_extensions: &HashSet<String>,
) -> CheckResult {
    if effective != EffectiveProfile::Modern {
        return CheckResult::new(
            CheckId::McpMeta01,
            CheckStatus::Skip,
            0,
            "Skipped under profile=compat",
            Vec::new(),
        );
    }

    let mut failures = Vec::new();
    let mut total_ms = 0u64;

    if let Some(disc) = discover_resp {
        total_ms += disc.duration_ms;
        if disc
            .payload
            .as_ref()
            .and_then(|p| p.get("result"))
            .is_none()
        {
            failures.push("stateless request carrying full _meta did not succeed".to_owned());
        }
    } else {
        failures.push("missing stateless _meta baseline response".to_owned());
    }

    if let Some(resp) = probe_missing_caps {
        total_ms += resp.duration_ms;
        let code = error_code(resp);
        if code != Some(-32602) {
            failures.push(format!(
                "missing clientCapabilities probe: expected JSON-RPC -32602, got {code:?}"
            ));
        }
        if transport == TransportKind::Http && resp.http_status != Some(400) {
            failures.push(format!(
                "missing clientCapabilities probe: expected HTTP 400, got {:?}",
                resp.http_status
            ));
        }
    } else {
        failures.push("missing clientCapabilities probe was not executed".to_owned());
    }

    if let Some(resp) = probe_missing_ver {
        total_ms += resp.duration_ms;
        let code = error_code(resp);
        match transport {
            TransportKind::Stdio => {
                if code != Some(-32602) {
                    failures.push(format!(
                        "missing protocolVersion probe (stdio): expected -32602, got {code:?}"
                    ));
                }
            }
            TransportKind::Http => {
                if resp.http_status != Some(400) {
                    failures.push(format!(
                        "missing protocolVersion probe (http): expected HTTP 400, got {:?}",
                        resp.http_status
                    ));
                }
                if !matches!(code, Some(-32602) | Some(-32020)) {
                    failures.push(format!(
                        "missing protocolVersion probe (http): expected -32602 or -32020, got {code:?}"
                    ));
                }
            }
        }
    } else {
        failures.push("missing protocolVersion probe was not executed".to_owned());
    }

    if transport == TransportKind::Http {
        if let Some(resp) = probe_header_ver_mismatch {
            total_ms += resp.duration_ms;
            if resp.http_status != Some(400) {
                failures.push(format!(
                    "MCP-Protocol-Version header mismatch: expected HTTP 400, got {:?}",
                    resp.http_status
                ));
            }
            if error_code(resp) != Some(-32020) {
                failures.push(format!(
                    "MCP-Protocol-Version header mismatch: expected -32020, got {:?}",
                    error_code(resp)
                ));
            }
        } else {
            failures.push("HTTP protocolVersion header mismatch probe was not executed".to_owned());
        }

        if let Some(resp) = probe_header_method_mismatch {
            total_ms += resp.duration_ms;
            if resp.http_status != Some(400) {
                failures.push(format!(
                    "Mcp-Method header mismatch: expected HTTP 400, got {:?}",
                    resp.http_status
                ));
            }
            if error_code(resp) != Some(-32020) {
                failures.push(format!(
                    "Mcp-Method header mismatch: expected -32020, got {:?}",
                    error_code(resp)
                ));
            }
        } else {
            failures.push("HTTP Mcp-Method header mismatch probe was not executed".to_owned());
        }
    }

    // Reserved _meta key inspection across all server responses.
    for resp in all_responses {
        if let Some(payload) = &resp.payload {
            for container_key in ["result", "error"] {
                if let Some(meta) = payload
                    .get(container_key)
                    .and_then(|c| c.get("_meta"))
                    .and_then(Value::as_object)
                {
                    for key in meta.keys() {
                        if is_reserved_mcp_meta_key(key)
                            && !KNOWN_RESERVED_META_KEYS.contains(&key.as_str())
                            && !advertised_extensions.contains(key)
                        {
                            failures.push(format!(
                                "{}: unrecognized reserved _meta key '{key}'",
                                resp.method
                            ));
                        }
                    }
                }
            }
        }
    }

    if failures.is_empty() {
        CheckResult::new(
            CheckId::McpMeta01,
            CheckStatus::Pass,
            total_ms,
            "Stateless _meta enforced; missing _meta and header mismatches rejected cleanly",
            Vec::new(),
        )
    } else {
        CheckResult::new(
            CheckId::McpMeta01,
            CheckStatus::Fail,
            total_ms,
            "Stateless _meta or HTTP header-body parity check failed",
            failures,
        )
    }
}

/// `MCP-INIT-01`: Legacy `initialize` and `notifications/initialized` handshake (`2025-11-25`).
pub fn check_init(
    transport: TransportKind,
    effective: EffectiveProfile,
    init_resp: Option<&WireResponse>,
    notif_resp: Option<&WireResponse>,
    server_name: &mut Option<String>,
) -> CheckResult {
    if effective != EffectiveProfile::Compat {
        return CheckResult::new(
            CheckId::McpInit01,
            CheckStatus::Skip,
            0,
            "Skipped under profile=modern (handshake removed in 2026-07-28)",
            Vec::new(),
        );
    }

    let Some(init) = init_resp else {
        return CheckResult::new(
            CheckId::McpInit01,
            CheckStatus::Fail,
            0,
            "initialize request was not completed",
            Vec::new(),
        );
    };
    let Some(payload) = &init.payload else {
        return CheckResult::new(
            CheckId::McpInit01,
            CheckStatus::Fail,
            init.duration_ms,
            "initialize returned empty or non-JSON response",
            Vec::new(),
        );
    };
    let Some(result_val) = payload.get("result") else {
        return CheckResult::new(
            CheckId::McpInit01,
            CheckStatus::Fail,
            init.duration_ms,
            "initialize response missing result object",
            Vec::new(),
        );
    };

    let mut failures = Vec::new();
    if let Some(expected_id) = init.request_id
        && payload.get("id").and_then(Value::as_i64) != Some(expected_id)
    {
        failures.push(format!(
            "initialize response id {:?} did not match request id {expected_id}",
            payload.get("id")
        ));
    }

    match serde_json::from_value::<InitializeResult>(result_val.clone()) {
        Ok(parsed) => {
            if parsed.server_info.name.trim().is_empty()
                || parsed.server_info.version.trim().is_empty()
            {
                failures
                    .push("InitializeResult.serverInfo name/version must be non-empty".to_owned());
            } else {
                *server_name = Some(parsed.server_info.name);
            }
        }
        Err(err) => {
            failures.push(format!(
                "failed to parse rmcp::model::InitializeResult: {err}"
            ));
        }
    }

    match transport {
        TransportKind::Stdio => {
            if let Some(nr) = notif_resp
                && nr.payload.is_some()
            {
                failures.push(
                    "server emitted a response to notifications/initialized on stdio".to_owned(),
                );
            }
        }
        TransportKind::Http => {
            if let Some(nr) = notif_resp {
                if nr.http_status != Some(202) {
                    failures.push(format!(
                        "expected HTTP 202 Accepted for notifications/initialized, got {:?}",
                        nr.http_status
                    ));
                }
                if !nr.raw_body.trim().is_empty() {
                    failures.push(
                        "expected empty HTTP body on 202 Accepted for notifications/initialized"
                            .to_owned(),
                    );
                }
            }
        }
    }

    if failures.is_empty() {
        CheckResult::new(
            CheckId::McpInit01,
            CheckStatus::Pass,
            init.duration_ms,
            "initialize + notifications/initialized handshake valid",
            Vec::new(),
        )
    } else {
        CheckResult::new(
            CheckId::McpInit01,
            CheckStatus::Fail,
            init.duration_ms,
            "Legacy initialize handshake failed validation",
            failures,
        )
    }
}

/// `MCP-CACHE-01`: `resultType` (SEP-2322) and `CacheableResult` (`ttlMs`, `cacheScope`, SEP-2549).
pub fn check_cache(
    effective: EffectiveProfile,
    all_responses: &[WireResponse],
    paginated_groups: &[(&str, &[WireResponse])],
) -> CheckResult {
    if effective != EffectiveProfile::Modern {
        return CheckResult::new(
            CheckId::McpCache01,
            CheckStatus::Skip,
            0,
            "Skipped under profile=compat (resultType and CacheableResult introduced in 2026-07-28)",
            Vec::new(),
        );
    }

    let mut failures = Vec::new();
    let mut total_ms = 0u64;
    let mut checked_results = 0usize;
    let mut saw_complete_resources_read = false;

    for resp in all_responses {
        let Some(result_val) = resp.payload.as_ref().and_then(|p| p.get("result")) else {
            continue;
        };
        total_ms += resp.duration_ms;
        checked_results += 1;

        let rt = result_val.get("resultType").and_then(Value::as_str);
        match rt {
            Some("complete") | Some("input_required") => {}
            Some(other) => {
                failures.push(format!(
                    "{}: unsupported resultType '{other}' (expected 'complete' or 'input_required')",
                    resp.method
                ));
            }
            None => {
                failures.push(format!(
                    "{}: missing mandatory resultType field in 2026-07-28 result",
                    resp.method
                ));
            }
        }

        if rt == Some("complete") && requires_cacheable_fields(&resp.method) {
            if resp.method == "resources/read" {
                saw_complete_resources_read = true;
            }
            match result_val.get("ttlMs") {
                Some(v) if is_non_negative_integer(v) => {}
                Some(v) => {
                    failures.push(format!(
                        "{}: ttlMs must be an integer >= 0, got {v}",
                        resp.method
                    ));
                }
                None => {
                    failures.push(format!("{}: complete result missing ttlMs", resp.method));
                }
            }

            match result_val.get("cacheScope").and_then(Value::as_str) {
                Some("public") | Some("private") => {}
                Some(other) => {
                    failures.push(format!(
                        "{}: cacheScope must be 'public' or 'private', got '{other}'",
                        resp.method
                    ));
                }
                None => {
                    failures.push(format!(
                        "{}: complete result missing cacheScope",
                        resp.method
                    ));
                }
            }
        }
    }

    // Rule 3: cacheScope must be identical across all pages of each paginated endpoint.
    for (method, pages) in paginated_groups {
        let mut first_scope: Option<&str> = None;
        for (idx, page) in pages.iter().enumerate() {
            if let Some(scope) = page
                .payload
                .as_ref()
                .and_then(|p| p.get("result"))
                .and_then(|r| r.get("cacheScope"))
                .and_then(Value::as_str)
            {
                if let Some(expected) = first_scope {
                    if scope != expected {
                        failures.push(format!(
                            "{method} page {}: cacheScope '{scope}' differs from page 1 '{expected}'",
                            idx + 1
                        ));
                    }
                } else {
                    first_scope = Some(scope);
                }
            }
        }
    }

    if checked_results == 0 && failures.is_empty() {
        return CheckResult::new(
            CheckId::McpCache01,
            CheckStatus::Fail,
            total_ms,
            "No successful modern JSON-RPC results observed to verify resultType/CacheableResult",
            Vec::new(),
        );
    }

    if failures.is_empty() {
        let read_note = if saw_complete_resources_read {
            "; includes complete resources/read"
        } else {
            ""
        };
        CheckResult::new(
            CheckId::McpCache01,
            CheckStatus::Pass,
            total_ms,
            format!(
                "resultType, ttlMs, and cacheScope valid across {checked_results} result(s){read_note}"
            ),
            Vec::new(),
        )
    } else {
        CheckResult::new(
            CheckId::McpCache01,
            CheckStatus::Fail,
            total_ms,
            "resultType / CacheableResult compliance failed",
            failures,
        )
    }
}

/// `MCP-CAP-01`: Capability declaration matches implemented endpoints.
pub fn check_capabilities(
    effective: EffectiveProfile,
    capabilities: Option<&Value>,
    probes: &CapabilityProbes<'_>,
) -> CheckResult {
    let Some(caps_val) = capabilities else {
        return CheckResult::new(
            CheckId::McpCap01,
            CheckStatus::Fail,
            0,
            "Cannot evaluate capabilities: missing DiscoverResult/InitializeResult",
            Vec::new(),
        );
    };
    let Some(caps_obj) = caps_val.as_object() else {
        return CheckResult::new(
            CheckId::McpCap01,
            CheckStatus::Fail,
            0,
            "capabilities must be a JSON object",
            Vec::new(),
        );
    };

    let mut failures = Vec::new();
    let mut declared_names = Vec::new();
    let mut total_ms = 0u64;

    let feature_specs: [(&str, &str, &[WireResponse]); 3] = [
        ("tools", "tools/list", probes.tools_pages),
        ("resources", "resources/list", probes.resources_pages),
        ("prompts", "prompts/list", probes.prompts_pages),
    ];

    for (feat, method, pages) in feature_specs {
        if let Some(feat_val) = caps_obj.get(feat) {
            declared_names.push(feat);
            let Some(feat_obj) = feat_val.as_object() else {
                failures.push(format!("capabilities.{feat} must be a JSON object"));
                continue;
            };
            if let Some(lc) = feat_obj.get("listChanged")
                && !lc.is_boolean()
            {
                failures.push(format!("capabilities.{feat}.listChanged must be a boolean"));
            }
            if feat == "resources"
                && let Some(sub) = feat_obj.get("subscribe")
                && !sub.is_boolean()
            {
                failures.push("capabilities.resources.subscribe must be a boolean".to_owned());
            }

            if let Some(first) = pages.first() {
                total_ms += first.duration_ms;
                let has_result = first
                    .payload
                    .as_ref()
                    .and_then(|p| p.get("result"))
                    .is_some();
                if !has_result {
                    let err_code = error_code(first);
                    failures.push(format!(
                        "capabilities.{feat} is declared, but {method} failed (error code: {err_code:?})"
                    ));
                }
            } else {
                failures.push(format!(
                    "capabilities.{feat} is declared, but {method} was not called"
                ));
            }
        } else if let Some((_, probe_resp)) =
            probes.undeclared_probes.iter().find(|(m, _)| *m == method)
        {
            total_ms += probe_resp.duration_ms;
            if probe_resp
                .payload
                .as_ref()
                .and_then(|p| p.get("result"))
                .is_some()
            {
                failures.push(format!(
                    "{method} returned a result even though capabilities.{feat} was not declared"
                ));
            } else if error_code(probe_resp) != Some(-32601) {
                failures.push(format!(
                    "undeclared {method} must reject with -32601, got {:?}",
                    error_code(probe_resp)
                ));
            }
        }
    }

    if effective == EffectiveProfile::Modern
        && let Some(exts) = caps_obj.get("extensions")
    {
        if let Some(exts_obj) = exts.as_object() {
            for (ext_key, ext_val) in exts_obj {
                if !is_valid_prefixed_key(ext_key) {
                    failures.push(format!(
                        "capabilities.extensions key '{ext_key}' must match <dot-labels>/<name>"
                    ));
                }
                if !ext_val.is_object() {
                    failures.push(format!(
                        "capabilities.extensions['{ext_key}'] must be a JSON object"
                    ));
                }
            }
        } else {
            failures.push("capabilities.extensions must be a JSON object".to_owned());
        }
    }

    if failures.is_empty() {
        let summary = if declared_names.is_empty() {
            "{}".to_owned()
        } else {
            format!("{{{}}}", declared_names.join(", "))
        };
        CheckResult::new(
            CheckId::McpCap01,
            CheckStatus::Pass,
            total_ms,
            format!("Capabilities {summary} match implemented endpoints"),
            Vec::new(),
        )
    } else {
        CheckResult::new(
            CheckId::McpCap01,
            CheckStatus::Fail,
            total_ms,
            "Capability declaration vs endpoint mismatch",
            failures,
        )
    }
}

fn error_code(resp: &WireResponse) -> Option<i64> {
    resp.payload
        .as_ref()
        .and_then(|p| p.get("error"))
        .and_then(|e| e.get("code"))
        .and_then(Value::as_i64)
}

fn requires_cacheable_fields(method: &str) -> bool {
    matches!(
        method,
        "server/discover"
            | "tools/list"
            | "resources/list"
            | "prompts/list"
            | "resources/templates/list"
            | "resources/read"
    )
}

fn is_non_negative_integer(val: &Value) -> bool {
    if let Some(n) = val.as_i64() {
        n >= 0
    } else {
        val.is_u64()
    }
}

fn is_reserved_mcp_meta_key(key: &str) -> bool {
    let Some((prefix, _name)) = key.split_once('/') else {
        return false;
    };
    let mut labels = prefix.split('.');
    let _tld = labels.next();
    matches!(
        labels.next().map(str::to_ascii_lowercase).as_deref(),
        Some("modelcontextprotocol") | Some("mcp")
    )
}

fn is_valid_prefixed_key(key: &str) -> bool {
    let Some((prefix, name)) = key.split_once('/') else {
        return false;
    };
    if name.trim().is_empty() {
        return false;
    }
    let labels: Vec<&str> = prefix.split('.').collect();
    labels.len() >= 2 && labels.iter().all(|l| !l.is_empty())
}

fn is_yyyy_mm_dd(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
}
