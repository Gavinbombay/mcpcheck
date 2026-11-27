//! Conformance check registry, status types, lint surface extraction, and suite orchestration.

pub mod errors_and_time;
pub mod lifecycle;
pub mod schemas;
pub mod transports;

use std::{collections::HashSet, time::Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    lint::{LintBundle, LintSchemaTarget, LintSurface, SurfaceKind},
    profile::{
        DetectedEra, EffectiveProfile, PINNED_COMPAT_VERSION, PINNED_MODERN_VERSION, ProfileMode,
        UNSUPPORTED_PROBE_VERSION,
    },
    transport::{
        RawHttpProbe, TransportConfig, TransportError, TransportKind, WireResponse,
        build_modern_meta,
        http::HttpClient,
        stdio::{StdioClient, StdioHealth},
    },
};

/// Canonical conformance check identifiers from `CHECK-CATALOGUE.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CheckId {
    #[serde(rename = "MCP-PIN-01")]
    McpPin01,
    #[serde(rename = "MCP-DISC-01")]
    McpDisc01,
    #[serde(rename = "MCP-META-01")]
    McpMeta01,
    #[serde(rename = "MCP-INIT-01")]
    McpInit01,
    #[serde(rename = "MCP-CACHE-01")]
    McpCache01,
    #[serde(rename = "MCP-CAP-01")]
    McpCap01,
    #[serde(rename = "MCP-TOOLS-01")]
    McpTools01,
    #[serde(rename = "MCP-RES-01")]
    McpRes01,
    #[serde(rename = "MCP-PROMPT-01")]
    McpPrompt01,
    #[serde(rename = "MCP-ERR-01")]
    McpErr01,
    #[serde(rename = "MCP-TIME-01")]
    McpTime01,
    #[serde(rename = "MCP-STDIO-01")]
    McpStdio01,
    #[serde(rename = "MCP-HTTP-01")]
    McpHttp01,
}

impl CheckId {
    /// All 13 conformance checks in deterministic catalogue order.
    pub const ALL: &'static [Self] = &[
        Self::McpPin01,
        Self::McpDisc01,
        Self::McpMeta01,
        Self::McpInit01,
        Self::McpCache01,
        Self::McpCap01,
        Self::McpTools01,
        Self::McpRes01,
        Self::McpPrompt01,
        Self::McpErr01,
        Self::McpTime01,
        Self::McpStdio01,
        Self::McpHttp01,
    ];

    /// Parse a check ID string (case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "MCP-PIN-01" => Some(Self::McpPin01),
            "MCP-DISC-01" => Some(Self::McpDisc01),
            "MCP-META-01" => Some(Self::McpMeta01),
            "MCP-INIT-01" => Some(Self::McpInit01),
            "MCP-CACHE-01" => Some(Self::McpCache01),
            "MCP-CAP-01" => Some(Self::McpCap01),
            "MCP-TOOLS-01" => Some(Self::McpTools01),
            "MCP-RES-01" => Some(Self::McpRes01),
            "MCP-PROMPT-01" => Some(Self::McpPrompt01),
            "MCP-ERR-01" => Some(Self::McpErr01),
            "MCP-TIME-01" => Some(Self::McpTime01),
            "MCP-STDIO-01" => Some(Self::McpStdio01),
            "MCP-HTTP-01" => Some(Self::McpHttp01),
            _ => None,
        }
    }

    /// String identifier (`MCP-*`).
    ///
    /// ```
    /// use mcpcheck::checks::CheckId;
    /// assert_eq!(CheckId::McpCache01.id_str(), "MCP-CACHE-01");
    /// ```
    pub fn id_str(self) -> &'static str {
        match self {
            Self::McpPin01 => "MCP-PIN-01",
            Self::McpDisc01 => "MCP-DISC-01",
            Self::McpMeta01 => "MCP-META-01",
            Self::McpInit01 => "MCP-INIT-01",
            Self::McpCache01 => "MCP-CACHE-01",
            Self::McpCap01 => "MCP-CAP-01",
            Self::McpTools01 => "MCP-TOOLS-01",
            Self::McpRes01 => "MCP-RES-01",
            Self::McpPrompt01 => "MCP-PROMPT-01",
            Self::McpErr01 => "MCP-ERR-01",
            Self::McpTime01 => "MCP-TIME-01",
            Self::McpStdio01 => "MCP-STDIO-01",
            Self::McpHttp01 => "MCP-HTTP-01",
        }
    }

    /// Short title for `--list-rules` and report entries.
    pub fn title(self) -> &'static str {
        match self {
            Self::McpPin01 => "Protocol version negotiation & unsupported-version error",
            Self::McpDisc01 => "Mandatory server/discover RPC & DiscoverResult shape",
            Self::McpMeta01 => "Stateless per-request _meta & header-body parity",
            Self::McpInit01 => "Legacy initialize + notifications/initialized handshake",
            Self::McpCache01 => "resultType & CacheableResult (ttlMs, cacheScope)",
            Self::McpCap01 => "Capability declaration matches implemented endpoints",
            Self::McpTools01 => "tools/list shape, JSON Schema 2020-12 & x-mcp-header",
            Self::McpRes01 => "resources/list & resources/templates/list shape & URIs",
            Self::McpPrompt01 => "prompts/list shape & argument definitions",
            Self::McpErr01 => "JSON-RPC 2.0 & MCP -32020..-32099 error compliance",
            Self::McpTime01 => "Per-request timeout & cancellation compliance",
            Self::McpStdio01 => "stdio newline framing, stdout purity & EOF shutdown",
            Self::McpHttp01 => "Streamable HTTP headers, Content-Type, SSE & status codes",
        }
    }

    /// Detailed description for `--list-rules` and SARIF rule metadata.
    pub fn description(self) -> &'static str {
        match self {
            Self::McpPin01 => {
                "Verifies protocol version negotiation and -32022 UnsupportedProtocolVersion handling."
            }
            Self::McpDisc01 => {
                "Verifies mandatory server/discover RPC and DiscoverResult fields in 2026-07-28."
            }
            Self::McpMeta01 => {
                "Verifies stateless per-request _meta enforcement and SEP-2243 HTTP header parity."
            }
            Self::McpInit01 => {
                "Verifies 2025-11-25 initialize and notifications/initialized handshake."
            }
            Self::McpCache01 => {
                "Verifies resultType, ttlMs, and cacheScope on 2026-07-28 results, including a complete resources/read when a resource is listed."
            }
            Self::McpCap01 => {
                "Verifies declared server capabilities match implemented RPC endpoints."
            }
            Self::McpTools01 => {
                "Verifies tools/list pagination, JSON Schema 2020-12, x-mcp-header, and icons."
            }
            Self::McpRes01 => {
                "Verifies resources/list and resources/templates/list RFC 3986/6570 URIs."
            }
            Self::McpPrompt01 => "Verifies prompts/list structure and argument definitions.",
            Self::McpErr01 => {
                "Verifies JSON-RPC 2.0 error envelopes and MCP reserved error ranges."
            }
            Self::McpTime01 => {
                "Verifies all RPC requests finish within --timeout and --suite-timeout."
            }
            Self::McpStdio01 => {
                "Verifies stdio JSON-RPC line framing, stdout purity, and graceful EOF exit."
            }
            Self::McpHttp01 => {
                "Verifies Streamable HTTP Content-Type, SSE, status codes, and session rules."
            }
        }
    }
}

/// Execution outcome of a single conformance check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Fail,
    Warn,
    Skip,
}

impl CheckStatus {
    /// Deterministic uppercase badge for human text output.
    pub fn badge(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Warn => "WARN",
            Self::Skip => "SKIP",
        }
    }
}

/// Structured result of one conformance check.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckResult {
    pub id: CheckId,
    pub title: String,
    pub status: CheckStatus,
    pub severity: String,
    pub duration_ms: u64,
    pub message: String,
    pub details: Vec<String>,
}

impl CheckResult {
    pub fn new(
        id: CheckId,
        status: CheckStatus,
        duration_ms: u64,
        message: impl Into<String>,
        details: Vec<String>,
    ) -> Self {
        let severity = match status {
            CheckStatus::Warn => "warning",
            _ => "error",
        };
        Self {
            id,
            title: id.title().to_owned(),
            status,
            severity: severity.to_owned(),
            duration_ms,
            message: message.into(),
            details,
        }
    }
}

/// Check selection filter derived from `--only` and `--skip`.
#[derive(Debug, Clone, Default)]
pub struct RuleFilter {
    pub only_checks: Option<HashSet<CheckId>>,
    pub skip_checks: HashSet<CheckId>,
}

impl RuleFilter {
    pub fn is_check_selected(&self, id: CheckId) -> bool {
        if self.skip_checks.contains(&id) {
            return false;
        }
        match &self.only_checks {
            Some(only) => only.contains(&id),
            None => true,
        }
    }
}

/// Target specification for running the conformance suite.
#[derive(Debug, Clone)]
pub enum RunTarget {
    Stdio {
        executable: String,
        args: Vec<String>,
        display: String,
    },
    Http {
        endpoint: String,
    },
}

/// Raw outcome of executing the conformance suite before formatting.
#[derive(Debug, Clone)]
pub struct SuiteExecution {
    pub transport: TransportKind,
    pub endpoint_display: String,
    pub requested_profile: ProfileMode,
    pub effective_profile: EffectiveProfile,
    pub detected_era: DetectedEra,
    pub negotiated_protocol_version: Option<String>,
    pub completed: bool,
    pub timed_out: bool,
    pub transport_error: Option<String>,
    pub duration_ms: u64,
    pub checks: Vec<CheckResult>,
    pub discovered_server_name: Option<String>,
    pub lint_bundle: LintBundle,
    pub custom_header_names: Vec<String>,
}

enum TransportConn {
    Stdio(Box<StdioClient>),
    Http(HttpClient),
}

impl TransportConn {
    fn kind(&self) -> TransportKind {
        match self {
            Self::Stdio(_) => TransportKind::Stdio,
            Self::Http(_) => TransportKind::Http,
        }
    }

    async fn call(
        &mut self,
        method: &str,
        params: Option<Value>,
        header_protocol_version: Option<&str>,
        header_method_override: Option<&str>,
    ) -> Result<WireResponse, TransportError> {
        match self {
            Self::Stdio(client) => client.call(method, params).await,
            Self::Http(client) => {
                client
                    .call(
                        method,
                        params,
                        header_protocol_version,
                        header_method_override,
                    )
                    .await
            }
        }
    }

    async fn send_initialized(&mut self) -> Result<Option<WireResponse>, TransportError> {
        match self {
            Self::Stdio(client) => {
                let unexpected = client
                    .send_notification_and_check_silence(
                        "notifications/initialized",
                        None,
                        std::time::Duration::from_millis(40),
                    )
                    .await?;
                if let Some(frame) = unexpected {
                    Ok(Some(WireResponse {
                        request_id: None,
                        method: "notifications/initialized".to_owned(),
                        duration_ms: 0,
                        payload: Some(frame),
                        http_status: None,
                        content_type: None,
                        mcp_session_id: None,
                        x_accel_buffering: None,
                        sse_had_keepalive: false,
                        sse_notifications: Vec::new(),
                        sse_server_requests: Vec::new(),
                        sse_parse_error: None,
                        raw_body: String::new(),
                    }))
                } else {
                    Ok(None)
                }
            }
            Self::Http(client) => {
                let resp = client
                    .notify(
                        "notifications/initialized",
                        None,
                        Some(PINNED_COMPAT_VERSION),
                    )
                    .await?;
                Ok(Some(resp))
            }
        }
    }
}

/// Run the conformance suite with default `--max-pages 20`.
pub async fn run_suite(
    target: &RunTarget,
    requested_profile: ProfileMode,
    config: &TransportConfig,
    filter: &RuleFilter,
) -> SuiteExecution {
    run_suite_with_max_pages(target, requested_profile, config, filter, 20).await
}

/// Run the full v0.1 conformance suite end-to-end against `target`.
pub async fn run_suite_with_max_pages(
    target: &RunTarget,
    requested_profile: ProfileMode,
    config: &TransportConfig,
    filter: &RuleFilter,
    max_pages: usize,
) -> SuiteExecution {
    let suite_start = Instant::now();
    let custom_header_names: Vec<String> = config
        .custom_headers
        .iter()
        .map(|(k, _)| k.clone())
        .collect();
    let (transport_kind, endpoint_display) = match target {
        RunTarget::Stdio { display, .. } => (TransportKind::Stdio, display.clone()),
        RunTarget::Http { endpoint } => (TransportKind::Http, endpoint.clone()),
    };

    let mut conn = match target {
        RunTarget::Stdio {
            executable, args, ..
        } => match StdioClient::spawn(executable, args, config.clone()).await {
            Ok(client) => TransportConn::Stdio(Box::new(client)),
            Err(err) => {
                return aborted_execution(
                    transport_kind,
                    endpoint_display,
                    requested_profile,
                    suite_start.elapsed().as_millis() as u64,
                    err,
                    Vec::new(),
                    custom_header_names,
                );
            }
        },
        RunTarget::Http { endpoint } => match HttpClient::new(endpoint, config.clone()) {
            Ok(client) => TransportConn::Http(client),
            Err(err) => {
                return aborted_execution(
                    transport_kind,
                    endpoint_display,
                    requested_profile,
                    suite_start.elapsed().as_millis() as u64,
                    err,
                    Vec::new(),
                    custom_header_names,
                );
            }
        },
    };

    let suite_deadline = config.suite_timeout;
    let body = execute_inner(
        &mut conn,
        requested_profile,
        filter,
        config.request_timeout.as_millis() as u64,
        max_pages.max(1),
        suite_start,
    );

    let outcome = tokio::time::timeout(suite_deadline, body).await;

    let stdio_health: Option<StdioHealth> = match &mut conn {
        TransportConn::Stdio(client) => Some(client.graceful_shutdown().await),
        TransportConn::Http(_) => None,
    };

    match outcome {
        Ok(Ok(mut exec)) => {
            if let Some(health) = stdio_health
                && filter.is_check_selected(CheckId::McpStdio01)
            {
                let stdio_res = transports::evaluate_stdio_health(&health, exec.effective_profile);
                if let Some(slot) = exec.checks.iter_mut().find(|c| c.id == CheckId::McpStdio01) {
                    *slot = stdio_res;
                }
            }
            exec.endpoint_display = endpoint_display;
            exec.custom_header_names = custom_header_names;
            exec.duration_ms = suite_start.elapsed().as_millis() as u64;
            exec
        }
        Ok(Err((err, partial_checks))) => aborted_execution(
            transport_kind,
            endpoint_display,
            requested_profile,
            suite_start.elapsed().as_millis() as u64,
            err,
            partial_checks,
            custom_header_names,
        ),
        Err(_) => aborted_execution(
            transport_kind,
            endpoint_display,
            requested_profile,
            suite_start.elapsed().as_millis() as u64,
            TransportError::SuiteTimeout {
                suite_timeout_ms: suite_deadline.as_millis() as u64,
            },
            Vec::new(),
            custom_header_names,
        ),
    }
}

struct InnerState {
    effective: EffectiveProfile,
    detected_era: DetectedEra,
    negotiated_version: Option<String>,
    discover_resp: Option<WireResponse>,
    pin_neg_resp: Option<WireResponse>,
    init_resp: Option<WireResponse>,
    notif_resp: Option<WireResponse>,
    meta_probe_missing_caps: Option<WireResponse>,
    meta_probe_missing_ver: Option<WireResponse>,
    meta_probe_hdr_ver: Option<WireResponse>,
    meta_probe_hdr_method: Option<WireResponse>,
    tools_pages: Vec<WireResponse>,
    tools_second_page1: Option<WireResponse>,
    resources_pages: Vec<WireResponse>,
    templates_pages: Vec<WireResponse>,
    prompts_pages: Vec<WireResponse>,
    undeclared_probes: Vec<(&'static str, WireResponse)>,
    unknown_method_resp: Option<WireResponse>,
    unknown_tool_resp: Option<WireResponse>,
    unknown_resource_resp: Option<WireResponse>,
    get_probe: Option<RawHttpProbe>,
    responses: Vec<WireResponse>,
    cache_results: Vec<WireResponse>,
    server_name: Option<String>,
}

async fn execute_inner(
    conn: &mut TransportConn,
    requested: ProfileMode,
    filter: &RuleFilter,
    timeout_ms: u64,
    max_pages: usize,
    suite_start: Instant,
) -> Result<SuiteExecution, (TransportError, Vec<CheckResult>)> {
    let mut responses = Vec::new();
    let mut cache_results = Vec::new();

    let (effective, detected_era, discover_resp, init_resp, notif_resp) = match requested {
        ProfileMode::Modern => {
            let params = json!({
                "_meta": build_modern_meta(PINNED_MODERN_VERSION, true, true)
            });
            let disc = conn
                .call(
                    "server/discover",
                    Some(params),
                    Some(PINNED_MODERN_VERSION),
                    None,
                )
                .await
                .map_err(|e| (e, Vec::new()))?;
            responses.push(disc.clone());
            cache_results.push(disc.clone());
            (
                EffectiveProfile::Modern,
                DetectedEra::Modern,
                Some(disc),
                None,
                None,
            )
        }
        ProfileMode::Compat => {
            let init = send_compat_initialize(conn)
                .await
                .map_err(|e| (e, Vec::new()))?;
            responses.push(init.clone());
            let notif = conn.send_initialized().await.map_err(|e| (e, Vec::new()))?;
            if let Some(ref nr) = notif {
                responses.push(nr.clone());
            }
            (
                EffectiveProfile::Compat,
                DetectedEra::Compat,
                None,
                Some(init),
                notif,
            )
        }
        ProfileMode::Auto => {
            let params = json!({
                "_meta": build_modern_meta(PINNED_MODERN_VERSION, true, true)
            });
            let disc = conn
                .call(
                    "server/discover",
                    Some(params),
                    Some(PINNED_MODERN_VERSION),
                    None,
                )
                .await
                .map_err(|e| (e, Vec::new()))?;
            responses.push(disc.clone());
            if is_modern_discover_reply(&disc) {
                cache_results.push(disc.clone());
                (
                    EffectiveProfile::Modern,
                    DetectedEra::Modern,
                    Some(disc),
                    None,
                    None,
                )
            } else {
                let init = send_compat_initialize(conn)
                    .await
                    .map_err(|e| (e, Vec::new()))?;
                responses.push(init.clone());
                let notif = conn.send_initialized().await.map_err(|e| (e, Vec::new()))?;
                if let Some(ref nr) = notif {
                    responses.push(nr.clone());
                }
                (
                    EffectiveProfile::Compat,
                    DetectedEra::Compat,
                    None,
                    Some(init),
                    notif,
                )
            }
        }
    };

    // MCP-PIN-01 negative probe (1900-01-01)
    let mut pin_neg_resp = None;
    if effective == EffectiveProfile::Modern && filter.is_check_selected(CheckId::McpPin01) {
        let neg_params = json!({
            "_meta": build_modern_meta(UNSUPPORTED_PROBE_VERSION, true, true)
        });
        let neg = conn
            .call(
                "server/discover",
                Some(neg_params),
                Some(UNSUPPORTED_PROBE_VERSION),
                None,
            )
            .await
            .map_err(|e| (e, Vec::new()))?;
        responses.push(neg.clone());
        pin_neg_resp = Some(neg);
    }

    // MCP-META-01 negative probes
    let mut meta_probe_missing_caps = None;
    let mut meta_probe_missing_ver = None;
    let mut meta_probe_hdr_ver = None;
    let mut meta_probe_hdr_method = None;
    if effective == EffectiveProfile::Modern && filter.is_check_selected(CheckId::McpMeta01) {
        let p_caps = json!({
            "_meta": build_modern_meta(PINNED_MODERN_VERSION, false, true)
        });
        let r_caps = conn
            .call(
                "server/discover",
                Some(p_caps),
                Some(PINNED_MODERN_VERSION),
                None,
            )
            .await
            .map_err(|e| (e, Vec::new()))?;
        responses.push(r_caps.clone());
        meta_probe_missing_caps = Some(r_caps);

        let p_ver = json!({
            "_meta": build_modern_meta(PINNED_MODERN_VERSION, true, false)
        });
        let r_ver = conn
            .call(
                "server/discover",
                Some(p_ver),
                Some(PINNED_MODERN_VERSION),
                None,
            )
            .await
            .map_err(|e| (e, Vec::new()))?;
        responses.push(r_ver.clone());
        meta_probe_missing_ver = Some(r_ver);

        if conn.kind() == TransportKind::Http {
            let p_hver = json!({
                "_meta": build_modern_meta(PINNED_COMPAT_VERSION, true, true)
            });
            let r_hver = conn
                .call(
                    "server/discover",
                    Some(p_hver),
                    Some(PINNED_MODERN_VERSION),
                    None,
                )
                .await
                .map_err(|e| (e, Vec::new()))?;
            responses.push(r_hver.clone());
            meta_probe_hdr_ver = Some(r_hver);

            let p_hmeth = json!({
                "_meta": build_modern_meta(PINNED_MODERN_VERSION, true, true)
            });
            let r_hmeth = conn
                .call(
                    "server/discover",
                    Some(p_hmeth),
                    Some(PINNED_MODERN_VERSION),
                    Some("tools/list"),
                )
                .await
                .map_err(|e| (e, Vec::new()))?;
            responses.push(r_hmeth.clone());
            meta_probe_hdr_method = Some(r_hmeth);
        }
    }

    // Extract capabilities from DiscoverResult / InitializeResult.
    let capabilities = match effective {
        EffectiveProfile::Modern => discover_resp
            .as_ref()
            .and_then(|r| r.payload.as_ref())
            .and_then(|p| p.get("result"))
            .and_then(|res| res.get("capabilities"))
            .cloned(),
        EffectiveProfile::Compat => init_resp
            .as_ref()
            .and_then(|r| r.payload.as_ref())
            .and_then(|p| p.get("result"))
            .and_then(|res| res.get("capabilities"))
            .cloned(),
    };

    let caps_obj = capabilities.as_ref().and_then(Value::as_object);
    let tools_declared = caps_obj
        .and_then(|c| c.get("tools"))
        .map(Value::is_object)
        .unwrap_or(false);
    let resources_declared = caps_obj
        .and_then(|c| c.get("resources"))
        .map(Value::is_object)
        .unwrap_or(false);
    let prompts_declared = caps_obj
        .and_then(|c| c.get("prompts"))
        .map(Value::is_object)
        .unwrap_or(false);

    let mut tools_pages = Vec::new();
    let mut tools_second_page1 = None;
    let mut resources_pages = Vec::new();
    let mut templates_pages = Vec::new();
    let mut prompts_pages = Vec::new();
    let mut undeclared_probes = Vec::new();

    if caps_obj.is_some() {
        if tools_declared {
            tools_pages = paginate_endpoint(
                conn,
                effective,
                "tools/list",
                max_pages,
                &mut responses,
                &mut cache_results,
            )
            .await
            .map_err(|e| (e, Vec::new()))?;

            if effective == EffectiveProfile::Modern
                && filter.is_check_selected(CheckId::McpTools01)
                && tools_pages
                    .first()
                    .and_then(|r| r.payload.as_ref())
                    .and_then(|p| p.get("result"))
                    .is_some()
            {
                let second = call_with_profile(conn, effective, "tools/list", None)
                    .await
                    .map_err(|e| (e, Vec::new()))?;
                responses.push(second.clone());
                cache_results.push(second.clone());
                tools_second_page1 = Some(second);
            }
        } else if filter.is_check_selected(CheckId::McpCap01) {
            let probe = call_with_profile(conn, effective, "tools/list", None)
                .await
                .map_err(|e| (e, Vec::new()))?;
            responses.push(probe.clone());
            undeclared_probes.push(("tools/list", probe));
        }

        if resources_declared {
            resources_pages = paginate_endpoint(
                conn,
                effective,
                "resources/list",
                max_pages,
                &mut responses,
                &mut cache_results,
            )
            .await
            .map_err(|e| (e, Vec::new()))?;

            templates_pages = paginate_endpoint(
                conn,
                effective,
                "resources/templates/list",
                max_pages,
                &mut responses,
                &mut cache_results,
            )
            .await
            .map_err(|e| (e, Vec::new()))?;

            // MCP-CACHE-01 success probe: a complete resources/read of the first
            // listed uri. The missing-resource error probe below is a different call.
            if effective == EffectiveProfile::Modern
                && filter.is_check_selected(CheckId::McpCache01)
                && let Some(uri) = first_listed_resource_uri(&resources_pages)
            {
                let mut extra = Map::new();
                extra.insert("uri".to_owned(), Value::String(uri));
                let read = call_with_profile(conn, effective, "resources/read", Some(extra))
                    .await
                    .map_err(|e| (e, Vec::new()))?;
                responses.push(read.clone());
                cache_results.push(read);
            }
        } else if filter.is_check_selected(CheckId::McpCap01) {
            let probe = call_with_profile(conn, effective, "resources/list", None)
                .await
                .map_err(|e| (e, Vec::new()))?;
            responses.push(probe.clone());
            undeclared_probes.push(("resources/list", probe));
        }

        if prompts_declared {
            prompts_pages = paginate_endpoint(
                conn,
                effective,
                "prompts/list",
                max_pages,
                &mut responses,
                &mut cache_results,
            )
            .await
            .map_err(|e| (e, Vec::new()))?;
        } else if filter.is_check_selected(CheckId::McpCap01) {
            let probe = call_with_profile(conn, effective, "prompts/list", None)
                .await
                .map_err(|e| (e, Vec::new()))?;
            responses.push(probe.clone());
            undeclared_probes.push(("prompts/list", probe));
        }
    }

    // MCP-ERR-01 active error probes (also feeds MCP-HTTP-01 404 check on unknown method)
    let mut unknown_method_resp = None;
    let mut unknown_tool_resp = None;
    let mut unknown_resource_resp = None;
    if filter.is_check_selected(CheckId::McpErr01) || filter.is_check_selected(CheckId::McpHttp01) {
        let um = call_with_profile(conn, effective, "mcpcheck/nonexistent", None)
            .await
            .map_err(|e| (e, Vec::new()))?;
        responses.push(um.clone());
        unknown_method_resp = Some(um);
    }
    if filter.is_check_selected(CheckId::McpErr01) {
        if tools_declared {
            let mut extra = Map::new();
            extra.insert(
                "name".to_owned(),
                Value::String("__mcpcheck_unknown_tool__".to_owned()),
            );
            extra.insert("arguments".to_owned(), json!({}));
            let ut = call_with_profile(conn, effective, "tools/call", Some(extra))
                .await
                .map_err(|e| (e, Vec::new()))?;
            responses.push(ut.clone());
            unknown_tool_resp = Some(ut);
        }
        if resources_declared {
            let mut extra = Map::new();
            extra.insert(
                "uri".to_owned(),
                Value::String("mcpcheck://nonexistent/404".to_owned()),
            );
            let ur = call_with_profile(conn, effective, "resources/read", Some(extra))
                .await
                .map_err(|e| (e, Vec::new()))?;
            responses.push(ur.clone());
            unknown_resource_resp = Some(ur);
        }
    }

    let get_probe = if let TransportConn::Http(http_client) = conn
        && filter.is_check_selected(CheckId::McpHttp01)
    {
        let ver = match effective {
            EffectiveProfile::Modern => Some(PINNED_MODERN_VERSION),
            EffectiveProfile::Compat => Some(PINNED_COMPAT_VERSION),
        };
        Some(
            http_client
                .probe_get(ver)
                .await
                .map_err(|e| (e, Vec::new()))?,
        )
    } else {
        None
    };

    let state = InnerState {
        effective,
        detected_era,
        negotiated_version: None,
        discover_resp,
        pin_neg_resp,
        init_resp,
        notif_resp,
        meta_probe_missing_caps,
        meta_probe_missing_ver,
        meta_probe_hdr_ver,
        meta_probe_hdr_method,
        tools_pages,
        tools_second_page1,
        resources_pages,
        templates_pages,
        prompts_pages,
        undeclared_probes,
        unknown_method_resp,
        unknown_tool_resp,
        unknown_resource_resp,
        get_probe,
        responses,
        cache_results,
        server_name: None,
    };

    let mut exec = evaluate_checks(
        conn.kind(),
        requested,
        state,
        capabilities.as_ref(),
        tools_declared,
        resources_declared,
        prompts_declared,
        filter,
        timeout_ms,
    );
    exec.duration_ms = suite_start.elapsed().as_millis() as u64;
    Ok(exec)
}

async fn call_with_profile(
    conn: &mut TransportConn,
    effective: EffectiveProfile,
    method: &str,
    extra_params: Option<Map<String, Value>>,
) -> Result<WireResponse, TransportError> {
    match effective {
        EffectiveProfile::Modern => {
            let mut map = extra_params.unwrap_or_default();
            map.insert(
                "_meta".to_owned(),
                build_modern_meta(PINNED_MODERN_VERSION, true, true),
            );
            conn.call(
                method,
                Some(Value::Object(map)),
                Some(PINNED_MODERN_VERSION),
                None,
            )
            .await
        }
        EffectiveProfile::Compat => {
            let params = extra_params.map(Value::Object);
            conn.call(method, params, Some(PINNED_COMPAT_VERSION), None)
                .await
        }
    }
}

fn first_listed_resource_uri(pages: &[WireResponse]) -> Option<String> {
    for page in pages {
        let Some(resources) = page
            .payload
            .as_ref()
            .and_then(|payload| payload.get("result"))
            .and_then(|result| result.get("resources"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for resource in resources {
            if let Some(uri) = resource.get("uri").and_then(Value::as_str)
                && !uri.is_empty()
            {
                return Some(uri.to_owned());
            }
        }
    }
    None
}

async fn paginate_endpoint(
    conn: &mut TransportConn,
    effective: EffectiveProfile,
    method: &str,
    max_pages: usize,
    all_responses: &mut Vec<WireResponse>,
    cache_results: &mut Vec<WireResponse>,
) -> Result<Vec<WireResponse>, TransportError> {
    let mut pages = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors = HashSet::new();

    for _ in 0..max_pages {
        let extra = cursor.as_ref().map(|c| {
            let mut m = Map::new();
            m.insert("cursor".to_owned(), Value::String(c.clone()));
            m
        });
        let resp = call_with_profile(conn, effective, method, extra).await?;
        all_responses.push(resp.clone());
        cache_results.push(resp.clone());

        let next_cursor = resp
            .payload
            .as_ref()
            .and_then(|p| p.get("result"))
            .and_then(|r| r.get("nextCursor"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        pages.push(resp);

        match next_cursor {
            Some(c) if !c.is_empty() && seen_cursors.insert(c.clone()) => {
                cursor = Some(c);
            }
            _ => break,
        }
    }

    Ok(pages)
}

async fn send_compat_initialize(conn: &mut TransportConn) -> Result<WireResponse, TransportError> {
    let params = json!({
        "protocolVersion": PINNED_COMPAT_VERSION,
        "capabilities": {},
        "clientInfo": {
            "name": "mcpcheck",
            "version": env!("CARGO_PKG_VERSION")
        }
    });
    conn.call("initialize", Some(params), None, None).await
}

fn is_modern_discover_reply(resp: &WireResponse) -> bool {
    if let Some(payload) = &resp.payload {
        if payload.get("result").is_some() {
            return true;
        }
        if let Some(code) = payload
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64)
        {
            return code == -32022 || code == -32020 || code == -32021;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn evaluate_checks(
    transport: TransportKind,
    requested_profile: ProfileMode,
    mut state: InnerState,
    capabilities: Option<&Value>,
    tools_declared: bool,
    resources_declared: bool,
    prompts_declared: bool,
    filter: &RuleFilter,
    timeout_ms: u64,
) -> SuiteExecution {
    let advertised_extensions: HashSet<String> = capabilities
        .and_then(|c| c.get("extensions"))
        .and_then(Value::as_object)
        .map(|obj| obj.keys().cloned().collect())
        .unwrap_or_default();

    let lint_bundle = collect_lint_bundle(&state);

    let mut checks = Vec::new();

    for &id in CheckId::ALL {
        if !filter.is_check_selected(id) {
            checks.push(CheckResult::new(
                id,
                CheckStatus::Skip,
                0,
                "Excluded by --only / --skip filter",
                Vec::new(),
            ));
            continue;
        }

        let res = match id {
            CheckId::McpPin01 => lifecycle::check_pin(
                state.effective,
                state.discover_resp.as_ref(),
                state.pin_neg_resp.as_ref(),
                state.init_resp.as_ref(),
                &mut state.negotiated_version,
            ),
            CheckId::McpDisc01 => lifecycle::check_discover(
                state.effective,
                state.discover_resp.as_ref(),
                &mut state.server_name,
            ),
            CheckId::McpMeta01 => lifecycle::check_meta(
                transport,
                state.effective,
                state.discover_resp.as_ref(),
                state.meta_probe_missing_caps.as_ref(),
                state.meta_probe_missing_ver.as_ref(),
                state.meta_probe_hdr_ver.as_ref(),
                state.meta_probe_hdr_method.as_ref(),
                &state.responses,
                &advertised_extensions,
            ),
            CheckId::McpInit01 => lifecycle::check_init(
                transport,
                state.effective,
                state.init_resp.as_ref(),
                state.notif_resp.as_ref(),
                &mut state.server_name,
            ),
            CheckId::McpCache01 => lifecycle::check_cache(
                state.effective,
                &state.cache_results,
                &[
                    ("tools/list", &state.tools_pages),
                    ("resources/list", &state.resources_pages),
                    ("resources/templates/list", &state.templates_pages),
                    ("prompts/list", &state.prompts_pages),
                ],
            ),
            CheckId::McpCap01 => lifecycle::check_capabilities(
                state.effective,
                capabilities,
                &lifecycle::CapabilityProbes {
                    tools_pages: &state.tools_pages,
                    resources_pages: &state.resources_pages,
                    prompts_pages: &state.prompts_pages,
                    undeclared_probes: &state.undeclared_probes,
                },
            ),
            CheckId::McpTools01 => schemas::check_tools(
                state.effective,
                tools_declared,
                &state.tools_pages,
                state.tools_second_page1.as_ref(),
            ),
            CheckId::McpRes01 => schemas::check_resources(
                resources_declared,
                &state.resources_pages,
                &state.templates_pages,
            ),
            CheckId::McpPrompt01 => schemas::check_prompts(prompts_declared, &state.prompts_pages),
            CheckId::McpErr01 => errors_and_time::check_errors(
                state.effective,
                &state.responses,
                &errors_and_time::ErrorProbes {
                    unknown_method: state.unknown_method_resp.as_ref(),
                    unknown_tool: state.unknown_tool_resp.as_ref(),
                    unknown_resource: state.unknown_resource_resp.as_ref(),
                },
            ),
            CheckId::McpTime01 => errors_and_time::check_time_ok(&state.responses, timeout_ms),
            CheckId::McpStdio01 => match transport {
                TransportKind::Stdio => CheckResult::new(
                    CheckId::McpStdio01,
                    CheckStatus::Pass,
                    0,
                    "Awaiting stdio EOF shutdown check",
                    Vec::new(),
                ),
                TransportKind::Http => CheckResult::new(
                    CheckId::McpStdio01,
                    CheckStatus::Skip,
                    0,
                    "Skipped on transport=http",
                    Vec::new(),
                ),
            },
            CheckId::McpHttp01 => match transport {
                TransportKind::Http => transports::evaluate_http_responses(
                    state.effective,
                    &state.responses,
                    state.get_probe.as_ref(),
                ),
                TransportKind::Stdio => CheckResult::new(
                    CheckId::McpHttp01,
                    CheckStatus::Skip,
                    0,
                    "Skipped on transport=stdio",
                    Vec::new(),
                ),
            },
        };
        checks.push(res);
    }

    SuiteExecution {
        transport,
        endpoint_display: String::new(),
        requested_profile,
        effective_profile: state.effective,
        detected_era: state.detected_era,
        negotiated_protocol_version: state.negotiated_version,
        completed: true,
        timed_out: false,
        transport_error: None,
        duration_ms: 0,
        checks,
        discovered_server_name: state.server_name,
        lint_bundle,
        custom_header_names: Vec::new(),
    }
}

fn collect_lint_bundle(state: &InnerState) -> LintBundle {
    let mut bundle = LintBundle::default();

    // 1. Discovery / Handshake instructions + serverInfo
    if let Some(disc_res) = state
        .discover_resp
        .as_ref()
        .and_then(|r| r.payload.as_ref())
        .and_then(|p| p.get("result"))
    {
        if let Some(instr) = disc_res.get("instructions").and_then(Value::as_str) {
            bundle.surfaces.push(LintSurface {
                item_key: "discover".to_owned(),
                target_path: "discover/instructions".to_owned(),
                kind: SurfaceKind::Description,
                text: instr.to_owned(),
            });
        }
        if let Some(sinfo) = disc_res
            .get("_meta")
            .and_then(|m| m.get("io.modelcontextprotocol/serverInfo"))
        {
            collect_server_info("discover", sinfo, &mut bundle);
        }
    }
    if let Some(init_res) = state
        .init_resp
        .as_ref()
        .and_then(|r| r.payload.as_ref())
        .and_then(|p| p.get("result"))
    {
        if let Some(instr) = init_res.get("instructions").and_then(Value::as_str) {
            bundle.surfaces.push(LintSurface {
                item_key: "initialize".to_owned(),
                target_path: "initialize/instructions".to_owned(),
                kind: SurfaceKind::Description,
                text: instr.to_owned(),
            });
        }
        if let Some(sinfo) = init_res.get("serverInfo") {
            collect_server_info("initialize", sinfo, &mut bundle);
        }
    }

    // 2. Tools
    let mut tool_idx = 0usize;
    for page in &state.tools_pages {
        if let Some(tools) = page
            .payload
            .as_ref()
            .and_then(|p| p.get("result"))
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array)
        {
            for tool in tools {
                bundle.total_tools_bytes +=
                    serde_json::to_string(tool).map(|s| s.len()).unwrap_or(0);
                let item_key = format!("tools[{tool_idx}]");
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/name"),
                    SurfaceKind::Identifier,
                    tool.get("name"),
                );
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/title"),
                    SurfaceKind::Title,
                    tool.get("title"),
                );
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/description"),
                    SurfaceKind::Description,
                    tool.get("description"),
                );
                if let Some(ann) = tool.get("annotations") {
                    push_str(
                        &mut bundle,
                        &item_key,
                        &format!("{item_key}/annotations/title"),
                        SurfaceKind::Title,
                        ann.get("title"),
                    );
                }
                for schema_key in ["inputSchema", "outputSchema"] {
                    if let Some(schema) = tool.get(schema_key)
                        && schema.is_object()
                    {
                        let schema_path = format!("{item_key}/{schema_key}");
                        bundle.schemas.push(LintSchemaTarget {
                            target_path: schema_path.clone(),
                            schema: schema.clone(),
                        });
                        collect_schema_strings(&item_key, &schema_path, schema, &mut bundle);
                    }
                }
                tool_idx += 1;
            }
        }
    }
    bundle.tools_count = tool_idx;

    // 3. Prompts
    let mut prompt_idx = 0usize;
    for page in &state.prompts_pages {
        if let Some(prompts) = page
            .payload
            .as_ref()
            .and_then(|p| p.get("result"))
            .and_then(|r| r.get("prompts"))
            .and_then(Value::as_array)
        {
            for prompt in prompts {
                let item_key = format!("prompts[{prompt_idx}]");
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/name"),
                    SurfaceKind::Identifier,
                    prompt.get("name"),
                );
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/title"),
                    SurfaceKind::Title,
                    prompt.get("title"),
                );
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/description"),
                    SurfaceKind::Description,
                    prompt.get("description"),
                );
                if let Some(args) = prompt.get("arguments").and_then(Value::as_array) {
                    for (arg_idx, arg) in args.iter().enumerate() {
                        push_str(
                            &mut bundle,
                            &item_key,
                            &format!("{item_key}/arguments[{arg_idx}]/name"),
                            SurfaceKind::Identifier,
                            arg.get("name"),
                        );
                        push_str(
                            &mut bundle,
                            &item_key,
                            &format!("{item_key}/arguments[{arg_idx}]/description"),
                            SurfaceKind::Description,
                            arg.get("description"),
                        );
                    }
                }
                prompt_idx += 1;
            }
        }
    }
    bundle.prompts_count = prompt_idx;

    // 4. Resources and Templates
    let mut res_idx = 0usize;
    for page in &state.resources_pages {
        if let Some(resources) = page
            .payload
            .as_ref()
            .and_then(|p| p.get("result"))
            .and_then(|r| r.get("resources"))
            .and_then(Value::as_array)
        {
            for res in resources {
                let item_key = format!("resources[{res_idx}]");
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/name"),
                    SurfaceKind::Identifier,
                    res.get("name"),
                );
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/title"),
                    SurfaceKind::Title,
                    res.get("title"),
                );
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/description"),
                    SurfaceKind::Description,
                    res.get("description"),
                );
                res_idx += 1;
            }
        }
    }
    bundle.resources_count = res_idx;

    let mut tmpl_idx = 0usize;
    for page in &state.templates_pages {
        if let Some(templates) = page
            .payload
            .as_ref()
            .and_then(|p| p.get("result"))
            .and_then(|r| r.get("resourceTemplates"))
            .and_then(Value::as_array)
        {
            for tmpl in templates {
                let item_key = format!("resourceTemplates[{tmpl_idx}]");
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/name"),
                    SurfaceKind::Identifier,
                    tmpl.get("name"),
                );
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/title"),
                    SurfaceKind::Title,
                    tmpl.get("title"),
                );
                push_str(
                    &mut bundle,
                    &item_key,
                    &format!("{item_key}/description"),
                    SurfaceKind::Description,
                    tmpl.get("description"),
                );
                tmpl_idx += 1;
            }
        }
    }
    bundle.templates_count = tmpl_idx;

    bundle
}

fn collect_server_info(item_key: &str, sinfo: &Value, bundle: &mut LintBundle) {
    push_str(
        bundle,
        item_key,
        "serverInfo/name",
        SurfaceKind::Identifier,
        sinfo.get("name"),
    );
    push_str(
        bundle,
        item_key,
        "serverInfo/description",
        SurfaceKind::Description,
        sinfo.get("description"),
    );
}

fn push_str(
    bundle: &mut LintBundle,
    item_key: &str,
    target_path: &str,
    kind: SurfaceKind,
    val: Option<&Value>,
) {
    if let Some(Value::String(s)) = val {
        bundle.surfaces.push(LintSurface {
            item_key: item_key.to_owned(),
            target_path: target_path.to_owned(),
            kind,
            text: s.clone(),
        });
    }
}

fn collect_schema_strings(item_key: &str, path: &str, val: &Value, bundle: &mut LintBundle) {
    let Some(obj) = val.as_object() else {
        if let Some(arr) = val.as_array() {
            for (idx, item) in arr.iter().enumerate() {
                collect_schema_strings(item_key, &format!("{path}[{idx}]"), item, bundle);
            }
        }
        return;
    };

    for (k, v) in obj {
        let child_path = format!("{path}/{k}");
        match k.as_str() {
            "description" | "title" | "$comment" | "default" | "const" => {
                if let Some(s) = v.as_str() {
                    let kind = if k == "description" {
                        SurfaceKind::Description
                    } else {
                        SurfaceKind::SchemaString
                    };
                    bundle.surfaces.push(LintSurface {
                        item_key: item_key.to_owned(),
                        target_path: child_path,
                        kind,
                        text: s.to_owned(),
                    });
                }
            }
            "examples" | "enum" => {
                if let Some(arr) = v.as_array() {
                    for (idx, elem) in arr.iter().enumerate() {
                        if let Some(s) = elem.as_str() {
                            bundle.surfaces.push(LintSurface {
                                item_key: item_key.to_owned(),
                                target_path: format!("{child_path}[{idx}]"),
                                kind: SurfaceKind::SchemaString,
                                text: s.to_owned(),
                            });
                        }
                    }
                }
            }
            _ => {
                if v.is_object() || v.is_array() {
                    collect_schema_strings(item_key, &child_path, v, bundle);
                }
            }
        }
    }
}

fn aborted_execution(
    transport: TransportKind,
    endpoint_display: String,
    requested_profile: ProfileMode,
    duration_ms: u64,
    err: TransportError,
    partial_checks: Vec<CheckResult>,
    custom_header_names: Vec<String>,
) -> SuiteExecution {
    let timed_out = matches!(
        err,
        TransportError::RequestTimeout { .. } | TransportError::SuiteTimeout { .. }
    );
    let err_msg = err.to_string();
    let mut checks = partial_checks;
    if checks.is_empty() {
        for &id in CheckId::ALL {
            if id == CheckId::McpTime01 && timed_out {
                checks.push(CheckResult::new(
                    id,
                    CheckStatus::Fail,
                    duration_ms,
                    err_msg.clone(),
                    vec![err_msg.clone()],
                ));
            } else {
                checks.push(CheckResult::new(
                    id,
                    CheckStatus::Skip,
                    0,
                    "Aborted before completion due to transport/timeout failure",
                    Vec::new(),
                ));
            }
        }
    }

    let effective_profile = match requested_profile {
        ProfileMode::Compat => EffectiveProfile::Compat,
        ProfileMode::Modern | ProfileMode::Auto => EffectiveProfile::Modern,
    };

    SuiteExecution {
        transport,
        endpoint_display,
        requested_profile,
        effective_profile,
        detected_era: DetectedEra::Unknown,
        negotiated_protocol_version: None,
        completed: false,
        timed_out,
        transport_error: Some(err_msg),
        duration_ms,
        checks,
        discovered_server_name: None,
        lint_bundle: LintBundle::default(),
        custom_header_names,
    }
}
