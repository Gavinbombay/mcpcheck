//! Transport abstraction and raw JSON-RPC wire-probe types for `mcpcheck`.

pub mod http;
pub mod stdio;

use std::time::Duration;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use rmcp::model::{ClientCapabilities, Implementation, ProtocolVersion};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::profile::PINNED_MODERN_VERSION;

/// Transport kind selected by CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Stdio,
    Http,
}

impl TransportKind {
    /// Canonical lowercase label for serialized reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Http => "http",
        }
    }
}

/// Transport-level and timeout errors mapped to CLI exit code `3`.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("failed to spawn stdio server '{command}': {reason}")]
    SpawnFailed { command: String, reason: String },

    #[error("request '{method}' timed out after {timeout_ms} ms")]
    RequestTimeout { method: String, timeout_ms: u64 },

    #[error("suite exceeded --suite-timeout of {suite_timeout_ms} ms")]
    SuiteTimeout { suite_timeout_ms: u64 },

    #[error("stdio server closed stdout unexpectedly while awaiting '{method}'")]
    UnexpectedEof { method: String },

    #[error("stdio I/O error during '{method}': {reason}")]
    StdioIo { method: String, reason: String },

    #[error("HTTP transport error connecting to '{endpoint}': {reason}")]
    HttpConnection { endpoint: String, reason: String },

    #[error("invalid HTTP endpoint URL '{endpoint}': {reason}")]
    InvalidUrl { endpoint: String, reason: String },
}

/// Captured metadata for a single JSON-RPC exchange over `stdio` or HTTP.
#[derive(Debug, Clone)]
pub struct WireResponse {
    pub request_id: Option<i64>,
    pub method: String,
    pub duration_ms: u64,
    pub payload: Option<Value>,
    pub http_status: Option<u16>,
    pub content_type: Option<String>,
    pub mcp_session_id: Option<String>,
    pub x_accel_buffering: Option<String>,
    pub sse_had_keepalive: bool,
    pub sse_notifications: Vec<Value>,
    pub sse_server_requests: Vec<Value>,
    pub sse_parse_error: Option<String>,
    pub raw_body: String,
}

/// Captured HTTP response for a raw non-RPC probe (e.g. unsolicited `GET`).
#[derive(Debug, Clone)]
pub struct RawHttpProbe {
    pub status: u16,
    pub content_type: Option<String>,
    pub duration_ms: u64,
}

/// Options governing transport connections, timeouts, and custom headers.
#[derive(Clone)]
pub struct TransportConfig {
    pub request_timeout: Duration,
    pub suite_timeout: Duration,
    pub shutdown_grace: Duration,
    pub custom_headers: Vec<(String, String)>,
    pub verbose: bool,
}

// Do not expose custom header values even when a caller formats the config with Debug.
impl std::fmt::Debug for TransportConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportConfig")
            .field("request_timeout", &self.request_timeout)
            .field("suite_timeout", &self.suite_timeout)
            .field("shutdown_grace", &self.shutdown_grace)
            .field(
                "custom_headers",
                &self
                    .custom_headers
                    .iter()
                    .map(|(name, _)| (name, "[R]"))
                    .collect::<Vec<_>>(),
            )
            .field("verbose", &self.verbose)
            .finish()
    }
}

/// Redact configured header values and bare authorization credentials from diagnostics.
/// Include JSON-escaped, percent-encoded and base64 forms of header echoes.
#[derive(Default)]
pub(crate) struct HeaderRedactor {
    values: Vec<String>,
}

impl HeaderRedactor {
    pub(crate) fn new(headers: &[(String, String)]) -> Self {
        let mut values = Vec::new();
        for (name, value) in headers {
            values.push(value.clone());
            if name.eq_ignore_ascii_case("authorization") {
                if let Some((_, credential)) = value.split_once(' ') {
                    values.push(credential.trim().to_owned());
                }
            } else if name.eq_ignore_ascii_case("cookie") {
                for cookie in value.split(';') {
                    if let Some((_, credential)) = cookie.split_once('=') {
                        values.push(credential.trim().to_owned());
                    }
                }
            }
        }
        values.retain(|v| !v.is_empty());
        let encoded: Vec<_> = values
            .iter()
            .flat_map(|v| {
                [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
                    .map(|engine| engine.encode(v.as_bytes()))
            })
            .collect();
        values.extend(encoded);
        let escaped: Vec<_> = values
            .iter()
            .map(|v| {
                let encoded = serde_json::to_string(v).expect("string serialization");
                encoded[1..encoded.len() - 1].to_owned()
            })
            .collect();
        values.extend(escaped);
        values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        values.dedup();
        Self { values }
    }

    pub(crate) fn redact(&self, text: &str) -> String {
        if self.values.is_empty() {
            return text.to_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut remaining = text;
        let may_be_encoded = text.contains(['%', '+']);
        while !remaining.is_empty() {
            let matched = self
                .values
                .iter()
                .filter_map(|v| {
                    if may_be_encoded {
                        percent_prefix_len(remaining.as_bytes(), v.as_bytes())
                            .or_else(|| remaining.starts_with(v.as_str()).then_some(v.len()))
                    } else {
                        remaining.starts_with(v.as_str()).then_some(v.len())
                    }
                })
                .max();
            if let Some(len) = matched {
                out.push_str("[R]");
                remaining = &remaining[len..];
            } else {
                let ch = remaining.chars().next().expect("nonempty string");
                out.push(ch);
                remaining = &remaining[ch.len_utf8()..];
            }
        }
        out
    }
}

/// Match a value against a URL-encoded prefix without altering unrelated text.
/// Accept mixed literal/escaped bytes, either hex case and form-encoded spaces.
fn percent_prefix_len(mut input: &[u8], value: &[u8]) -> Option<usize> {
    let original_len = input.len();
    for &byte in value {
        if let [b'%', high, low, ..] = input
            && (char::from(*high)
                .to_digit(16)
                .zip(char::from(*low).to_digit(16)))
            .is_some_and(|(h, l)| (h * 16 + l) as u8 == byte)
        {
            input = &input[3..];
        } else if input.first() == Some(&byte) || (byte == b' ' && input.first() == Some(&b'+')) {
            input = &input[1..];
        } else {
            return None;
        }
    }
    Some(original_len - input.len())
}

/// Build the canonical `2026-07-28` `_meta` map for a modern client request.
pub fn build_modern_meta(
    protocol_version: &str,
    include_capabilities: bool,
    include_version: bool,
) -> Value {
    let mut meta = Map::new();
    if include_version {
        meta.insert(
            "io.modelcontextprotocol/protocolVersion".to_owned(),
            Value::String(protocol_version.to_owned()),
        );
    }
    if include_capabilities {
        let caps = serde_json::to_value(ClientCapabilities::default())
            .unwrap_or_else(|_| Value::Object(Map::new()));
        meta.insert(
            "io.modelcontextprotocol/clientCapabilities".to_owned(),
            caps,
        );
    }
    let client_info = Implementation::new("mcpcheck", env!("CARGO_PKG_VERSION"));
    if let Ok(info_val) = serde_json::to_value(client_info) {
        meta.insert("io.modelcontextprotocol/clientInfo".to_owned(), info_val);
    }
    Value::Object(meta)
}

/// Build a JSON-RPC 2.0 request frame with optional `params`.
pub fn build_jsonrpc_request(id: i64, method: &str, params: Option<Value>) -> Value {
    let mut obj = Map::new();
    obj.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
    obj.insert("id".to_owned(), json!(id));
    obj.insert("method".to_owned(), Value::String(method.to_owned()));
    if let Some(p) = params {
        obj.insert("params".to_owned(), p);
    }
    Value::Object(obj)
}

/// Build a JSON-RPC 2.0 notification frame (no `id`).
pub fn build_jsonrpc_notification(method: &str, params: Option<Value>) -> Value {
    let mut obj = Map::new();
    obj.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
    obj.insert("method".to_owned(), Value::String(method.to_owned()));
    if let Some(p) = params {
        obj.insert("params".to_owned(), p);
    }
    Value::Object(obj)
}

/// Helper returning `rmcp`'s pinned `2026-07-28` `ProtocolVersion`.
pub fn rmcp_modern_version() -> ProtocolVersion {
    debug_assert_eq!(
        ProtocolVersion::V_2026_07_28.as_str(),
        PINNED_MODERN_VERSION
    );
    ProtocolVersion::V_2026_07_28
}

/// Minimal `rmcp::ClientHandler` implementation used for `rmcp` lifecycle round-trips.
#[derive(Debug, Clone, Default)]
pub struct McpCheckClientHandler;

impl rmcp::ClientHandler for McpCheckClientHandler {
    fn get_info(&self) -> rmcp::model::ClientConfig {
        rmcp::model::ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("mcpcheck", env!("CARGO_PKG_VERSION")),
        )
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    #[test]
    fn redacts_transformed_header_values_and_bare_credentials() {
        let headers = [
            ("Authorization".to_owned(), "Bearer fixture+/>".to_owned()),
            (
                "Cookie".to_owned(),
                "session=fixture cookie; other=demo%".to_owned(),
            ),
            ("X-Example".to_owned(), "fixture-???".to_owned()),
        ];
        let redactor = HeaderRedactor::new(&headers);
        for echo in [
            "Bearer%20fixture%2b%2F%3e",
            "fixture%2B/%3E",
            "%66%69%78%74%75%72%65%2B%2F%3E",
            "session%3Dfixture+cookie%3b+other%3Ddemo%25",
            "fixture+cookie",
            "demo%25",
            "fixture-%3f%3F?",
        ] {
            assert_eq!(
                redactor.redact(&format!("before {echo} after")),
                "before [R] after"
            );
        }
        for value in [
            "Bearer fixture+/>",
            "fixture+/>",
            "fixture cookie",
            "demo%",
            "fixture-???",
        ] {
            for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
                let echo = engine.encode(value);
                assert_eq!(
                    redactor.redact(&format!("before {echo} after")),
                    "before [R] after"
                );
            }
        }
        assert_eq!(
            redactor.redact("unrelated %2f path+segment and %ZZ"),
            "unrelated %2f path+segment and %ZZ"
        );
        assert_eq!(
            HeaderRedactor::default().redact("untouched %20 +"),
            "untouched %20 +"
        );
    }

    #[test]
    fn redacts_header_values_credentials_and_escaped_echoes() {
        let headers = vec![
            ("aUtHoRiZaTiOn".to_owned(), "Bearer fixture-auth".to_owned()),
            ("Cookie".to_owned(), "session=fixture-cookie".to_owned()),
            ("X-API-Key".to_owned(), "fixture-\"key".to_owned()),
        ];
        let redactor = HeaderRedactor::new(&headers);
        assert_eq!(redactor.redact("Bearer fixture-auth fixture-auth session=fixture-cookie fixture-cookie fixture-\"key fixture-\\\"key"), "[R] [R] [R] [R] [R] [R]");
        let config = TransportConfig {
            custom_headers: headers,
            request_timeout: Duration::from_secs(1),
            suite_timeout: Duration::from_secs(1),
            shutdown_grace: Duration::from_secs(1),
            verbose: true,
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains("fixture-"));
        assert!(debug.contains("[R]"));
    }
}
