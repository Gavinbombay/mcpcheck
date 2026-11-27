//! Streamable HTTP MCP client (SEP-2243 headers, SSE parsing, and `rmcp` helper).

use std::{
    collections::HashMap,
    str::FromStr,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use rmcp::{
    RoleClient,
    service::{ClientLifecycleMode, RunningService, serve_client_with_lifecycle},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::Value;

use crate::transport::{
    HeaderRedactor, McpCheckClientHandler, RawHttpProbe, TransportConfig, TransportError,
    WireResponse, build_jsonrpc_notification, build_jsonrpc_request,
};

const BASE64_SENTINEL_PREFIX: &str = "=?base64?";
const BASE64_SENTINEL_SUFFIX: &str = "?=";
// Match the SDK's default JSON response limit, including raw SSE response bytes.
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Encode an `Mcp-Name` header value using SEP-2243 `=?base64?...?=` framing when unsafe.
pub fn encode_mcp_name_header(raw: &str) -> String {
    if needs_base64_wrapping(raw) {
        let encoded = STANDARD.encode(raw.as_bytes());
        format!("{BASE64_SENTINEL_PREFIX}{encoded}{BASE64_SENTINEL_SUFFIX}")
    } else {
        raw.to_owned()
    }
}

/// Decode a SEP-2243 `=?base64?...?=` header value back into UTF-8 bytes when wrapped.
pub fn decode_mcp_name_header(header_val: &str) -> Result<String, String> {
    if let Some(inner) = header_val
        .strip_prefix(BASE64_SENTINEL_PREFIX)
        .and_then(|rest| rest.strip_suffix(BASE64_SENTINEL_SUFFIX))
    {
        let decoded = STANDARD
            .decode(inner.as_bytes())
            .map_err(|err| format!("invalid base64 in Mcp-Name: {err}"))?;
        String::from_utf8(decoded).map_err(|err| format!("invalid UTF-8 in Mcp-Name: {err}"))
    } else {
        Ok(header_val.to_owned())
    }
}

fn needs_base64_wrapping(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let bytes = value.as_bytes();
    if matches!(bytes.first(), Some(b' ' | b'\t')) || matches!(bytes.last(), Some(b' ' | b'\t')) {
        return true;
    }
    if value
        .chars()
        .any(|c| (c as u32) < 0x20 || (c as u32) > 0x7E)
    {
        return true;
    }
    value.starts_with(BASE64_SENTINEL_PREFIX) && value.ends_with(BASE64_SENTINEL_SUFFIX)
}

/// Extract the SEP-2243 `Mcp-Name` target from request `params` if applicable.
pub fn extract_mcp_name(method: &str, params: Option<&Value>) -> Option<String> {
    let params = params?;
    let field = match method {
        "tools/call" | "prompts/get" => "name",
        "resources/read" | "resources/subscribe" | "resources/unsubscribe" => "uri",
        "tasks/get" | "tasks/update" | "tasks/cancel" => "taskId",
        _ => return None,
    };
    params.get(field)?.as_str().map(encode_mcp_name_header)
}

/// Thin Streamable HTTP MCP client backed by `reqwest` (`rustls`).
pub struct HttpClient {
    endpoint: String,
    client: reqwest::Client,
    config: TransportConfig,
    redactor: HeaderRedactor,
    next_id: i64,
    pub session_id: Option<String>,
}

impl HttpClient {
    /// Construct a new Streamable HTTP client for `endpoint` (`http://` or `https://`).
    pub fn new(endpoint: &str, config: TransportConfig) -> Result<Self, TransportError> {
        let parsed = url::Url::parse(endpoint).map_err(|err| TransportError::InvalidUrl {
            endpoint: endpoint.to_owned(),
            reason: err.to_string(),
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(TransportError::InvalidUrl {
                endpoint: endpoint.to_owned(),
                reason: "URL scheme must be http or https".to_owned(),
            });
        }

        let mut default_headers = HeaderMap::new();
        for (hdr_name, hdr_val) in &config.custom_headers {
            let name =
                HeaderName::from_str(hdr_name).map_err(|err| TransportError::InvalidUrl {
                    endpoint: endpoint.to_owned(),
                    reason: format!("invalid header name: {err}"),
                })?;
            let mut val =
                HeaderValue::from_str(hdr_val).map_err(|err| TransportError::InvalidUrl {
                    endpoint: endpoint.to_owned(),
                    reason: format!("invalid header value for '{hdr_name}': {err}"),
                })?;
            val.set_sensitive(true);
            default_headers.insert(name, val);
        }

        let redactor = HeaderRedactor::new(&config.custom_headers);
        let mut builder = reqwest::Client::builder().default_headers(default_headers);
        if !config.custom_headers.is_empty() {
            builder = builder.redirect(reqwest::redirect::Policy::none());
        }
        let client = builder
            .build()
            .map_err(|err| TransportError::HttpConnection {
                endpoint: endpoint.to_owned(),
                reason: err.to_string(),
            })?;

        Ok(Self {
            endpoint: endpoint.to_owned(),
            client,
            config,
            redactor,
            next_id: 1,
            session_id: None,
        })
    }

    /// Send a JSON-RPC request over HTTP POST with SEP-2243 headers.
    pub async fn call(
        &mut self,
        method: &str,
        params: Option<Value>,
        header_protocol_version: Option<&str>,
        header_method_override: Option<&str>,
    ) -> Result<WireResponse, TransportError> {
        let req_id = self.next_id;
        self.next_id += 1;
        let frame = build_jsonrpc_request(req_id, method, params.clone());
        self.post_frame(
            Some(req_id),
            method,
            &frame,
            params.as_ref(),
            header_protocol_version,
            header_method_override,
            false,
        )
        .await
    }

    /// Send a JSON-RPC notification (e.g. `notifications/initialized`) over HTTP POST.
    pub async fn notify(
        &mut self,
        method: &str,
        params: Option<Value>,
        header_protocol_version: Option<&str>,
    ) -> Result<WireResponse, TransportError> {
        let frame = build_jsonrpc_notification(method, params.clone());
        self.post_frame(
            None,
            method,
            &frame,
            params.as_ref(),
            header_protocol_version,
            None,
            true,
        )
        .await
    }

    /// Send an unsolicited HTTP `GET` probe to verify `MCP-HTTP-01` behavior.
    pub async fn probe_get(
        &self,
        header_protocol_version: Option<&str>,
    ) -> Result<RawHttpProbe, TransportError> {
        let started = Instant::now();
        let mut req = self
            .client
            .get(&self.endpoint)
            .header(ACCEPT, "text/event-stream");
        if let Some(ver) = header_protocol_version {
            req = req.header("mcp-protocol-version", ver);
        }
        if let Some(sid) = &self.session_id {
            req = req.header("mcp-session-id", sid);
        }
        let resp = tokio::time::timeout(self.config.request_timeout, req.send())
            .await
            .map_err(|_| TransportError::RequestTimeout {
                method: "HTTP GET".to_owned(),
                timeout_ms: self.config.request_timeout.as_millis() as u64,
            })?
            .map_err(|err| TransportError::HttpConnection {
                endpoint: self.endpoint.clone(),
                reason: err.to_string(),
            })?;

        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok(RawHttpProbe {
            status,
            content_type,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn post_frame(
        &mut self,
        request_id: Option<i64>,
        method: &str,
        frame: &Value,
        params: Option<&Value>,
        header_protocol_version: Option<&str>,
        header_method_override: Option<&str>,
        is_notification: bool,
    ) -> Result<WireResponse, TransportError> {
        let body_str =
            serde_json::to_string(frame).map_err(|err| TransportError::HttpConnection {
                endpoint: self.endpoint.clone(),
                reason: err.to_string(),
            })?;

        if self.config.verbose {
            eprintln!(
                "{}",
                self.redactor
                    .redact(&format!("[http POST {} ->] {body_str}", self.endpoint))
            );
        }

        let started = Instant::now();
        let timeout_ms = self.config.request_timeout.as_millis() as u64;

        let mut req = self
            .client
            .post(&self.endpoint)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream");

        if let Some(ver) = header_protocol_version {
            req = req.header("mcp-protocol-version", ver);
        }
        let mcp_method = header_method_override.unwrap_or(method);
        req = req.header("mcp-method", mcp_method);
        if let Some(mcp_name) = extract_mcp_name(method, params) {
            req = req.header("mcp-name", mcp_name);
        }
        if let Some(sid) = &self.session_id {
            req = req.header("mcp-session-id", sid);
        }

        let send_fut =
            async {
                let resp = req.body(body_str).send().await.map_err(|err| {
                    TransportError::HttpConnection {
                        endpoint: self.endpoint.clone(),
                        reason: err.to_string(),
                    }
                })?;

                let status = resp.status().as_u16();
                let content_type = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let mcp_session_id = resp
                    .headers()
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let x_accel_buffering = resp
                    .headers()
                    .get("x-accel-buffering")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);

                let raw_body = read_response_text(resp, MAX_HTTP_RESPONSE_BYTES)
                    .await
                    .map_err(|reason| TransportError::HttpConnection {
                        endpoint: self.endpoint.clone(),
                        reason,
                    })?;

                Ok::<_, TransportError>((
                    status,
                    content_type,
                    mcp_session_id,
                    x_accel_buffering,
                    raw_body,
                ))
            };

        let (status, content_type, mcp_session_id, x_accel_buffering, raw_body) =
            tokio::time::timeout(self.config.request_timeout, send_fut)
                .await
                .map_err(|_| TransportError::RequestTimeout {
                    method: method.to_owned(),
                    timeout_ms,
                })??;

        let duration_ms = started.elapsed().as_millis() as u64;
        if self.config.verbose {
            eprintln!(
                "{}",
                self.redactor
                    .redact(&format!("[http {status} <-] {raw_body}"))
            );
        }

        if let Some(sid) = &mcp_session_id
            && self.session_id.is_none()
        {
            self.session_id = Some(sid.clone());
        }

        let is_sse = content_type
            .as_deref()
            .map(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"))
            .unwrap_or(false);

        if is_sse {
            let parsed = parse_sse_events(&raw_body);
            return Ok(WireResponse {
                request_id,
                method: method.to_owned(),
                duration_ms,
                payload: parsed.final_response,
                http_status: Some(status),
                content_type,
                mcp_session_id,
                x_accel_buffering,
                sse_had_keepalive: parsed.had_keepalive,
                sse_notifications: parsed.notifications,
                sse_server_requests: parsed.server_requests,
                sse_parse_error: parsed.parse_error,
                raw_body,
            });
        }

        let payload = if is_notification && raw_body.trim().is_empty() {
            None
        } else {
            serde_json::from_str::<Value>(&raw_body).ok()
        };

        Ok(WireResponse {
            request_id,
            method: method.to_owned(),
            duration_ms,
            payload,
            http_status: Some(status),
            content_type,
            mcp_session_id,
            x_accel_buffering,
            sse_had_keepalive: false,
            sse_notifications: Vec::new(),
            sse_server_requests: Vec::new(),
            sse_parse_error: None,
            raw_body,
        })
    }
}

/// Bound the response before UTF-8 conversion, logging or JSON/SSE parsing.
async fn read_response_text(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<String, String> {
    let too_large = || format!("HTTP response body exceeds {limit} bytes");
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| err.to_string())? {
        if chunk.len() > limit - body.len() {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    // Preserve reqwest's default lossy UTF-8 text decoding behavior.
    Ok(String::from_utf8(body)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()))
}

struct ParsedSse {
    had_keepalive: bool,
    notifications: Vec<Value>,
    server_requests: Vec<Value>,
    final_response: Option<Value>,
    parse_error: Option<String>,
}

fn parse_sse_events(body: &str) -> ParsedSse {
    let mut had_keepalive = false;
    let mut notifications = Vec::new();
    let mut server_requests = Vec::new();
    let mut final_response = None;
    let mut parse_error = None;
    let mut data_lines: Vec<&str> = Vec::new();

    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            flush_sse_event(
                &mut data_lines,
                &mut notifications,
                &mut server_requests,
                &mut final_response,
                &mut parse_error,
            );
            continue;
        }
        if line.starts_with(':') {
            had_keepalive = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start_matches(' '));
        }
    }
    flush_sse_event(
        &mut data_lines,
        &mut notifications,
        &mut server_requests,
        &mut final_response,
        &mut parse_error,
    );

    ParsedSse {
        had_keepalive,
        notifications,
        server_requests,
        final_response,
        parse_error,
    }
}

fn flush_sse_event(
    data_lines: &mut Vec<&str>,
    notifications: &mut Vec<Value>,
    server_requests: &mut Vec<Value>,
    final_response: &mut Option<Value>,
    parse_error: &mut Option<String>,
) {
    if data_lines.is_empty() {
        return;
    }
    let joined = data_lines.join("\n");
    data_lines.clear();
    let val = match serde_json::from_str::<Value>(&joined) {
        Ok(v) => v,
        Err(err) => {
            if parse_error.is_none() {
                *parse_error = Some(format!("invalid JSON in SSE data event: {err}"));
            }
            return;
        }
    };
    if val.get("result").is_some() || val.get("error").is_some() {
        *final_response = Some(val);
    } else if val.get("method").is_some() && val.get("id").is_some() {
        server_requests.push(val);
    } else if val.get("method").is_some() {
        notifications.push(val);
    }
}

/// Thin `rmcp 3.11.0` Streamable HTTP lifecycle helper proving official SDK compatibility.
pub async fn connect_rmcp_http(
    endpoint: &str,
    custom_headers: &[(String, String)],
    lifecycle: ClientLifecycleMode,
    timeout: Duration,
) -> Result<RunningService<RoleClient, McpCheckClientHandler>, String> {
    let mut header_map = HashMap::new();
    for (hdr_name, hdr_val) in custom_headers {
        let name = HeaderName::from_str(hdr_name).map_err(|err| err.to_string())?;
        let mut val = HeaderValue::from_str(hdr_val).map_err(|err| err.to_string())?;
        val.set_sensitive(true);
        header_map.insert(name, val);
    }
    let mut builder = reqwest::Client::builder();
    if !custom_headers.is_empty() {
        builder = builder.redirect(reqwest::redirect::Policy::none());
    }
    let client = builder.build().map_err(|err| err.to_string())?;
    let redactor = HeaderRedactor::new(custom_headers);
    let mut config =
        StreamableHttpClientTransportConfig::with_uri(endpoint).custom_headers(header_map);
    config.allow_stateless = true;
    let transport = StreamableHttpClientTransport::with_client(client, config);
    let service = tokio::time::timeout(
        timeout,
        serve_client_with_lifecycle(McpCheckClientHandler, transport, lifecycle),
    )
    .await
    .map_err(|_| "rmcp http lifecycle timed out".to_owned())?
    .map_err(|err| redactor.redact(&err.to_string()))?;
    Ok(service)
}

#[cfg(test)]
mod response_limit_tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn response_from_fixture(headers_and_body: &'static [u8]) -> reqwest::Response {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            stream.write_all(headers_and_body).await.unwrap();
        });
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(endpoint)
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn response_limit_accepts_exact_size_and_preserves_lossy_utf8() {
        let response = response_from_fixture(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\na\xffbc",
        )
        .await;
        assert_eq!(
            read_response_text(response, 4).await.unwrap(),
            "a\u{fffd}bc"
        );
    }

    #[tokio::test]
    async fn response_limit_rejects_oversized_declared_length() {
        let response = response_from_fixture(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nabcde",
        )
        .await;
        assert_eq!(
            read_response_text(response, 4).await.unwrap_err(),
            "HTTP response body exceeds 4 bytes"
        );
    }

    #[tokio::test]
    async fn response_limit_counts_all_chunks_without_content_length() {
        let response = response_from_fixture(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n").await;
        assert_eq!(read_response_text(response, 4).await.unwrap(), "abcd");
        let response = response_from_fixture(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n").await;
        assert_eq!(
            read_response_text(response, 4).await.unwrap_err(),
            "HTTP response body exceeds 4 bytes"
        );
    }
}
