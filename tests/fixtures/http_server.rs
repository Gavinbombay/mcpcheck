//! Ephemeral `127.0.0.1:0` Streamable HTTP/1.1 + SSE fixture server for tests.

use std::{collections::HashMap, net::SocketAddr, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

use crate::fixtures::{Scenario, handle_jsonrpc};

/// Running loopback HTTP fixture server that shuts down immediately on drop.
pub struct HttpFixtureServer {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl HttpFixtureServer {
    /// Start a fixture server bound strictly to `127.0.0.1:0`.
    pub async fn start(scenario: Scenario) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind 127.0.0.1:0");
        let addr = listener.local_addr().expect("local_addr");
        let (tx, mut rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        tokio::spawn(handle_connection(stream, scenario));
                    }
                }
            }
        });

        Self {
            addr,
            shutdown_tx: Some(tx),
        }
    }

    /// Return the full `/mcp` endpoint URL on loopback.
    pub fn endpoint(&self) -> String {
        format!("http://{}/mcp", self.addr)
    }
}

impl Drop for HttpFixtureServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_connection(stream: TcpStream, scenario: Scenario) {
    let mut reader = BufReader::new(stream);
    loop {
        let mut request_line = String::new();
        match reader.read_line(&mut request_line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let _path = parts.next().unwrap_or("/");

        let mut headers = HashMap::new();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, val)) = trimmed.split_once(':') {
                let lower = name.trim().to_ascii_lowercase();
                let v = val.trim().to_owned();
                if lower == "content-length" {
                    content_length = v.parse::<usize>().unwrap_or(0);
                }
                headers.insert(lower, v);
            }
        }

        let mut body_buf = vec![0u8; content_length];
        if content_length > 0 && reader.read_exact(&mut body_buf).await.is_err() {
            return;
        }

        let stream = reader.get_mut();

        if method == "GET" {
            let resp =
                "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            return;
        }

        if method != "POST" {
            let resp =
                "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            return;
        }

        let Ok(req_json) = serde_json::from_slice::<Value>(&body_buf) else {
            let err_body = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "Parse error" }
            })
            .to_string();
            write_http_response(stream, 400, "application/json", None, None, &err_body).await;
            return;
        };

        let reply = handle_jsonrpc(scenario, true, &headers, &req_json);
        if reply.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(reply.delay_ms)).await;
        }

        match reply.body {
            None => {
                write_http_response(
                    stream,
                    reply.http_status,
                    reply.content_type,
                    reply.set_session_id.as_deref(),
                    None,
                    "",
                )
                .await;
            }
            Some(val) if reply.sse_mode => {
                let progress = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": { "progressToken": 1, "progress": 1, "total": 1 }
                });
                let progress_line = serde_json::to_string(&progress).unwrap_or_default();
                let json_line = serde_json::to_string(&val).unwrap_or_default();
                let sse_body =
                    format!(": keepalive\n\ndata: {progress_line}\n\ndata: {json_line}\n\n");
                write_http_response(
                    stream,
                    reply.http_status,
                    "text/event-stream",
                    reply.set_session_id.as_deref(),
                    Some("no"),
                    &sse_body,
                )
                .await;
            }
            Some(val) => {
                let json_body = serde_json::to_string(&val).unwrap_or_default();
                write_http_response(
                    stream,
                    reply.http_status,
                    reply.content_type,
                    reply.set_session_id.as_deref(),
                    None,
                    &json_body,
                )
                .await;
            }
        }
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    session_id: Option<&str>,
    x_accel_buffering: Option<&str>,
    body: &str,
) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
        body.len()
    );
    if let Some(sid) = session_id {
        head.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    if let Some(buf) = x_accel_buffering {
        head.push_str(&format!("X-Accel-Buffering: {buf}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    if !body.is_empty() {
        let _ = stream.write_all(body.as_bytes()).await;
    }
    let _ = stream.flush().await;
}
