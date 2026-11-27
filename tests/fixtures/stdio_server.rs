//! Newline-delimited `stdio` JSON-RPC fixture server for in-process and child-process tests.

use std::{collections::HashMap, time::Duration};

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::fixtures::{Scenario, handle_jsonrpc};

/// Serve `scenario` over the current process `stdin`/`stdout` until `stdin` hits EOF.
#[allow(dead_code)]
pub async fn serve_process_stdio(scenario: Scenario) {
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    serve_async_rw(scenario, stdin, stdout).await;
}

/// Serve `scenario` over arbitrary `AsyncRead`/`AsyncWrite` streams (e.g. `tokio::io::duplex`).
pub async fn serve_async_rw<R, W>(scenario: Scenario, reader: R, mut writer: W)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if scenario == Scenario::BadStdioBanner {
        let _ = writer.write_all(b"Starting MCP server v1...\n").await;
        let _ = writer.flush().await;
    }

    let mut lines = BufReader::new(reader).lines();
    let empty_headers = HashMap::new();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let reply = handle_jsonrpc(scenario, false, &empty_headers, &req);
        if reply.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(reply.delay_ms)).await;
        }
        if let Some(extra_req) = reply.extra_stdout_request
            && let Ok(serialized) = serde_json::to_string(&extra_req)
        {
            if writer.write_all(serialized.as_bytes()).await.is_err() {
                break;
            }
            if writer.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = writer.flush().await;
        }
        if let Some(body) = reply.body
            && let Ok(serialized) = serde_json::to_string(&body)
        {
            if writer.write_all(serialized.as_bytes()).await.is_err() {
                break;
            }
            if writer.write_all(b"\n").await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
    }
}
