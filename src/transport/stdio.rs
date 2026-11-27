//! Child-process `stdio` MCP client (thin raw JSON-RPC probe + `rmcp` helper).

use std::{
    process::Stdio,
    time::{Duration, Instant},
};

use rmcp::{
    RoleClient,
    service::{ClientLifecycleMode, RunningService, serve_client_with_lifecycle},
    transport::TokioChildProcess,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

use crate::transport::{
    McpCheckClientHandler, TransportConfig, TransportError, WireResponse,
    build_jsonrpc_notification, build_jsonrpc_request,
};

/// Observed child `stdio` transport health collected during the run.
#[derive(Debug, Clone, Default)]
pub struct StdioHealth {
    pub non_json_stdout_lines: Vec<String>,
    pub server_initiated_requests: Vec<Value>,
    pub graceful_eof_exited: Option<bool>,
    pub used_sigterm: bool,
    pub used_sigkill: bool,
    pub exit_status_code: Option<i32>,
    pub stderr_bytes: usize,
}

/// Thin newline-delimited JSON-RPC client over child-process `stdin`/`stdout`.
pub struct StdioClient {
    command_label: String,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr_task: Option<tokio::task::JoinHandle<usize>>,
    next_id: i64,
    config: TransportConfig,
    pub health: StdioHealth,
    closed: bool,
}

impl StdioClient {
    /// Spawn the target subprocess with piped `stdin`, `stdout`, and `stderr`.
    pub async fn spawn(
        executable: &str,
        args: &[String],
        config: TransportConfig,
    ) -> Result<Self, TransportError> {
        let mut cmd = Command::new(executable);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|err| TransportError::SpawnFailed {
            command: executable.to_owned(),
            reason: err.to_string(),
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| TransportError::SpawnFailed {
                command: executable.to_owned(),
                reason: "child stdin handle missing".to_owned(),
            })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| TransportError::SpawnFailed {
                command: executable.to_owned(),
                reason: "child stdout handle missing".to_owned(),
            })?;
        let stderr_task = child.stderr.take().map(|stderr| {
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr);
                let mut total = 0usize;
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    total += n;
                    line.clear();
                }
                total
            })
        });

        Ok(Self {
            command_label: executable.to_owned(),
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            stderr_task,
            next_id: 1,
            config,
            health: StdioHealth::default(),
            closed: false,
        })
    }

    /// Send a JSON-RPC request and await the matching response within `--timeout`.
    pub async fn call(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<WireResponse, TransportError> {
        let req_id = self.next_id;
        self.next_id += 1;
        let frame = build_jsonrpc_request(req_id, method, params);
        let serialized = serde_json::to_string(&frame).map_err(|err| TransportError::StdioIo {
            method: method.to_owned(),
            reason: err.to_string(),
        })?;

        if self.config.verbose {
            eprintln!("[stdio ->] {serialized}");
        }

        let started = Instant::now();
        let stdin = self.stdin.as_mut().ok_or_else(|| TransportError::StdioIo {
            method: method.to_owned(),
            reason: "stdin already closed".to_owned(),
        })?;

        stdin
            .write_all(serialized.as_bytes())
            .await
            .map_err(|err| TransportError::StdioIo {
                method: method.to_owned(),
                reason: err.to_string(),
            })?;
        stdin
            .write_all(b"\n")
            .await
            .map_err(|err| TransportError::StdioIo {
                method: method.to_owned(),
                reason: err.to_string(),
            })?;
        stdin.flush().await.map_err(|err| TransportError::StdioIo {
            method: method.to_owned(),
            reason: err.to_string(),
        })?;

        let req_timeout = self.config.request_timeout;
        let timeout_ms = req_timeout.as_millis() as u64;
        let read_fut = self.read_until_response(req_id, method);
        match tokio::time::timeout(req_timeout, read_fut).await {
            Ok(Ok(payload)) => {
                let elapsed = started.elapsed().as_millis() as u64;
                Ok(WireResponse {
                    request_id: Some(req_id),
                    method: method.to_owned(),
                    duration_ms: elapsed,
                    payload: Some(payload),
                    http_status: None,
                    content_type: None,
                    mcp_session_id: None,
                    x_accel_buffering: None,
                    sse_had_keepalive: false,
                    sse_notifications: Vec::new(),
                    sse_server_requests: Vec::new(),
                    sse_parse_error: None,
                    raw_body: String::new(),
                })
            }
            Ok(Err(err)) => Err(err),
            Err(_) => {
                let _ = self
                    .send_notification_best_effort(
                        "notifications/cancelled",
                        Some(json!({
                            "requestId": req_id,
                            "reason": "mcpcheck request timeout"
                        })),
                    )
                    .await;
                Err(TransportError::RequestTimeout {
                    method: method.to_owned(),
                    timeout_ms,
                })
            }
        }
    }

    /// Send a JSON-RPC notification and briefly observe whether a broken server replies.
    pub async fn send_notification_and_check_silence(
        &mut self,
        method: &str,
        params: Option<Value>,
        observe_window: Duration,
    ) -> Result<Option<Value>, TransportError> {
        let frame = build_jsonrpc_notification(method, params);
        let serialized = serde_json::to_string(&frame).map_err(|err| TransportError::StdioIo {
            method: method.to_owned(),
            reason: err.to_string(),
        })?;

        if self.config.verbose {
            eprintln!("[stdio ->] {serialized}");
        }

        let stdin = self.stdin.as_mut().ok_or_else(|| TransportError::StdioIo {
            method: method.to_owned(),
            reason: "stdin already closed".to_owned(),
        })?;
        stdin
            .write_all(serialized.as_bytes())
            .await
            .map_err(|err| TransportError::StdioIo {
                method: method.to_owned(),
                reason: err.to_string(),
            })?;
        stdin
            .write_all(b"\n")
            .await
            .map_err(|err| TransportError::StdioIo {
                method: method.to_owned(),
                reason: err.to_string(),
            })?;
        stdin.flush().await.map_err(|err| TransportError::StdioIo {
            method: method.to_owned(),
            reason: err.to_string(),
        })?;

        let mut line = String::new();
        match tokio::time::timeout(observe_window, self.stdout.read_line(&mut line)).await {
            Ok(Ok(0)) => Err(TransportError::UnexpectedEof {
                method: method.to_owned(),
            }),
            Ok(Ok(_)) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if self.config.verbose {
                    eprintln!("[stdio <-] {trimmed}");
                }
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(val) => Ok(Some(val)),
                    Err(_) => {
                        self.health
                            .non_json_stdout_lines
                            .push(trimmed.chars().take(120).collect());
                        Ok(None)
                    }
                }
            }
            Ok(Err(err)) => Err(TransportError::StdioIo {
                method: method.to_owned(),
                reason: err.to_string(),
            }),
            Err(_) => Ok(None),
        }
    }

    async fn send_notification_best_effort(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), TransportError> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Ok(());
        };
        let frame = build_jsonrpc_notification(method, params);
        let Ok(serialized) = serde_json::to_string(&frame) else {
            return Ok(());
        };
        let _ = stdin.write_all(serialized.as_bytes()).await;
        let _ = stdin.write_all(b"\n").await;
        let _ = stdin.flush().await;
        Ok(())
    }

    async fn read_until_response(
        &mut self,
        expected_id: i64,
        method: &str,
    ) -> Result<Value, TransportError> {
        loop {
            let mut raw_buf = Vec::new();
            let bytes = self
                .stdout
                .read_until(b'\n', &mut raw_buf)
                .await
                .map_err(|err| TransportError::StdioIo {
                    method: method.to_owned(),
                    reason: err.to_string(),
                })?;
            if bytes == 0 {
                return Err(TransportError::UnexpectedEof {
                    method: method.to_owned(),
                });
            }
            let Ok(line) = String::from_utf8(raw_buf) else {
                self.health
                    .non_json_stdout_lines
                    .push("<non-UTF-8 stdout line>".to_owned());
                continue;
            };
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if self.config.verbose {
                eprintln!("[stdio <-] {trimmed}");
            }
            if trimmed.is_empty() {
                self.health
                    .non_json_stdout_lines
                    .push("<empty line>".to_owned());
                continue;
            }
            let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                self.health
                    .non_json_stdout_lines
                    .push(trimmed.chars().take(120).collect());
                continue;
            };
            let is_valid_jsonrpc = val.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
            if !is_valid_jsonrpc {
                self.health
                    .non_json_stdout_lines
                    .push(trimmed.chars().take(120).collect());
                continue;
            }
            if val.get("method").is_some() && val.get("id").is_some() {
                self.health.server_initiated_requests.push(val);
                continue;
            }
            if val.get("id").and_then(Value::as_i64) == Some(expected_id) {
                return Ok(val);
            }
        }
    }

    /// Close child `stdin`, wait `--shutdown-grace-ms`, and escalate `SIGTERM` -> `SIGKILL` if needed.
    pub async fn graceful_shutdown(&mut self) -> StdioHealth {
        if !self.closed {
            self.closed = true;
            drop(self.stdin.take());

            let grace = self.config.shutdown_grace;
            match tokio::time::timeout(grace, self.child.wait()).await {
                Ok(Ok(status)) => {
                    self.health.graceful_eof_exited = Some(true);
                    self.health.exit_status_code = status.code();
                }
                Ok(Err(_)) => {
                    self.health.graceful_eof_exited = Some(false);
                }
                Err(_) => {
                    self.health.graceful_eof_exited = Some(false);
                    #[cfg(unix)]
                    if let Some(pid) = self.child.id() {
                        self.health.used_sigterm = true;
                        let _ = Command::new("kill")
                            .args(["-TERM", &pid.to_string()])
                            .status()
                            .await;
                    }
                    match tokio::time::timeout(Duration::from_millis(500), self.child.wait()).await
                    {
                        Ok(Ok(status)) => {
                            self.health.exit_status_code = status.code();
                        }
                        _ => {
                            self.health.used_sigkill = true;
                            let _ = self.child.kill().await;
                            if let Ok(status) = self.child.wait().await {
                                self.health.exit_status_code = status.code();
                            }
                        }
                    }
                }
            }
            if let Some(task) = self.stderr_task.take()
                && let Ok(bytes) = task.await
            {
                self.health.stderr_bytes = bytes;
            }
        }
        let _ = &self.command_label;
        self.health.clone()
    }
}

impl Drop for StdioClient {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.child.start_kill();
        }
    }
}

/// Thin `rmcp 3.11.0` child-process lifecycle helper used to prove official SDK compatibility.
pub async fn connect_rmcp_stdio(
    executable: &str,
    args: &[String],
    lifecycle: ClientLifecycleMode,
    timeout: Duration,
) -> Result<RunningService<RoleClient, McpCheckClientHandler>, String> {
    let mut cmd = Command::new(executable);
    cmd.args(args);
    let transport = TokioChildProcess::new(cmd).map_err(|err| err.to_string())?;
    let service = tokio::time::timeout(
        timeout,
        serve_client_with_lifecycle(McpCheckClientHandler, transport, lifecycle),
    )
    .await
    .map_err(|_| "rmcp stdio lifecycle timed out".to_owned())?
    .map_err(|err| err.to_string())?;
    Ok(service)
}
