//! CLI auth regression tests against a loopback fixture with synthetic credentials.

use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::Command,
};

const ENV_NAME: &str = "MCPCHECK_TEST_BEARER_ENV";
const BEARER: &str = "fixture-bearer-value";
const COOKIE: &str = "fixture-cookie-value";
const API_KEY: &str = "fixture-api-key-value";

#[tokio::test]
async fn missing_or_empty_bearer_env_is_usage_error() {
    for value in [None, Some("")] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcpcheck"));
        cmd.args(["--http", "http://127.0.0.1:9/mcp", "--bearer-env", ENV_NAME]);
        match value {
            Some(value) => {
                cmd.env(ENV_NAME, value);
            }
            None => {
                cmd.env_remove(ENV_NAME);
            }
        }
        let out = cmd.output().await.unwrap();
        assert_eq!(out.status.code(), Some(64));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--bearer-env"));
    }
}

#[tokio::test]
async fn authenticated_requests_and_reflected_credentials_are_redacted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap() == 0 {
                continue;
            }
            let is_get = line.starts_with("GET ");
            let mut headers = std::collections::HashMap::new();
            loop {
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                if line.trim().is_empty() {
                    break;
                }
                let (name, value) = line.split_once(':').unwrap();
                headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
            }
            let length = headers
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut body = vec![0; length];
            reader.read_exact(&mut body).await.unwrap();
            let authenticated = headers.get("authorization") == Some(&format!("Bearer {BEARER}"))
                && headers.get("cookie") == Some(&format!("session={COOKIE}"))
                && headers.get("x-api-key").map(String::as_str) == Some(API_KEY);
            let (status, response) = if !authenticated {
                (401, String::new())
            } else {
                count.fetch_add(1, Ordering::Relaxed);
                if is_get {
                    (405, String::new())
                } else {
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    match req["method"].as_str().unwrap() {
                        "initialize" => (200, json!({"jsonrpc":"2.0","id":req["id"],"result":{
                            "protocolVersion":format!("{BEARER} {COOKIE} {API_KEY}"),
                            "capabilities":{},"serverInfo":{"name":"fixture","version":"1"}
                        }}).to_string()),
                        "notifications/initialized" => (202, String::new()),
                        _ => (404, json!({"jsonrpc":"2.0","id":req["id"],"error":{"code":-32601,"message":"Unknown method"}}).to_string()),
                    }
                }
            };
            let response = format!(
                "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                response.len()
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let report_path = temp.path().join("auth-report.json");
    for (format, direct_auth) in [
        (None, false),
        (Some("--json"), false),
        (Some("--sarif"), true),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcpcheck"));
        cmd.args([
            "--http",
            &endpoint,
            "--profile",
            "compat",
            "--only",
            "MCP-PIN-01,MCP-HTTP-01",
            "--verbose",
            "--header",
            &format!("cOoKiE: session={COOKIE}"),
            "--header",
            &format!("x-API-key: {API_KEY}"),
        ]);
        if direct_auth {
            cmd.args(["--header", &format!("aUtHoRiZaTiOn: Bearer {BEARER}")]);
        } else {
            cmd.args(["--bearer-env", ENV_NAME]).env(ENV_NAME, BEARER);
        }
        if let Some(format) = format {
            cmd.arg(format);
        }
        if format == Some("--json") {
            cmd.arg("--output").arg(&report_path);
        }
        let out = cmd.output().await.unwrap();
        assert_eq!(out.status.code(), Some(1));
        let report = if format == Some("--json") {
            assert!(out.stdout.is_empty());
            std::fs::read_to_string(&report_path).unwrap()
        } else {
            String::from_utf8(out.stdout).unwrap()
        };
        let trace = String::from_utf8(out.stderr).unwrap();
        for value in [BEARER, COOKIE, API_KEY] {
            assert!(!report.contains(value));
            assert!(!trace.contains(value));
        }
        assert!(trace.contains("[R] [R] [R]"));
        assert!(report.contains("Unsupported compat protocolVersion '[R] [R] [R]'"));
        if format.is_some() {
            assert!(serde_json::from_str::<Value>(&report).is_ok());
        }
    }
    assert_eq!(accepted.load(Ordering::Relaxed), 12); // initialize, notification, unknown method and GET per run
    server.abort();
}
