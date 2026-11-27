//! Integration tests for Job F thin `stdio` & `127.0.0.1:0` Streamable HTTP round-trips.

mod fixtures;

use std::time::Duration;

use mcpcheck::{
    checks::{CheckId, CheckStatus, RuleFilter, RunTarget, run_suite},
    profile::{EffectiveProfile, PINNED_COMPAT_VERSION, PINNED_MODERN_VERSION, ProfileMode},
    report::RunReport,
    transport::{
        TransportConfig,
        http::{connect_rmcp_http, decode_mcp_name_header, encode_mcp_name_header},
    },
};
use rmcp::{
    model::ProtocolVersion,
    service::{ClientLifecycleMode, serve_client_with_lifecycle},
    transport::async_rw::AsyncRwTransport,
};
use tokio::net::TcpListener;

use crate::fixtures::{Scenario, http_server::HttpFixtureServer, stdio_server};

fn default_cfg(timeout_ms: u64) -> TransportConfig {
    TransportConfig {
        request_timeout: Duration::from_millis(timeout_ms),
        suite_timeout: Duration::from_millis(10_000),
        shutdown_grace: Duration::from_millis(500),
        custom_headers: Vec::new(),
        verbose: false,
    }
}

#[tokio::test]
async fn http_good_modern_roundtrip_and_rmcp_client() {
    let srv = HttpFixtureServer::start(Scenario::GoodModern).await;
    let exec = run_suite(
        &RunTarget::Http {
            endpoint: srv.endpoint(),
        },
        ProfileMode::Modern,
        &default_cfg(3000),
        &RuleFilter::default(),
    )
    .await;

    assert!(exec.completed);
    assert!(!exec.timed_out);
    assert_eq!(exec.effective_profile, EffectiveProfile::Modern);
    assert_eq!(
        exec.negotiated_protocol_version.as_deref(),
        Some(PINNED_MODERN_VERSION)
    );

    let report = RunReport::from_execution(exec, Vec::new(), 3000, 10_000, false);
    assert_eq!(report.execution.exit_code, 0);

    // Also verify official rmcp 3.11.0 StreamableHttpClientTransport against the same server.
    let rmcp_service = connect_rmcp_http(
        &srv.endpoint(),
        &[],
        ClientLifecycleMode::Discover {
            preferred_versions: vec![ProtocolVersion::V_2026_07_28],
        },
        Duration::from_secs(3),
    )
    .await
    .expect("rmcp HTTP discover");

    let tools = rmcp_service
        .list_tools(Default::default())
        .await
        .expect("rmcp list_tools over SSE");
    assert_eq!(tools.tools.len(), 2);
    assert_eq!(tools.tools[0].name.as_ref(), "get_weather");
}

#[tokio::test]
async fn http_good_compat_and_auto_fallback() {
    let srv = HttpFixtureServer::start(Scenario::GoodCompat).await;

    let exec_compat = run_suite(
        &RunTarget::Http {
            endpoint: srv.endpoint(),
        },
        ProfileMode::Compat,
        &default_cfg(3000),
        &RuleFilter::default(),
    )
    .await;
    assert!(exec_compat.completed);
    assert_eq!(exec_compat.effective_profile, EffectiveProfile::Compat);
    assert_eq!(
        exec_compat.negotiated_protocol_version.as_deref(),
        Some(PINNED_COMPAT_VERSION)
    );
    let report_compat = RunReport::from_execution(exec_compat, Vec::new(), 3000, 10_000, false);
    assert_eq!(report_compat.execution.exit_code, 0);

    let exec_auto = run_suite(
        &RunTarget::Http {
            endpoint: srv.endpoint(),
        },
        ProfileMode::Auto,
        &default_cfg(3000),
        &RuleFilter::default(),
    )
    .await;
    assert!(exec_auto.completed);
    assert_eq!(exec_auto.effective_profile, EffectiveProfile::Compat);
    let report_auto = RunReport::from_execution(exec_auto, Vec::new(), 3000, 10_000, false);
    assert_eq!(report_auto.execution.exit_code, 0);

    let rmcp_service = connect_rmcp_http(
        &srv.endpoint(),
        &[],
        ClientLifecycleMode::Initialize,
        Duration::from_secs(3),
    )
    .await
    .expect("rmcp HTTP initialize");
    let tools = rmcp_service
        .list_tools(Default::default())
        .await
        .expect("rmcp compat list_tools");
    assert_eq!(tools.tools[0].name.as_ref(), "calculate_sum");
}

#[tokio::test]
async fn stdio_duplex_rmcp_modern_and_compat_roundtrips() {
    for (scenario, mode, expected_tool) in [
        (
            Scenario::GoodModern,
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
            "get_weather",
        ),
        (
            Scenario::GoodCompat,
            ClientLifecycleMode::Initialize,
            "calculate_sum",
        ),
    ] {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let (server_read, server_write) = tokio::io::split(server_io);
        let server_task = tokio::spawn(stdio_server::serve_async_rw(
            scenario,
            server_read,
            server_write,
        ));

        let (client_read, client_write) = tokio::io::split(client_io);
        let transport = AsyncRwTransport::new(client_read, client_write);
        let service = serve_client_with_lifecycle(
            mcpcheck::transport::McpCheckClientHandler,
            transport,
            mode,
        )
        .await
        .expect("rmcp duplex lifecycle");

        let tools = service
            .list_tools(Default::default())
            .await
            .expect("rmcp duplex list_tools");
        assert_eq!(tools.tools[0].name.as_ref(), expected_tool);

        drop(service);
        let _ = server_task.await;
    }
}

#[tokio::test]
async fn http_bad_fixtures_fail_with_expected_checks() {
    let hang_srv = HttpFixtureServer::start(Scenario::BadTimeHang).await;
    let exec_hang = run_suite(
        &RunTarget::Http {
            endpoint: hang_srv.endpoint(),
        },
        ProfileMode::Modern,
        &default_cfg(150),
        &RuleFilter::default(),
    )
    .await;
    assert!(exec_hang.timed_out);
    let time_check = exec_hang
        .checks
        .iter()
        .find(|c| c.id == CheckId::McpTime01)
        .expect("MCP-TIME-01 present");
    assert_eq!(time_check.status, CheckStatus::Fail);
    let report_hang = RunReport::from_execution(exec_hang, Vec::new(), 150, 10_000, false);
    assert_eq!(report_hang.execution.exit_code, 3);

    let pin_srv = HttpFixtureServer::start(Scenario::BadPinNo32022).await;
    let exec_pin = run_suite(
        &RunTarget::Http {
            endpoint: pin_srv.endpoint(),
        },
        ProfileMode::Modern,
        &default_cfg(3000),
        &RuleFilter::default(),
    )
    .await;
    let pin_check = exec_pin
        .checks
        .iter()
        .find(|c| c.id == CheckId::McpPin01)
        .expect("MCP-PIN-01 present");
    assert_eq!(pin_check.status, CheckStatus::Fail);
    let report_pin = RunReport::from_execution(exec_pin, Vec::new(), 3000, 10_000, false);
    assert_eq!(report_pin.execution.exit_code, 1);

    let sess_srv = HttpFixtureServer::start(Scenario::BadHttpSessionInModern).await;
    let exec_sess = run_suite(
        &RunTarget::Http {
            endpoint: sess_srv.endpoint(),
        },
        ProfileMode::Modern,
        &default_cfg(3000),
        &RuleFilter::default(),
    )
    .await;
    let http_check = exec_sess
        .checks
        .iter()
        .find(|c| c.id == CheckId::McpHttp01)
        .expect("MCP-HTTP-01 present");
    assert_eq!(http_check.status, CheckStatus::Fail);
}

#[tokio::test]
async fn unreachable_loopback_returns_exit_3() {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind ephemeral port");
    let closed_port = listener.local_addr().expect("addr").port();
    drop(listener);

    let exec = run_suite(
        &RunTarget::Http {
            endpoint: format!("http://127.0.0.1:{closed_port}/mcp"),
        },
        ProfileMode::Modern,
        &default_cfg(150),
        &RuleFilter::default(),
    )
    .await;
    assert!(!exec.completed);
    let report = RunReport::from_execution(exec, Vec::new(), 150, 10_000, false);
    assert_eq!(report.execution.exit_code, 3);
}

#[test]
fn sep_2243_base64_header_roundtrip() {
    assert_eq!(encode_mcp_name_header("get_weather"), "get_weather");
    let spaced = " weather tool ";
    let encoded = encode_mcp_name_header(spaced);
    assert!(encoded.starts_with("=?base64?"));
    assert_eq!(decode_mcp_name_header(&encoded).unwrap(), spaced);

    let unicode = "file:///tmp/café";
    let enc_u = encode_mcp_name_header(unicode);
    assert!(enc_u.starts_with("=?base64?"));
    assert_eq!(decode_mcp_name_header(&enc_u).unwrap(), unicode);
}
