//! Conformance tests for `2026-07-28` (`--profile modern`) across `127.0.0.1:0` HTTP and SSE.

mod fixtures;

use std::time::Duration;

use mcpcheck::{
    checks::{CheckId, CheckStatus, RuleFilter, RunTarget, run_suite},
    lint::{LintConfig, run_lint},
    profile::{EffectiveProfile, PINNED_MODERN_VERSION, ProfileMode},
    report::RunReport,
    transport::TransportConfig,
};

use crate::fixtures::{Scenario, http_server::HttpFixtureServer};

fn cfg(timeout_ms: u64) -> TransportConfig {
    TransportConfig {
        request_timeout: Duration::from_millis(timeout_ms),
        suite_timeout: Duration::from_millis(10_000),
        shutdown_grace: Duration::from_millis(500),
        custom_headers: Vec::new(),
        verbose: false,
    }
}

async fn run_http(scenario: Scenario, profile: ProfileMode, timeout_ms: u64) -> RunReport {
    let srv = HttpFixtureServer::start(scenario).await;
    let exec = run_suite(
        &RunTarget::Http {
            endpoint: srv.endpoint(),
        },
        profile,
        &cfg(timeout_ms),
        &RuleFilter::default(),
    )
    .await;
    let lint = if exec.completed {
        run_lint(&LintConfig::default(), &exec.lint_bundle)
    } else {
        Vec::new()
    };
    RunReport::from_execution(exec, lint, timeout_ms, 10_000, false)
}

fn check_status(report: &RunReport, id: CheckId) -> CheckStatus {
    report
        .checks
        .iter()
        .find(|c| c.id == id)
        .expect("check present")
        .status
}

#[tokio::test]
async fn good_modern_and_tools_only_and_dual_era_http_pass() {
    let good = run_http(Scenario::GoodModern, ProfileMode::Modern, 3000).await;
    assert_eq!(good.execution.exit_code, 0, "checks: {:?}", good.checks);
    assert_eq!(good.profile.effective, EffectiveProfile::Modern);
    assert_eq!(
        good.profile.negotiated_protocol_version.as_deref(),
        Some(PINNED_MODERN_VERSION)
    );
    assert_eq!(check_status(&good, CheckId::McpInit01), CheckStatus::Skip);
    assert_eq!(check_status(&good, CheckId::McpStdio01), CheckStatus::Skip);
    for id in [
        CheckId::McpPin01,
        CheckId::McpDisc01,
        CheckId::McpMeta01,
        CheckId::McpCache01,
        CheckId::McpCap01,
        CheckId::McpTools01,
        CheckId::McpRes01,
        CheckId::McpPrompt01,
        CheckId::McpErr01,
        CheckId::McpTime01,
        CheckId::McpHttp01,
    ] {
        assert_eq!(
            check_status(&good, id),
            CheckStatus::Pass,
            "{id:?} should pass on good_modern"
        );
    }
    let cache_msg = good
        .checks
        .iter()
        .find(|c| c.id == CheckId::McpCache01)
        .expect("MCP-CACHE-01")
        .message
        .clone();
    assert!(
        cache_msg.contains("includes complete resources/read"),
        "good_modern MCP-CACHE-01 should include a complete resources/read: {cache_msg}"
    );

    let tools_only = run_http(Scenario::GoodModernToolsOnly, ProfileMode::Modern, 3000).await;
    assert_eq!(tools_only.execution.exit_code, 0);
    assert_eq!(
        check_status(&tools_only, CheckId::McpCap01),
        CheckStatus::Pass
    );
    assert_eq!(
        check_status(&tools_only, CheckId::McpTools01),
        CheckStatus::Pass
    );
    assert_eq!(
        check_status(&tools_only, CheckId::McpRes01),
        CheckStatus::Skip
    );
    assert_eq!(
        check_status(&tools_only, CheckId::McpPrompt01),
        CheckStatus::Skip
    );

    let dual_auto = run_http(Scenario::GoodDualEra, ProfileMode::Auto, 3000).await;
    assert_eq!(dual_auto.execution.exit_code, 0);
    assert_eq!(dual_auto.profile.effective, EffectiveProfile::Modern);
}

#[tokio::test]
async fn all_bad_modern_http_scenarios_fail_exact_check_and_exit_1_or_3() {
    let cases: &[(Scenario, CheckId, u8, u64)] = &[
        (Scenario::BadPinWrongVersion, CheckId::McpPin01, 1, 3000),
        (Scenario::BadPinNo32022, CheckId::McpPin01, 1, 3000),
        (Scenario::BadDiscMissingMethod, CheckId::McpDisc01, 1, 3000),
        (Scenario::BadDiscMalformed, CheckId::McpDisc01, 1, 3000),
        (Scenario::BadMetaAcceptsMissing, CheckId::McpMeta01, 1, 3000),
        (
            Scenario::BadMetaNoHeaderMismatch,
            CheckId::McpMeta01,
            1,
            3000,
        ),
        (
            Scenario::BadCacheMissingResultType,
            CheckId::McpCache01,
            1,
            3000,
        ),
        (Scenario::BadCacheBadTtlScope, CheckId::McpCache01, 1, 3000),
        (
            Scenario::BadCacheBadResourcesRead,
            CheckId::McpCache01,
            1,
            3000,
        ),
        (Scenario::BadCapMissingImpl, CheckId::McpCap01, 1, 3000),
        (Scenario::BadCapUndeclaredImpl, CheckId::McpCap01, 1, 3000),
        (Scenario::BadToolsBadSchema, CheckId::McpTools01, 1, 3000),
        (
            Scenario::BadToolsBadXmcpHeader,
            CheckId::McpTools01,
            1,
            3000,
        ),
        (Scenario::BadToolsUnsafeIcon, CheckId::McpTools01, 1, 3000),
        (Scenario::BadResInvalidUri, CheckId::McpRes01, 1, 3000),
        (Scenario::BadPromptBadArgs, CheckId::McpPrompt01, 1, 3000),
        (Scenario::BadErrBadShape, CheckId::McpErr01, 1, 3000),
        (Scenario::BadErr32002InModern, CheckId::McpErr01, 1, 3000),
        (Scenario::BadTimeHang, CheckId::McpTime01, 3, 150),
        (Scenario::BadHttpContentType, CheckId::McpHttp01, 1, 3000),
        (
            Scenario::BadHttpSessionInModern,
            CheckId::McpHttp01,
            1,
            3000,
        ),
        (Scenario::BadHttpWrongStatus, CheckId::McpHttp01, 1, 3000),
    ];

    for &(scenario, expected_check, expected_exit, timeout_ms) in cases {
        let report = run_http(scenario, ProfileMode::Modern, timeout_ms).await;
        assert_eq!(
            report.execution.exit_code, expected_exit,
            "scenario {scenario:?} exit_code mismatch; checks: {:?}",
            report.checks
        );
        assert_eq!(
            check_status(&report, expected_check),
            CheckStatus::Fail,
            "scenario {scenario:?} expected {expected_check:?} to FAIL; checks: {:?}",
            report.checks
        );
        if scenario == Scenario::BadCacheBadResourcesRead {
            let cache = report
                .checks
                .iter()
                .find(|c| c.id == CheckId::McpCache01)
                .expect("MCP-CACHE-01");
            assert!(
                cache
                    .details
                    .iter()
                    .any(|line| line.contains("resources/read")),
                "bad resources/read must name resources/read: {:?}",
                cache.details
            );
        }
    }
}
