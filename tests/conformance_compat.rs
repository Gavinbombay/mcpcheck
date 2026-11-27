//! Conformance tests for `2025-11-25` (`--profile compat`) and `--profile auto` fallback.

mod fixtures;

use std::time::Duration;

use mcpcheck::{
    checks::{CheckId, CheckStatus, RuleFilter, RunTarget, run_suite},
    lint::{LintConfig, run_lint},
    profile::{EffectiveProfile, PINNED_COMPAT_VERSION, ProfileMode},
    report::RunReport,
    transport::TransportConfig,
};

use crate::fixtures::{Scenario, http_server::HttpFixtureServer};

fn cfg() -> TransportConfig {
    TransportConfig {
        request_timeout: Duration::from_millis(3000),
        suite_timeout: Duration::from_millis(10_000),
        shutdown_grace: Duration::from_millis(500),
        custom_headers: Vec::new(),
        verbose: false,
    }
}

async fn run_http(scenario: Scenario, profile: ProfileMode) -> RunReport {
    let srv = HttpFixtureServer::start(scenario).await;
    let exec = run_suite(
        &RunTarget::Http {
            endpoint: srv.endpoint(),
        },
        profile,
        &cfg(),
        &RuleFilter::default(),
    )
    .await;
    let lint = if exec.completed {
        run_lint(&LintConfig::default(), &exec.lint_bundle)
    } else {
        Vec::new()
    };
    RunReport::from_execution(exec, lint, 3000, 10_000, false)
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
async fn good_compat_and_dual_era_compat_pass() {
    for (scenario, profile) in [
        (Scenario::GoodCompat, ProfileMode::Compat),
        (Scenario::GoodCompat, ProfileMode::Auto),
        (Scenario::GoodDualEra, ProfileMode::Compat),
    ] {
        let report = run_http(scenario, profile).await;
        assert_eq!(report.execution.exit_code, 0, "scenario={scenario:?}");
        assert_eq!(report.profile.effective, EffectiveProfile::Compat);
        assert_eq!(
            report.profile.negotiated_protocol_version.as_deref(),
            Some(PINNED_COMPAT_VERSION)
        );
        assert_eq!(check_status(&report, CheckId::McpDisc01), CheckStatus::Skip);
        assert_eq!(check_status(&report, CheckId::McpMeta01), CheckStatus::Skip);
        assert_eq!(
            check_status(&report, CheckId::McpCache01),
            CheckStatus::Skip
        );
        assert_eq!(check_status(&report, CheckId::McpInit01), CheckStatus::Pass);
        assert_eq!(check_status(&report, CheckId::McpPin01), CheckStatus::Pass);
        assert_eq!(check_status(&report, CheckId::McpCap01), CheckStatus::Pass);
        assert_eq!(
            check_status(&report, CheckId::McpTools01),
            CheckStatus::Pass
        );
        assert_eq!(check_status(&report, CheckId::McpRes01), CheckStatus::Pass);
        assert_eq!(
            check_status(&report, CheckId::McpPrompt01),
            CheckStatus::Pass
        );
        assert_eq!(check_status(&report, CheckId::McpErr01), CheckStatus::Pass);
        assert_eq!(check_status(&report, CheckId::McpHttp01), CheckStatus::Pass);
    }
}

#[tokio::test]
async fn bad_compat_scenarios_fail_expected_checks() {
    let mal = run_http(Scenario::BadInitMalformed, ProfileMode::Compat).await;
    assert_eq!(mal.execution.exit_code, 1);
    assert_eq!(check_status(&mal, CheckId::McpInit01), CheckStatus::Fail);
    assert_eq!(check_status(&mal, CheckId::McpPin01), CheckStatus::Fail);

    let notif = run_http(Scenario::BadInitRepliesToNotif, ProfileMode::Compat).await;
    assert_eq!(notif.execution.exit_code, 1);
    assert_eq!(check_status(&notif, CheckId::McpInit01), CheckStatus::Fail);
}
