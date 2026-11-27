//! Output format contract validation tests for human, `--json` (`mcpcheck-report/v1`), and `--sarif` (SARIF 2.1.0).

mod fixtures;

use std::time::Duration;

use mcpcheck::{
    checks::{RuleFilter, RunTarget, run_suite},
    lint::{LintConfig, run_lint},
    profile::ProfileMode,
    report::{JSON_SCHEMA_VERSION, RunReport, human, json, sarif},
    transport::TransportConfig,
};
use serde_json::Value;

use crate::fixtures::{Scenario, http_server::HttpFixtureServer};

#[tokio::test]
async fn json_sarif_and_header_redaction_contracts() {
    let srv = HttpFixtureServer::start(Scenario::BadBothConformanceAndLint).await;
    let cfg = TransportConfig {
        request_timeout: Duration::from_millis(3000),
        suite_timeout: Duration::from_millis(10_000),
        shutdown_grace: Duration::from_millis(500),
        custom_headers: vec![("X-Test-Auth".to_owned(), "<TOKEN>".to_owned())],
        verbose: false,
    };
    let exec = run_suite(
        &RunTarget::Http {
            endpoint: srv.endpoint(),
        },
        ProfileMode::Modern,
        &cfg,
        &RuleFilter::default(),
    )
    .await;
    let lint = run_lint(&LintConfig::default(), &exec.lint_bundle);
    let report = RunReport::from_execution(exec, lint, 3000, 10_000, false);
    assert_eq!(report.execution.exit_code, 1);

    let human_txt = human::render(&report);
    assert!(human_txt.contains("X-Test-Auth: [R]"));
    assert!(!human_txt.contains("<TOKEN>"));
    assert!(human_txt.contains("exit_code: 1"));

    let json_str = json::render(&report).expect("serialize json");
    assert!(!json_str.contains("<TOKEN>"));
    assert!(json_str.contains("[R]"));
    let parsed_json: Value = serde_json::from_str(&json_str).expect("parse json");
    assert_eq!(parsed_json["schemaVersion"], JSON_SCHEMA_VERSION);
    assert_eq!(parsed_json["toolVersion"], "0.1.0");
    assert_eq!(parsed_json["pinnedSpecVersion"], "2026-07-28");
    assert_eq!(parsed_json["execution"]["exitCode"], 1);
    assert!(parsed_json["checks"].is_array());
    assert!(parsed_json["lintFindings"].is_array());

    let sarif_str =
        sarif::render(&report, "/leading/slash/mcp-server.json").expect("serialize sarif");
    assert!(!sarif_str.contains("<TOKEN>"));
    let parsed_sarif: Value = serde_json::from_str(&sarif_str).expect("parse sarif");
    assert_eq!(
        parsed_sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(parsed_sarif["version"], "2.1.0");
    let run = &parsed_sarif["runs"][0];
    assert_eq!(
        run["tool"]["driver"]["rules"].as_array().map(Vec::len),
        Some(16)
    );
    assert_eq!(run["invocations"][0]["exitCode"], 1);
    let results = run["results"].as_array().expect("results array");
    assert!(results.len() >= 2);
    for res in results {
        let locs = res["locations"].as_array().expect("locations array");
        assert!(!locs.is_empty());
        let uri = locs[0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .expect("uri string");
        assert!(!uri.starts_with('/'), "URI must be relative: {uri}");
        let start_line = locs[0]["physicalLocation"]["region"]["startLine"]
            .as_u64()
            .expect("startLine");
        assert!(start_line >= 1);
    }
}
