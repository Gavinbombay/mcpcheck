//! Report model, deterministic exit-code precedence, and rule listing types.

pub mod human;
pub mod json;
pub mod sarif;

use serde::{Deserialize, Serialize};

use crate::{
    checks::{CheckId, CheckResult, CheckStatus, SuiteExecution},
    lint::{LintFinding, LintRuleId, LintSeverity},
    profile::{DetectedEra, EffectiveProfile, PINNED_MODERN_VERSION, ProfileMode},
    transport::{HeaderRedactor, TransportKind},
};

/// Schema identifier for `--json` output.
pub const JSON_SCHEMA_VERSION: &str = "mcpcheck-report/v1";

/// Target descriptor serialized in JSON reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetInfo {
    pub transport: TransportKind,
    pub endpoint: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub headers: Vec<String>,
}

/// Profile negotiation summary serialized in JSON reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileInfo {
    pub requested: ProfileMode,
    pub effective: EffectiveProfile,
    pub detected_era: DetectedEra,
    pub negotiated_protocol_version: Option<String>,
}

/// Execution status and timing summary serialized in JSON reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionInfo {
    pub completed: bool,
    pub timed_out: bool,
    pub transport_error: Option<String>,
    pub timeout_ms: u64,
    pub suite_timeout_ms: u64,
    pub duration_ms: u64,
    pub exit_code: u8,
}

/// Aggregate check and lint counts serialized in JSON reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportSummary {
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub checks_warned: usize,
    pub checks_skipped: usize,
    pub lint_errors: usize,
    pub lint_warnings: usize,
}

/// Complete report emitted by `mcpcheck` across human, `--json`, and `--sarif`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunReport {
    pub schema_version: String,
    pub tool_version: String,
    pub pinned_spec_version: String,
    pub target: TargetInfo,
    pub profile: ProfileInfo,
    pub execution: ExecutionInfo,
    pub checks: Vec<CheckResult>,
    pub lint_findings: Vec<LintFinding>,
    pub summary: ReportSummary,
}

/// Metadata descriptor for `--list-rules`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleDescriptor {
    pub id: &'static str,
    pub kind: &'static str,
    pub default_severity: &'static str,
    pub status: &'static str,
    pub title: &'static str,
    pub description: &'static str,
}

/// Return all 16 rules (13 `MCP-*` + 3 `LINT-*`) in deterministic order.
pub fn all_rule_descriptors() -> Vec<RuleDescriptor> {
    let mut rules = Vec::with_capacity(CheckId::ALL.len() + LintRuleId::ALL.len());
    for &id in CheckId::ALL {
        rules.push(RuleDescriptor {
            id: id.id_str(),
            kind: "conformance",
            default_severity: "error",
            status: "active",
            title: id.title(),
            description: id.description(),
        });
    }
    for &id in LintRuleId::ALL {
        rules.push(RuleDescriptor {
            id: id.id_str(),
            kind: "lint",
            default_severity: "error",
            status: "active",
            title: id.title(),
            description: id.description(),
        });
    }
    rules
}

impl RunReport {
    /// Scrub user- and server-controlled text before any report format is rendered.
    pub(crate) fn redact(&mut self, redactor: &HeaderRedactor) {
        let redact = |text: &mut String| *text = redactor.redact(text);
        redact(&mut self.target.endpoint);
        if let Some(version) = &mut self.profile.negotiated_protocol_version {
            redact(version);
        }
        if let Some(error) = &mut self.execution.transport_error {
            redact(error);
        }
        for check in &mut self.checks {
            redact(&mut check.message);
            for detail in &mut check.details {
                redact(detail);
            }
        }
        for finding in &mut self.lint_findings {
            redact(&mut finding.target_path);
            redact(&mut finding.message);
            redact(&mut finding.snippet);
        }
    }

    /// Assemble a [`RunReport`] from suite execution and lint findings, computing exit code `3 > 1 > 2 > 0`.
    pub fn from_execution(
        exec: SuiteExecution,
        lint_findings: Vec<LintFinding>,
        timeout_ms: u64,
        suite_timeout_ms: u64,
        deny_warnings: bool,
    ) -> Self {
        let checks_passed = exec
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Pass)
            .count();
        let checks_failed = exec
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count();
        let checks_warned = exec
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count();
        let checks_skipped = exec
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Skip)
            .count();

        let lint_errors = lint_findings
            .iter()
            .filter(|f| f.severity == LintSeverity::Error)
            .count();
        let lint_warnings = lint_findings
            .iter()
            .filter(|f| f.severity == LintSeverity::Warn)
            .count();

        let exit_code = if !exec.completed || exec.timed_out || exec.transport_error.is_some() {
            3
        } else if checks_failed > 0 {
            1
        } else if lint_errors > 0 || (deny_warnings && (lint_warnings > 0 || checks_warned > 0)) {
            2
        } else {
            0
        };

        Self {
            schema_version: JSON_SCHEMA_VERSION.to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            pinned_spec_version: PINNED_MODERN_VERSION.to_owned(),
            target: TargetInfo {
                transport: exec.transport,
                endpoint: exec.endpoint_display,
                headers: exec
                    .custom_header_names
                    .into_iter()
                    .map(|name| format!("{name}: [R]"))
                    .collect(),
            },
            profile: ProfileInfo {
                requested: exec.requested_profile,
                effective: exec.effective_profile,
                detected_era: exec.detected_era,
                negotiated_protocol_version: exec.negotiated_protocol_version,
            },
            execution: ExecutionInfo {
                completed: exec.completed,
                timed_out: exec.timed_out,
                transport_error: exec.transport_error,
                timeout_ms,
                suite_timeout_ms,
                duration_ms: exec.duration_ms,
                exit_code,
            },
            checks: exec.checks,
            lint_findings,
            summary: ReportSummary {
                checks_passed,
                checks_failed,
                checks_warned,
                checks_skipped,
                lint_errors,
                lint_warnings,
            },
        }
    }
}
