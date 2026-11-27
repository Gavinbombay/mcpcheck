//! Plain deterministic UTF-8 human report formatter (`NO_COLOR` safe).

use std::fmt::Write as _;

use crate::{
    lint::LintSeverity,
    profile::{EffectiveProfile, PINNED_COMPAT_VERSION, PINNED_MODERN_VERSION},
    report::{RunReport, all_rule_descriptors},
};

/// Render a [`RunReport`] as plain deterministic text.
pub fn render(report: &RunReport) -> String {
    let mut out = String::new();
    let pinned_ver = match report.profile.effective {
        EffectiveProfile::Modern => PINNED_MODERN_VERSION,
        EffectiveProfile::Compat => PINNED_COMPAT_VERSION,
    };

    let _ = writeln!(out, "mcpcheck {}", report.tool_version);
    let _ = writeln!(
        out,
        "target: {} ({})",
        report.target.transport.as_str(),
        report.target.endpoint
    );
    if !report.target.headers.is_empty() {
        let _ = writeln!(out, "headers: {}", report.target.headers.join(", "));
    }
    let _ = writeln!(out, "transport: {}", report.target.transport.as_str());
    let _ = writeln!(
        out,
        "profile: {} (pinned {pinned_ver})",
        report.profile.effective.as_str()
    );
    let _ = writeln!(
        out,
        "negotiated_protocol_version: {}",
        report
            .profile
            .negotiated_protocol_version
            .as_deref()
            .unwrap_or("none")
    );
    let _ = writeln!(out, "run_completed: {}", report.execution.completed);
    if let Some(err) = &report.execution.transport_error {
        let _ = writeln!(out, "transport_error: {err}");
    }

    let _ = writeln!(out, "\nCONFORMANCE CHECKS");
    for check in &report.checks {
        let _ = writeln!(
            out,
            "  [{}] {:<13} {} ({}ms)",
            check.status.badge(),
            check.id.id_str(),
            check.message,
            check.duration_ms
        );
        for detail in &check.details {
            let _ = writeln!(out, "    detail: {detail}");
        }
    }

    let _ = writeln!(out, "\nLINT FINDINGS");
    if report.lint_findings.is_empty() {
        let _ = writeln!(out, "  none");
    } else {
        for finding in &report.lint_findings {
            let badge = match finding.severity {
                LintSeverity::Error => "ERROR",
                LintSeverity::Warn => "WARN",
            };
            let _ = writeln!(
                out,
                "  [{badge}] {} {} {}",
                finding.rule_id.id_str(),
                finding.target_path,
                finding.message
            );
        }
    }

    let _ = writeln!(out, "\nSUMMARY");
    let _ = writeln!(out, "  checks_passed: {}", report.summary.checks_passed);
    let _ = writeln!(out, "  checks_failed: {}", report.summary.checks_failed);
    let _ = writeln!(out, "  checks_warned: {}", report.summary.checks_warned);
    let _ = writeln!(out, "  checks_skipped: {}", report.summary.checks_skipped);
    let _ = writeln!(out, "  lint_errors: {}", report.summary.lint_errors);
    let _ = writeln!(out, "  lint_warnings: {}", report.summary.lint_warnings);
    let _ = writeln!(out, "  duration_ms: {}", report.execution.duration_ms);
    let _ = writeln!(out, "  exit_code: {}", report.execution.exit_code);
    out
}

/// Render `--list-rules` as plain deterministic text.
pub fn render_rules() -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "mcpcheck {} rules (16 total)",
        env!("CARGO_PKG_VERSION")
    );
    for rule in all_rule_descriptors() {
        let _ = writeln!(
            out,
            "  {:<15} [{:<11}] [{}] {}",
            rule.id, rule.kind, rule.status, rule.title
        );
    }
    out
}
