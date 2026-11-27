//! Machine JSON report formatter (`mcpcheck-report/v1`).

use serde::Serialize;

use crate::report::{RuleDescriptor, RunReport, all_rule_descriptors};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RulesEnvelope {
    schema_version: &'static str,
    tool_version: &'static str,
    rules: Vec<RuleDescriptor>,
}

/// Render a [`RunReport`] as pretty-printed JSON (`mcpcheck-report/v1`).
pub fn render(report: &RunReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

/// Render `--list-rules --json` payload.
pub fn render_rules() -> Result<String, serde_json::Error> {
    let env = RulesEnvelope {
        schema_version: "mcpcheck-rules/v1",
        tool_version: env!("CARGO_PKG_VERSION"),
        rules: all_rule_descriptors(),
    };
    serde_json::to_string_pretty(&env)
}
