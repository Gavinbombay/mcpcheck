//! SARIF 2.1.0 report formatter compatible with GitHub Code Scanning.

use serde::Serialize;

use crate::{
    checks::{CheckId, CheckStatus},
    lint::{LintRuleId, LintSeverity},
    report::RunReport,
};

const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SPEC_INFO_URI: &str = "https://modelcontextprotocol.io/specification/2026-07-28";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun {
    tool: SarifTool,
    invocations: Vec<SarifInvocation>,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: &'static str,
    name: &'static str,
    short_description: SarifMessage,
    full_description: SarifMessage,
    default_configuration: SarifDefaultConfig,
    properties: SarifRuleProperties,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDefaultConfig {
    level: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRuleProperties {
    tags: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifInvocation {
    execution_successful: bool,
    exit_code: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_execution_notifications: Option<Vec<SarifNotification>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifNotification {
    level: &'static str,
    message: SarifMessage,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    rule_index: usize,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
    logical_locations: Vec<SarifLogicalLocation>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
    start_column: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLogicalLocation {
    fully_qualified_name: String,
    kind: &'static str,
}

/// Render a [`RunReport`] as SARIF 2.1.0 JSON.
pub fn render(report: &RunReport, artifact_uri: &str) -> Result<String, serde_json::Error> {
    let relative_uri = artifact_uri.trim_start_matches('/');
    let uri = if relative_uri.is_empty() {
        "mcp-server.json".to_owned()
    } else {
        relative_uri.to_owned()
    };

    let mut rules = Vec::with_capacity(CheckId::ALL.len() + LintRuleId::ALL.len());
    for &id in CheckId::ALL {
        rules.push(SarifRule {
            id: id.id_str(),
            name: id.id_str(),
            short_description: SarifMessage {
                text: id.title().to_owned(),
            },
            full_description: SarifMessage {
                text: id.description().to_owned(),
            },
            default_configuration: SarifDefaultConfig { level: "error" },
            properties: SarifRuleProperties {
                tags: vec!["mcp", "conformance"],
            },
        });
    }
    for &id in LintRuleId::ALL {
        rules.push(SarifRule {
            id: id.id_str(),
            name: id.id_str(),
            short_description: SarifMessage {
                text: id.title().to_owned(),
            },
            full_description: SarifMessage {
                text: id.description().to_owned(),
            },
            default_configuration: SarifDefaultConfig { level: "error" },
            properties: SarifRuleProperties {
                tags: vec!["mcp", "security", "lint"],
            },
        });
    }

    let mut results = Vec::new();
    for check in &report.checks {
        let level = match check.status {
            CheckStatus::Fail => "error",
            CheckStatus::Warn => "warning",
            CheckStatus::Pass | CheckStatus::Skip => continue,
        };
        let rule_index = rules
            .iter()
            .position(|r| r.id == check.id.id_str())
            .unwrap_or(0);
        results.push(SarifResult {
            rule_id: check.id.id_str().to_owned(),
            rule_index,
            level,
            message: SarifMessage {
                text: check.message.clone(),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri: uri.clone() },
                    region: SarifRegion {
                        start_line: 1,
                        start_column: 1,
                    },
                },
                logical_locations: vec![SarifLogicalLocation {
                    fully_qualified_name: check.id.id_str().to_owned(),
                    kind: "property",
                }],
            }],
        });
    }

    for finding in &report.lint_findings {
        let level = match finding.severity {
            LintSeverity::Error => "error",
            LintSeverity::Warn => "warning",
        };
        let rule_index = rules
            .iter()
            .position(|r| r.id == finding.rule_id.id_str())
            .unwrap_or(0);
        results.push(SarifResult {
            rule_id: finding.rule_id.id_str().to_owned(),
            rule_index,
            level,
            message: SarifMessage {
                text: finding.message.clone(),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri: uri.clone() },
                    region: SarifRegion {
                        start_line: 1,
                        start_column: 1,
                    },
                },
                logical_locations: vec![SarifLogicalLocation {
                    fully_qualified_name: finding.target_path.clone(),
                    kind: "property",
                }],
            }],
        });
    }

    let notifications = report.execution.transport_error.as_ref().map(|msg| {
        vec![SarifNotification {
            level: "error",
            message: SarifMessage { text: msg.clone() },
        }]
    });

    let log = SarifLog {
        schema: SARIF_SCHEMA_URI,
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "mcpcheck",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: SPEC_INFO_URI,
                    rules,
                },
            },
            invocations: vec![SarifInvocation {
                execution_successful: report.execution.completed,
                exit_code: report.execution.exit_code,
                tool_execution_notifications: notifications,
            }],
            results,
        }],
    };

    serde_json::to_string_pretty(&log)
}
