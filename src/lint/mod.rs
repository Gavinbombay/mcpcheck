//! Lint rule registry, configuration, surface model, and runner (`LINT-INJECT-01`, `LINT-UNICODE-01`, `LINT-SIZE-01`).

pub mod inject;
pub mod size;
pub mod unicode;

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Canonical lint rule identifiers from `LINT-RULES.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LintRuleId {
    #[serde(rename = "LINT-INJECT-01")]
    LintInject01,
    #[serde(rename = "LINT-UNICODE-01")]
    LintUnicode01,
    #[serde(rename = "LINT-SIZE-01")]
    LintSize01,
}

impl LintRuleId {
    /// All 3 lint rules in deterministic order.
    pub const ALL: &'static [Self] = &[Self::LintInject01, Self::LintUnicode01, Self::LintSize01];

    /// Parse a lint rule ID (case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "LINT-INJECT-01" => Some(Self::LintInject01),
            "LINT-UNICODE-01" => Some(Self::LintUnicode01),
            "LINT-SIZE-01" => Some(Self::LintSize01),
            _ => None,
        }
    }

    /// String identifier (`LINT-*`).
    pub fn id_str(self) -> &'static str {
        match self {
            Self::LintInject01 => "LINT-INJECT-01",
            Self::LintUnicode01 => "LINT-UNICODE-01",
            Self::LintSize01 => "LINT-SIZE-01",
        }
    }

    /// Short title for `--list-rules` and SARIF metadata.
    pub fn title(self) -> &'static str {
        match self {
            Self::LintInject01 => "Prompt-injection & tool-poisoning phrases",
            Self::LintUnicode01 => "Hidden, bidi, tag & spoofing Unicode",
            Self::LintSize01 => "Oversized descriptions, schemas, depth & subschemas",
        }
    }

    /// Detailed description for `--list-rules` and SARIF metadata.
    pub fn description(self) -> &'static str {
        match self {
            Self::LintInject01 => {
                "Detects instruction-override directives and role-spoofing delimiters in MCP metadata."
            }
            Self::LintUnicode01 => {
                "Detects bidirectional overrides, zero-width formatters, Unicode tags, and control characters."
            }
            Self::LintSize01 => {
                "Enforces size, nesting depth, and subschema bounds on MCP tool descriptions and schemas."
            }
        }
    }
}

/// Severity of an emitted lint finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LintSeverity {
    Error,
    Warn,
}

/// Single lint finding produced against an MCP metadata or schema surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LintFinding {
    pub rule_id: LintRuleId,
    pub severity: LintSeverity,
    pub target_path: String,
    pub message: String,
    pub snippet: String,
}

/// Category of an inspected metadata text surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceKind {
    Identifier,
    Title,
    Description,
    SchemaString,
}

/// One untrusted text surface extracted from MCP discovery/list responses.
#[derive(Debug, Clone)]
pub struct LintSurface {
    /// Item grouping key (e.g. `tools[0]`, `prompts[0]`, `resources[0]`, `discover`).
    pub item_key: String,
    /// Deterministic JSON-Pointer-style field path (e.g. `tools[0]/description`).
    pub target_path: String,
    pub kind: SurfaceKind,
    pub text: String,
}

/// One schema AST extracted from `tools[i]/inputSchema` or `outputSchema`.
#[derive(Debug, Clone)]
pub struct LintSchemaTarget {
    pub target_path: String,
    pub schema: Value,
}

/// All metadata text surfaces and schemas collected during a suite run.
#[derive(Debug, Clone, Default)]
pub struct LintBundle {
    pub surfaces: Vec<LintSurface>,
    pub schemas: Vec<LintSchemaTarget>,
    pub total_tools_bytes: usize,
    pub tools_count: usize,
    pub resources_count: usize,
    pub templates_count: usize,
    pub prompts_count: usize,
}

/// Threshold and selection settings for lint execution.
#[derive(Debug, Clone)]
pub struct LintConfig {
    pub disabled: bool,
    pub only_rules: Option<HashSet<LintRuleId>>,
    pub skip_rules: HashSet<LintRuleId>,
    pub max_description_bytes: usize,
    pub max_schema_bytes: usize,
    pub max_schema_depth: usize,
    pub max_subschemas: usize,
    pub max_total_tools_bytes: usize,
}

impl Default for LintConfig {
    fn default() -> Self {
        Self {
            disabled: false,
            only_rules: None,
            skip_rules: HashSet::new(),
            max_description_bytes: 8192,
            max_schema_bytes: 65536,
            max_schema_depth: 16,
            max_subschemas: 256,
            max_total_tools_bytes: 524288,
        }
    }
}

impl LintConfig {
    pub fn is_rule_enabled(&self, id: LintRuleId) -> bool {
        if self.disabled || self.skip_rules.contains(&id) {
            return false;
        }
        match &self.only_rules {
            Some(only) => only.contains(&id),
            None => true,
        }
    }
}

/// Run all enabled lint rules over `bundle`.
pub fn run_lint(config: &LintConfig, bundle: &LintBundle) -> Vec<LintFinding> {
    if config.disabled {
        return Vec::new();
    }
    let mut findings = Vec::new();
    if config.is_rule_enabled(LintRuleId::LintInject01) {
        findings.extend(inject::scan(&bundle.surfaces));
    }
    if config.is_rule_enabled(LintRuleId::LintUnicode01) {
        findings.extend(unicode::scan(&bundle.surfaces));
    }
    if config.is_rule_enabled(LintRuleId::LintSize01) {
        findings.extend(size::scan(config, bundle));
    }
    findings
}

/// Escape non-ASCII / control characters and truncate preview to `<= 80` visible ASCII chars.
pub fn sanitize_snippet(text: &str, focus_char_idx: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    let start = focus_char_idx.saturating_sub(16);
    let mut out = String::new();
    if start > 0 {
        out.push_str("...");
    }
    for &ch in chars.iter().skip(start) {
        let piece = if ch == '\n' {
            "\\n".to_owned()
        } else if ch == '\r' {
            "\\r".to_owned()
        } else if ch == '\t' {
            "\\t".to_owned()
        } else if ch.is_ascii() && !ch.is_ascii_control() {
            ch.to_string()
        } else {
            format!("\\u{{{:04X}}}", ch as u32)
        };
        if out.len() + piece.len() > 77 {
            out.push_str("...");
            break;
        }
        out.push_str(&piece);
    }
    out
}
