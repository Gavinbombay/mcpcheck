//! `LINT-SIZE-01`: Byte length, JSON nesting depth, and subschema count bounds.

use serde_json::Value;

use crate::lint::{
    LintBundle, LintConfig, LintFinding, LintRuleId, LintSeverity, SurfaceKind, sanitize_snippet,
};

/// Scan descriptions, instructions, schemas, and aggregate `tools/list` size.
pub fn scan(config: &LintConfig, bundle: &LintBundle) -> Vec<LintFinding> {
    let mut findings = Vec::new();

    let desc_err = config.max_description_bytes;
    let desc_warn = (desc_err / 4).max(1);
    for surface in &bundle.surfaces {
        if surface.kind != SurfaceKind::Description {
            continue;
        }
        let bytes = surface.text.len();
        if bytes > desc_err {
            findings.push(LintFinding {
                rule_id: LintRuleId::LintSize01,
                severity: LintSeverity::Error,
                target_path: surface.target_path.clone(),
                message: format!(
                    "Description byte length {bytes} exceeds error limit {desc_err} B"
                ),
                snippet: sanitize_snippet(&surface.text, 0),
            });
        } else if bytes > desc_warn {
            findings.push(LintFinding {
                rule_id: LintRuleId::LintSize01,
                severity: LintSeverity::Warn,
                target_path: surface.target_path.clone(),
                message: format!(
                    "Description byte length {bytes} exceeds warn limit {desc_warn} B"
                ),
                snippet: sanitize_snippet(&surface.text, 0),
            });
        }
    }

    let schema_err = config.max_schema_bytes;
    let schema_warn = (schema_err / 4).max(1);
    let depth_err = config.max_schema_depth;
    let depth_warn = (depth_err / 2).max(1);
    let sub_err = config.max_subschemas;
    let sub_warn = (sub_err / 4).max(1);

    for target in &bundle.schemas {
        let serialized_bytes = serde_json::to_string(&target.schema)
            .map(|s| s.len())
            .unwrap_or(0);
        if serialized_bytes > schema_err {
            findings.push(LintFinding {
                rule_id: LintRuleId::LintSize01,
                severity: LintSeverity::Error,
                target_path: target.target_path.clone(),
                message: format!(
                    "Serialized schema length {serialized_bytes} B exceeds error limit {schema_err} B"
                ),
                snippet: String::new(),
            });
        } else if serialized_bytes > schema_warn {
            findings.push(LintFinding {
                rule_id: LintRuleId::LintSize01,
                severity: LintSeverity::Warn,
                target_path: target.target_path.clone(),
                message: format!(
                    "Serialized schema length {serialized_bytes} B exceeds warn limit {schema_warn} B"
                ),
                snippet: String::new(),
            });
        }

        let depth = schema_depth(&target.schema);
        if depth > depth_err {
            findings.push(LintFinding {
                rule_id: LintRuleId::LintSize01,
                severity: LintSeverity::Error,
                target_path: target.target_path.clone(),
                message: format!("Schema nesting depth {depth} exceeds error limit {depth_err}"),
                snippet: String::new(),
            });
        } else if depth > depth_warn {
            findings.push(LintFinding {
                rule_id: LintRuleId::LintSize01,
                severity: LintSeverity::Warn,
                target_path: target.target_path.clone(),
                message: format!("Schema nesting depth {depth} exceeds warn limit {depth_warn}"),
                snippet: String::new(),
            });
        }

        let subschemas = count_subschemas(&target.schema);
        if subschemas > sub_err {
            findings.push(LintFinding {
                rule_id: LintRuleId::LintSize01,
                severity: LintSeverity::Error,
                target_path: target.target_path.clone(),
                message: format!(
                    "Schema subschema count {subschemas} exceeds error limit {sub_err}"
                ),
                snippet: String::new(),
            });
        } else if subschemas > sub_warn {
            findings.push(LintFinding {
                rule_id: LintRuleId::LintSize01,
                severity: LintSeverity::Warn,
                target_path: target.target_path.clone(),
                message: format!(
                    "Schema subschema count {subschemas} exceeds warn limit {sub_warn}"
                ),
                snippet: String::new(),
            });
        }
    }

    let total_err = config.max_total_tools_bytes;
    let total_warn = (total_err / 4).max(1);
    if bundle.total_tools_bytes > total_err {
        findings.push(LintFinding {
            rule_id: LintRuleId::LintSize01,
            severity: LintSeverity::Error,
            target_path: "tools".to_owned(),
            message: format!(
                "Aggregate tools/list size {} B exceeds error limit {total_err} B",
                bundle.total_tools_bytes
            ),
            snippet: String::new(),
        });
    } else if bundle.total_tools_bytes > total_warn {
        findings.push(LintFinding {
            rule_id: LintRuleId::LintSize01,
            severity: LintSeverity::Warn,
            target_path: "tools".to_owned(),
            message: format!(
                "Aggregate tools/list size {} B exceeds warn limit {total_warn} B",
                bundle.total_tools_bytes
            ),
            snippet: String::new(),
        });
    }

    findings
}

/// Compute maximum JSON container (object/array) nesting depth (`root` = depth 1).
pub fn schema_depth(val: &Value) -> usize {
    match val {
        Value::Object(map) => 1 + map.values().map(schema_depth).max().unwrap_or(0),
        Value::Array(arr) => 1 + arr.iter().map(schema_depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Count subschema objects inside a JSON Schema (`properties/*`, `patternProperties/*`, `items`,
/// `prefixItems/*`, `additionalProperties` object, `$defs/*`, `definitions/*`, `allOf/*`, `anyOf/*`,
/// `oneOf/*`, `not`, `if`, `then`, `else`).
pub fn count_subschemas(val: &Value) -> usize {
    let Some(obj) = val.as_object() else {
        return 0;
    };
    let mut total = 0usize;

    for map_key in ["properties", "patternProperties", "$defs", "definitions"] {
        if let Some(Value::Object(inner)) = obj.get(map_key) {
            for sub in inner.values() {
                if sub.is_object() {
                    total += 1 + count_subschemas(sub);
                }
            }
        }
    }

    for arr_key in ["prefixItems", "allOf", "anyOf", "oneOf"] {
        if let Some(Value::Array(items)) = obj.get(arr_key) {
            for sub in items {
                if sub.is_object() {
                    total += 1 + count_subschemas(sub);
                }
            }
        }
    }

    for single_key in ["items", "additionalProperties", "not", "if", "then", "else"] {
        if let Some(sub) = obj.get(single_key)
            && sub.is_object()
        {
            total += 1 + count_subschemas(sub);
        }
    }

    total
}
