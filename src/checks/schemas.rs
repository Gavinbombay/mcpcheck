//! Schema & item checks: `MCP-TOOLS-01`, `MCP-RES-01`, and `MCP-PROMPT-01`.

use std::collections::HashSet;

use jsonschema::{Draft, Retrieve, Uri};
use serde_json::Value;

use crate::{
    checks::{CheckId, CheckResult, CheckStatus},
    lint::size::{count_subschemas, schema_depth},
    profile::EffectiveProfile,
    transport::WireResponse,
};

struct OfflineRetriever;

impl Retrieve for OfflineRetriever {
    fn retrieve(
        &self,
        uri: &Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err(format!(
            "external $ref '{}' is disabled in offline conformance mode",
            uri.as_str()
        )
        .into())
    }
}

/// `MCP-TOOLS-01`: `tools/list` well-formedness, JSON Schema 2020-12 / Draft-07, `x-mcp-header`, icons.
pub fn check_tools(
    effective: EffectiveProfile,
    tools_declared: bool,
    tools_pages: &[WireResponse],
    tools_second_page1: Option<&WireResponse>,
) -> CheckResult {
    if !tools_declared {
        return CheckResult::new(
            CheckId::McpTools01,
            CheckStatus::Skip,
            0,
            "Skipped: capabilities.tools not declared",
            Vec::new(),
        );
    }

    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    let mut total_ms = 0u64;
    let mut seen_names = HashSet::new();
    let mut first_page_names = Vec::new();
    let mut total_tools = 0usize;

    let items = collect_paginated_items(tools_pages, "tools", &mut total_ms, &mut failures);
    for (page_idx, item) in items {
        total_tools += 1;
        let Some(obj) = item.as_object() else {
            failures.push("tools[] entry must be a JSON object".to_owned());
            continue;
        };

        let name = match obj.get("name").and_then(Value::as_str) {
            Some(n) if !n.trim().is_empty() => {
                if page_idx == 0 {
                    first_page_names.push(n.to_owned());
                }
                if !seen_names.insert(n.to_owned()) {
                    failures.push(format!("duplicate tool name '{n}'"));
                }
                if n.len() > 128
                    || n.chars()
                        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
                {
                    warnings.push(format!(
                        "tool name '{n}' exceeds 128 chars or uses characters outside [A-Za-z0-9_.-]"
                    ));
                }
                n
            }
            Some(_) => {
                failures.push("tool.name must be non-empty".to_owned());
                "<empty>"
            }
            None => {
                failures.push("tool missing required string 'name'".to_owned());
                "<missing>"
            }
        };

        if let Some(title) = obj.get("title")
            && !title.is_string()
        {
            failures.push(format!("tool '{name}' title must be a string"));
        }

        match obj.get("description") {
            Some(Value::String(d)) if d.trim().is_empty() => {
                warnings.push(format!("tool '{name}' has empty description"));
            }
            Some(Value::String(_)) => {}
            Some(_) => {
                failures.push(format!("tool '{name}' description must be a string"));
            }
            None => {
                warnings.push(format!("tool '{name}' missing description (SHOULD)"));
            }
        }

        match obj.get("inputSchema") {
            Some(schema) if schema.is_object() => {
                validate_json_schema(schema, &format!("tool '{name}' inputSchema"), &mut failures);
                if effective == EffectiveProfile::Modern {
                    validate_x_mcp_headers(
                        schema,
                        &format!("tool '{name}' inputSchema"),
                        &mut failures,
                    );
                }
            }
            Some(_) => {
                failures.push(format!("tool '{name}' inputSchema must be a JSON object"));
            }
            None => {
                failures.push(format!("tool '{name}' missing required inputSchema"));
            }
        }

        if let Some(out_schema) = obj.get("outputSchema") {
            if out_schema.is_object() {
                validate_json_schema(
                    out_schema,
                    &format!("tool '{name}' outputSchema"),
                    &mut failures,
                );
            } else {
                failures.push(format!("tool '{name}' outputSchema must be a JSON object"));
            }
        }

        if let Some(icons) = obj.get("icons") {
            validate_icons(icons, &format!("tool '{name}'"), &mut failures);
        }
    }

    if effective == EffectiveProfile::Modern
        && let Some(second) = tools_second_page1
    {
        total_ms += second.duration_ms;
        if let Some(second_tools) = second
            .payload
            .as_ref()
            .and_then(|p| p.get("result"))
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array)
        {
            let second_names: Vec<&str> = second_tools
                .iter()
                .filter_map(|t| t.get("name").and_then(Value::as_str))
                .collect();
            let first_refs: Vec<&str> = first_page_names.iter().map(String::as_str).collect();
            if second_names != first_refs {
                warnings.push(
                    "tools/list ordering differed across repeated first-page calls (SHOULD be deterministic)"
                        .to_owned(),
                );
            }
        }
    }

    build_check_result(
        CheckId::McpTools01,
        total_ms,
        failures,
        warnings,
        format!("{total_tools} tool(s) valid against JSON Schema 2020-12 / Draft-07"),
        "tools/list passed with warnings",
        "tools/list schema or metadata validation failed",
    )
}

/// `MCP-RES-01`: `resources/list` and `resources/templates/list` well-formedness and URI checks.
pub fn check_resources(
    resources_declared: bool,
    resources_pages: &[WireResponse],
    templates_pages: &[WireResponse],
) -> CheckResult {
    if !resources_declared {
        return CheckResult::new(
            CheckId::McpRes01,
            CheckStatus::Skip,
            0,
            "Skipped: capabilities.resources not declared",
            Vec::new(),
        );
    }

    let mut failures = Vec::new();
    let mut total_ms = 0u64;
    let mut seen_uris = HashSet::new();
    let mut resource_count = 0usize;
    let mut template_count = 0usize;

    let res_items =
        collect_paginated_items(resources_pages, "resources", &mut total_ms, &mut failures);
    for (_, item) in res_items {
        resource_count += 1;
        let Some(obj) = item.as_object() else {
            failures.push("resources[] entry must be a JSON object".to_owned());
            continue;
        };

        let uri = match obj.get("uri").and_then(Value::as_str) {
            Some(u) if !u.trim().is_empty() => {
                if !is_valid_rfc3986_uri(u) {
                    failures.push(format!("resource has invalid RFC 3986 uri '{u}'"));
                }
                if !seen_uris.insert(u.to_owned()) {
                    failures.push(format!("duplicate resource uri '{u}'"));
                }
                u
            }
            Some(_) => {
                failures.push("resource.uri must be non-empty".to_owned());
                "<empty>"
            }
            None => {
                failures.push("resource missing required string 'uri'".to_owned());
                "<missing>"
            }
        };

        if !matches!(obj.get("name").and_then(Value::as_str), Some(n) if !n.trim().is_empty()) {
            failures.push(format!("resource '{uri}' missing non-empty string 'name'"));
        }
        for opt_str in ["title", "description", "mimeType"] {
            if let Some(v) = obj.get(opt_str)
                && !v.is_string()
            {
                failures.push(format!("resource '{uri}' {opt_str} must be a string"));
            }
        }
        if let Some(sz) = obj.get("size")
            && !is_non_neg_int(sz)
        {
            failures.push(format!(
                "resource '{uri}' size must be an integer >= 0, got {sz}"
            ));
        }
        if let Some(icons) = obj.get("icons") {
            validate_icons(icons, &format!("resource '{uri}'"), &mut failures);
        }
        if let Some(ann) = obj.get("annotations") {
            validate_resource_annotations(ann, &format!("resource '{uri}'"), &mut failures);
        }
    }

    if let Some(first_tmpl) = templates_pages.first() {
        let is_method_not_found = first_tmpl
            .payload
            .as_ref()
            .and_then(|p| p.get("error"))
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64)
            == Some(-32601);

        if is_method_not_found {
            total_ms += first_tmpl.duration_ms;
        } else {
            let tmpl_items = collect_paginated_items(
                templates_pages,
                "resourceTemplates",
                &mut total_ms,
                &mut failures,
            );
            for (_, item) in tmpl_items {
                template_count += 1;
                let Some(obj) = item.as_object() else {
                    failures.push("resourceTemplates[] entry must be a JSON object".to_owned());
                    continue;
                };
                let name = match obj.get("name").and_then(Value::as_str) {
                    Some(n) if !n.trim().is_empty() => n,
                    _ => {
                        failures.push(
                            "resourceTemplate missing required non-empty string 'name'".to_owned(),
                        );
                        "<missing>"
                    }
                };
                match obj.get("uriTemplate").and_then(Value::as_str) {
                    Some(ut) if is_valid_rfc6570_template(ut) => {}
                    Some(ut) => {
                        failures.push(format!(
                            "resourceTemplate '{name}' has invalid RFC 6570 uriTemplate '{ut}'"
                        ));
                    }
                    None => {
                        failures.push(format!(
                            "resourceTemplate '{name}' missing required 'uriTemplate'"
                        ));
                    }
                }
                for opt_str in ["title", "description", "mimeType"] {
                    if let Some(v) = obj.get(opt_str)
                        && !v.is_string()
                    {
                        failures.push(format!(
                            "resourceTemplate '{name}' {opt_str} must be a string"
                        ));
                    }
                }
                if let Some(icons) = obj.get("icons") {
                    validate_icons(icons, &format!("resourceTemplate '{name}'"), &mut failures);
                }
                if let Some(ann) = obj.get("annotations") {
                    validate_resource_annotations(
                        ann,
                        &format!("resourceTemplate '{name}'"),
                        &mut failures,
                    );
                }
            }
        }
    }

    build_check_result(
        CheckId::McpRes01,
        total_ms,
        failures,
        Vec::new(),
        format!(
            "{resource_count} resource(s) and {template_count} template(s) valid per RFC 3986 / RFC 6570"
        ),
        "resources/list passed with warnings",
        "resources/list or resources/templates/list validation failed",
    )
}

/// `MCP-PROMPT-01`: `prompts/list` well-formedness and argument definition checks.
pub fn check_prompts(prompts_declared: bool, prompts_pages: &[WireResponse]) -> CheckResult {
    if !prompts_declared {
        return CheckResult::new(
            CheckId::McpPrompt01,
            CheckStatus::Skip,
            0,
            "Skipped: capabilities.prompts not declared",
            Vec::new(),
        );
    }

    let mut failures = Vec::new();
    let mut total_ms = 0u64;
    let mut seen_names = HashSet::new();
    let mut prompt_count = 0usize;

    let items = collect_paginated_items(prompts_pages, "prompts", &mut total_ms, &mut failures);
    for (_, item) in items {
        prompt_count += 1;
        let Some(obj) = item.as_object() else {
            failures.push("prompts[] entry must be a JSON object".to_owned());
            continue;
        };

        let name = match obj.get("name").and_then(Value::as_str) {
            Some(n) if !n.trim().is_empty() => {
                if !seen_names.insert(n.to_owned()) {
                    failures.push(format!("duplicate prompt name '{n}'"));
                }
                n
            }
            Some(_) => {
                failures.push("prompt.name must be non-empty".to_owned());
                "<empty>"
            }
            None => {
                failures.push("prompt missing required string 'name'".to_owned());
                "<missing>"
            }
        };

        for opt_str in ["title", "description"] {
            if let Some(v) = obj.get(opt_str)
                && !v.is_string()
            {
                failures.push(format!("prompt '{name}' {opt_str} must be a string"));
            }
        }
        if let Some(icons) = obj.get("icons") {
            validate_icons(icons, &format!("prompt '{name}'"), &mut failures);
        }

        if let Some(args_val) = obj.get("arguments") {
            let Some(args_arr) = args_val.as_array() else {
                failures.push(format!("prompt '{name}' arguments must be a JSON array"));
                continue;
            };
            let mut seen_arg_names = HashSet::new();
            for arg in args_arr {
                let Some(arg_obj) = arg.as_object() else {
                    failures.push(format!(
                        "prompt '{name}' arguments[] entry must be a JSON object"
                    ));
                    continue;
                };
                match arg_obj.get("name").and_then(Value::as_str) {
                    Some(an) if !an.trim().is_empty() => {
                        if !seen_arg_names.insert(an.to_owned()) {
                            failures.push(format!(
                                "prompt '{name}' has duplicate argument name '{an}'"
                            ));
                        }
                    }
                    _ => {
                        failures.push(format!(
                            "prompt '{name}' argument missing non-empty string 'name'"
                        ));
                    }
                }
                if let Some(desc) = arg_obj.get("description")
                    && !desc.is_string()
                {
                    failures.push(format!(
                        "prompt '{name}' argument description must be a string"
                    ));
                }
                if let Some(req) = arg_obj.get("required")
                    && !req.is_boolean()
                {
                    failures.push(format!(
                        "prompt '{name}' argument required must be a boolean"
                    ));
                }
            }
        }
    }

    build_check_result(
        CheckId::McpPrompt01,
        total_ms,
        failures,
        Vec::new(),
        format!("{prompt_count} prompt(s) valid"),
        "prompts/list passed with warnings",
        "prompts/list validation failed",
    )
}

fn collect_paginated_items<'a>(
    pages: &'a [WireResponse],
    list_key: &str,
    total_ms: &mut u64,
    failures: &mut Vec<String>,
) -> Vec<(usize, &'a Value)> {
    let mut items = Vec::new();
    let mut seen_cursors = HashSet::new();

    for (page_idx, page) in pages.iter().enumerate() {
        *total_ms += page.duration_ms;
        let Some(payload) = &page.payload else {
            failures.push(format!(
                "{list_key} page {}: empty/non-JSON response",
                page_idx + 1
            ));
            continue;
        };
        if let Some(err) = payload.get("error") {
            failures.push(format!(
                "{list_key} page {} returned error: {err}",
                page_idx + 1
            ));
            continue;
        }
        let Some(result) = payload.get("result") else {
            failures.push(format!("{list_key} page {} missing result", page_idx + 1));
            continue;
        };
        if let Some(arr) = result.get(list_key).and_then(Value::as_array) {
            for elem in arr {
                items.push((page_idx, elem));
            }
        } else {
            failures.push(format!(
                "{list_key} page {}: result.{list_key} must be a JSON array",
                page_idx + 1
            ));
        }

        if let Some(cursor_val) = result.get("nextCursor")
            && !cursor_val.is_null()
        {
            match cursor_val.as_str() {
                Some("") => {
                    failures.push(format!(
                        "{list_key} page {}: nextCursor must not be an empty string",
                        page_idx + 1
                    ));
                }
                Some(c) => {
                    if !seen_cursors.insert(c.to_owned()) {
                        failures.push(format!(
                            "{list_key} page {}: duplicate nextCursor '{c}' (pagination loop)",
                            page_idx + 1
                        ));
                    }
                }
                None => {
                    failures.push(format!(
                        "{list_key} page {}: nextCursor must be a string",
                        page_idx + 1
                    ));
                }
            }
        }
    }

    items
}

fn validate_json_schema(schema: &Value, ctx: &str, failures: &mut Vec<String>) {
    let depth = schema_depth(schema);
    let subschemas = count_subschemas(schema);
    if depth > 64 || subschemas > 2048 {
        failures.push(format!(
            "{ctx}: schema complexity exceeds safe validator guard (depth={depth}, subschemas={subschemas})"
        ));
        return;
    }

    let draft = match schema.get("$schema") {
        None => Draft::Draft202012,
        Some(Value::String(uri)) => match parse_supported_schema_draft(uri) {
            Some(d) => d,
            None => {
                failures.push(format!("{ctx}: unsupported $schema URI '{uri}'"));
                return;
            }
        },
        Some(_) => {
            failures.push(format!("{ctx}: $schema must be a string"));
            return;
        }
    };

    if let Err(err) = jsonschema::meta::validate(schema) {
        failures.push(format!("{ctx}: invalid JSON Schema meta-schema: {err}"));
        return;
    }

    if let Err(err) = jsonschema::options()
        .with_draft(draft)
        .with_retriever(OfflineRetriever)
        .build(schema)
    {
        failures.push(format!(
            "{ctx}: failed offline JSON Schema build (invalid schema or unresolvable $ref): {err}"
        ));
    }
}

fn parse_supported_schema_draft(uri: &str) -> Option<Draft> {
    let trimmed = uri.trim().trim_end_matches('#');
    match trimmed {
        "https://json-schema.org/draft/2020-12/schema"
        | "http://json-schema.org/draft/2020-12/schema" => Some(Draft::Draft202012),
        "https://json-schema.org/draft/2019-09/schema"
        | "http://json-schema.org/draft/2019-09/schema" => Some(Draft::Draft201909),
        "https://json-schema.org/draft-07/schema" | "http://json-schema.org/draft-07/schema" => {
            Some(Draft::Draft7)
        }
        "https://json-schema.org/draft-06/schema" | "http://json-schema.org/draft-06/schema" => {
            Some(Draft::Draft6)
        }
        "https://json-schema.org/draft-04/schema" | "http://json-schema.org/draft-04/schema" => {
            Some(Draft::Draft4)
        }
        _ => None,
    }
}

fn validate_x_mcp_headers(schema: &Value, ctx: &str, failures: &mut Vec<String>) {
    let mut seen_headers = HashSet::new();
    walk_x_mcp_headers(schema, false, true, ctx, &mut seen_headers, failures);
}

fn walk_x_mcp_headers(
    val: &Value,
    on_property: bool,
    in_properties_chain: bool,
    path: &str,
    seen_headers: &mut HashSet<String>,
    failures: &mut Vec<String>,
) {
    match val {
        Value::Object(obj) => {
            if let Some(hdr_val) = obj.get("x-mcp-header") {
                if !on_property {
                    failures.push(format!(
                        "{path}: x-mcp-header must be statically reachable from inputSchema root solely via properties chains"
                    ));
                } else {
                    match hdr_val.as_str() {
                        Some(name) if is_rfc9110_token(name) => {
                            let lower = name.to_ascii_lowercase();
                            if !seen_headers.insert(lower) {
                                failures.push(format!(
                                    "{path}: duplicate case-insensitive x-mcp-header '{name}'"
                                ));
                            }
                        }
                        Some(name) => {
                            failures.push(format!(
                                "{path}: x-mcp-header '{name:?}' is empty or contains non-tchar/control bytes"
                            ));
                        }
                        None => {
                            failures.push(format!("{path}: x-mcp-header must be a string"));
                        }
                    }

                    let prop_type = obj.get("type").and_then(Value::as_str);
                    if !matches!(
                        prop_type,
                        Some("string") | Some("integer") | Some("boolean")
                    ) {
                        failures.push(format!(
                            "{path}: x-mcp-header property must have primitive type 'string', 'integer', or 'boolean' (got {:?})",
                            obj.get("type")
                        ));
                    }
                }
            }

            for (key, child) in obj {
                if key == "x-mcp-header" {
                    continue;
                }
                if key == "properties" && in_properties_chain {
                    if let Some(props) = child.as_object() {
                        for (prop_name, prop_val) in props {
                            walk_x_mcp_headers(
                                prop_val,
                                true,
                                true,
                                &format!("{path}.properties.{prop_name}"),
                                seen_headers,
                                failures,
                            );
                        }
                    }
                } else {
                    walk_x_mcp_headers(
                        child,
                        false,
                        false,
                        &format!("{path}.{key}"),
                        seen_headers,
                        failures,
                    );
                }
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                walk_x_mcp_headers(
                    item,
                    false,
                    false,
                    &format!("{path}[{idx}]"),
                    seen_headers,
                    failures,
                );
            }
        }
        _ => {}
    }
}

fn is_rfc9110_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn validate_icons(icons_val: &Value, ctx: &str, failures: &mut Vec<String>) {
    let Some(arr) = icons_val.as_array() else {
        failures.push(format!("{ctx}: icons must be an array"));
        return;
    };
    for (idx, icon) in arr.iter().enumerate() {
        let Some(obj) = icon.as_object() else {
            failures.push(format!("{ctx}: icons[{idx}] must be an object"));
            continue;
        };
        match obj.get("src").and_then(Value::as_str) {
            Some(src) => match url::Url::parse(src) {
                Ok(parsed) if matches!(parsed.scheme(), "https" | "data") => {}
                Ok(parsed) => {
                    failures.push(format!(
                        "{ctx}: icons[{idx}].src uses forbidden URI scheme '{}'",
                        parsed.scheme()
                    ));
                }
                Err(err) => {
                    failures.push(format!("{ctx}: icons[{idx}].src invalid URI: {err}"));
                }
            },
            None => {
                failures.push(format!("{ctx}: icons[{idx}] missing required 'src' string"));
            }
        }
        if let Some(theme) = obj.get("theme")
            && !matches!(theme.as_str(), Some("light") | Some("dark"))
        {
            failures.push(format!(
                "{ctx}: icons[{idx}].theme must be 'light' or 'dark', got {theme}"
            ));
        }
        if let Some(mime) = obj.get("mimeType")
            && !mime.is_string()
        {
            failures.push(format!("{ctx}: icons[{idx}].mimeType must be a string"));
        }
        if let Some(sizes) = obj.get("sizes") {
            let valid_sizes = sizes
                .as_array()
                .map(|a| a.iter().all(Value::is_string))
                .unwrap_or(false);
            if !valid_sizes {
                failures.push(format!(
                    "{ctx}: icons[{idx}].sizes must be an array of strings"
                ));
            }
        }
    }
}

fn validate_resource_annotations(ann_val: &Value, ctx: &str, failures: &mut Vec<String>) {
    let Some(obj) = ann_val.as_object() else {
        failures.push(format!("{ctx}: annotations must be a JSON object"));
        return;
    };
    if let Some(aud) = obj.get("audience") {
        let Some(arr) = aud.as_array() else {
            failures.push(format!("{ctx}: annotations.audience must be an array"));
            return;
        };
        for item in arr {
            if !matches!(item.as_str(), Some("user") | Some("assistant")) {
                failures.push(format!(
                    "{ctx}: annotations.audience entry must be 'user' or 'assistant', got {item}"
                ));
            }
        }
    }
    if let Some(prio) = obj.get("priority") {
        let valid = prio
            .as_f64()
            .map(|p| p.is_finite() && (0.0..=1.0).contains(&p))
            .unwrap_or(false);
        if !valid {
            failures.push(format!(
                "{ctx}: annotations.priority must be a number in 0.0..=1.0, got {prio}"
            ));
        }
    }
    if let Some(lm) = obj.get("lastModified") {
        match lm.as_str() {
            Some(ts) if is_valid_iso8601_timestamp(ts) => {}
            _ => {
                failures.push(format!(
                    "{ctx}: annotations.lastModified must be a valid ISO-8601 timestamp, got {lm}"
                ));
            }
        }
    }
}

fn is_valid_rfc3986_uri(raw: &str) -> bool {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((scheme, rest)) = raw.split_once(':') else {
        return false;
    };
    let mut s_chars = scheme.chars();
    let Some(first) = s_chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic()
        || !s_chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return false;
    }
    if rest.is_empty() && scheme != "about" {
        return false;
    }
    url::Url::parse(raw).is_ok()
}

fn is_valid_rfc6570_template(raw: &str) -> bool {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let mut in_expr = false;
    let mut expr = String::new();
    for ch in raw.chars() {
        match ch {
            '{' => {
                if in_expr {
                    return false;
                }
                in_expr = true;
                expr.clear();
            }
            '}' => {
                if !in_expr || !is_valid_rfc6570_expr(&expr) {
                    return false;
                }
                in_expr = false;
            }
            _ => {
                if in_expr {
                    expr.push(ch);
                } else if matches!(ch, '"' | '<' | '>' | '\\' | '^' | '`' | '|') {
                    return false;
                }
            }
        }
    }
    !in_expr
}

fn is_valid_rfc6570_expr(expr: &str) -> bool {
    if expr.is_empty() {
        return false;
    }
    let body = match expr.as_bytes()[0] {
        b'+' | b'#' | b'.' | b'/' | b';' | b'?' | b'&' => &expr[1..],
        _ => expr,
    };
    if body.is_empty() {
        return false;
    }
    for varspec in body.split(',') {
        if varspec.is_empty() {
            return false;
        }
        let varname = if let Some(stripped) = varspec.strip_suffix('*') {
            stripped
        } else if let Some((name_part, len_part)) = varspec.split_once(':') {
            if len_part.is_empty()
                || len_part.len() > 4
                || !len_part.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            name_part
        } else {
            varspec
        };
        if varname.is_empty()
            || !varname
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '%'))
        {
            return false;
        }
    }
    true
}

fn is_valid_iso8601_timestamp(ts: &str) -> bool {
    let Some((date_part, rest)) = ts.split_once('T').or_else(|| ts.split_once('t')) else {
        return false;
    };
    let d_parts: Vec<&str> = date_part.split('-').collect();
    if d_parts.len() != 3 || d_parts[0].len() != 4 || d_parts[1].len() != 2 || d_parts[2].len() != 2
    {
        return false;
    }
    let Ok(month) = d_parts[1].parse::<u32>() else {
        return false;
    };
    let Ok(day) = d_parts[2].parse::<u32>() else {
        return false;
    };
    if !d_parts[0].bytes().all(|b| b.is_ascii_digit())
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return false;
    }

    let time_part =
        if let Some(stripped) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
            stripped
        } else if let Some(pos) = rest.rfind(['+', '-']) {
            let (t, off) = rest.split_at(pos);
            let off_body = &off[1..];
            let Some((oh, om)) = off_body.split_once(':') else {
                return false;
            };
            let Ok(oh_n) = oh.parse::<u32>() else {
                return false;
            };
            let Ok(om_n) = om.parse::<u32>() else {
                return false;
            };
            if oh.len() != 2 || om.len() != 2 || oh_n > 23 || om_n > 59 {
                return false;
            }
            t
        } else {
            return false;
        };

    let (hms, frac) = match time_part.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (time_part, None),
    };
    if let Some(f) = frac
        && (f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let t_parts: Vec<&str> = hms.split(':').collect();
    if t_parts.len() != 3 || t_parts[0].len() != 2 || t_parts[1].len() != 2 || t_parts[2].len() != 2
    {
        return false;
    }
    let Ok(hh) = t_parts[0].parse::<u32>() else {
        return false;
    };
    let Ok(mm) = t_parts[1].parse::<u32>() else {
        return false;
    };
    let Ok(ss) = t_parts[2].parse::<u32>() else {
        return false;
    };
    hh <= 23 && mm <= 59 && ss <= 60
}

fn is_non_neg_int(val: &Value) -> bool {
    val.as_i64().map(|n| n >= 0).unwrap_or_else(|| val.is_u64())
}

fn build_check_result(
    id: CheckId,
    duration_ms: u64,
    failures: Vec<String>,
    warnings: Vec<String>,
    pass_msg: String,
    warn_msg: &str,
    fail_msg: &str,
) -> CheckResult {
    if !failures.is_empty() {
        CheckResult::new(id, CheckStatus::Fail, duration_ms, fail_msg, failures)
    } else if !warnings.is_empty() {
        CheckResult::new(id, CheckStatus::Warn, duration_ms, warn_msg, warnings)
    } else {
        CheckResult::new(id, CheckStatus::Pass, duration_ms, pass_msg, Vec::new())
    }
}
