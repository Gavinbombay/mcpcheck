//! Non-interactive CLI parser, flag validation, and entry point (`exit 64` on usage error).

use std::{
    collections::HashSet, ffi::OsString, fs, path::PathBuf, process::ExitCode, time::Duration,
};

use clap::{Parser, error::ErrorKind};
use reqwest::header::{HeaderName, HeaderValue};

use crate::{
    checks::{CheckId, RuleFilter, RunTarget, run_suite_with_max_pages},
    lint::{LintConfig, LintRuleId, run_lint},
    profile::ProfileMode,
    report::{RunReport, human, json, sarif},
    transport::{HeaderRedactor, TransportConfig},
};

const HELP_EXAMPLES: &str = "\
Examples:
  mcpcheck --stdio \"./target/debug/my-mcp-server\"
  mcpcheck --stdio \"/opt/my server/bin/mcpd\" --arg \"--port-free\" --profile auto
  mcpcheck --http http://127.0.0.1:8080/mcp --timeout 3000 --json
  mcpcheck --http http://198.51.100.10:8080/mcp --profile compat --sarif --output mcpcheck.sarif
  mcpcheck --stdio \"./my-server\" --only MCP-PIN-01,MCP-TOOLS-01,LINT-INJECT-01 --deny-warnings
  mcpcheck --list-rules --json";

#[derive(Parser)]
#[command(
    name = "mcpcheck",
    version,
    about = "Non-interactive MCP server conformance checker and metadata linter (2026-07-28 & 2025-11-25).",
    after_help = HELP_EXAMPLES
)]
struct CliArgs {
    /// Spawn MCP server subprocess via stdio
    #[arg(long, value_name = "COMMAND")]
    stdio: Option<String>,

    /// Repeatable argument appended verbatim to --stdio <EXECUTABLE>
    #[arg(long = "arg", value_name = "ARG", allow_hyphen_values = true)]
    args: Vec<String>,

    /// Connect to Streamable HTTP MCP endpoint (http:// or https://)
    #[arg(long, value_name = "URL")]
    http: Option<String>,

    /// Name of an environment variable containing the HTTP bearer token
    #[arg(long, value_name = "ENV_VAR")]
    bearer_env: Option<String>,

    /// Repeatable custom HTTP request header (NAME:VALUE; values redacted as [R])
    #[arg(long = "header", value_name = "NAME:VALUE")]
    headers: Vec<String>,

    /// Protocol profile: modern (2026-07-28), compat (2025-11-25), or auto
    #[arg(long, default_value = "modern", value_name = "PROFILE")]
    profile: String,

    /// Per-request timeout in milliseconds (50..=300000)
    #[arg(long, default_value_t = 5000, value_name = "MS")]
    timeout: u64,

    /// Whole-run wall-clock timeout in milliseconds
    #[arg(long, default_value_t = 30000, value_name = "MS")]
    suite_timeout: u64,

    /// Wait after closing stdio stdin before SIGTERM
    #[arg(long, default_value_t = 1000, value_name = "MS")]
    shutdown_grace_ms: u64,

    /// Maximum pagination pages per list endpoint
    #[arg(long, default_value_t = 20, value_name = "N")]
    max_pages: usize,

    /// Comma-separated or repeatable allowlist of MCP-* / LINT-* IDs
    #[arg(long, value_name = "IDS")]
    only: Vec<String>,

    /// Comma-separated or repeatable denylist of MCP-* / LINT-* IDs
    #[arg(long, value_name = "IDS")]
    skip: Vec<String>,

    /// Disable all LINT-* rules
    #[arg(long)]
    no_lint: bool,

    /// Promote conformance WARN notes and lint warn findings to error
    #[arg(long)]
    deny_warnings: bool,

    /// Print all supported MCP-* and LINT-* IDs and exit 0 offline
    #[arg(long)]
    list_rules: bool,

    /// Error limit for a single description in bytes
    #[arg(long, default_value_t = 8192, value_name = "B")]
    max_description_bytes: usize,

    /// Error limit for a single serialized schema in bytes
    #[arg(long, default_value_t = 65536, value_name = "B")]
    max_schema_bytes: usize,

    /// Error limit for JSON Schema nesting depth
    #[arg(long, default_value_t = 16, value_name = "D")]
    max_schema_depth: usize,

    /// Error limit for subschema/property count
    #[arg(long, default_value_t = 256, value_name = "N")]
    max_subschemas: usize,

    /// Error limit for aggregate tools/list bytes
    #[arg(long, default_value_t = 524288, value_name = "B")]
    max_total_tools_bytes: usize,

    /// Emit JSON report v1 to stdout
    #[arg(long)]
    json: bool,

    /// Emit SARIF 2.1.0 report to stdout
    #[arg(long)]
    sarif: bool,

    /// Relative artifact URI placed in SARIF physicalLocation
    #[arg(long, default_value = "mcp-server.json", value_name = "URI")]
    sarif_artifact_uri: String,

    /// Write report to <PATH> instead of stdout
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,

    /// Emit wire-level diagnostic trace to stderr
    #[arg(long)]
    verbose: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
}

/// Run the CLI using process arguments.
pub async fn run() -> ExitCode {
    run_with_args(std::env::args_os()).await
}

/// Run the CLI with explicit arguments (reusable in unit/integration tests).
pub async fn run_with_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let has_auth_args = args.iter().any(|arg| {
        let arg = arg.to_string_lossy();
        matches!(arg.as_ref(), "--header" | "--bearer-env")
            || arg.starts_with("--header=")
            || arg.starts_with("--bearer-env=")
    });
    let parsed = match CliArgs::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            return match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    print!("{err}");
                    ExitCode::from(0)
                }
                _ => {
                    // Clap may quote raw argument values in parse diagnostics.
                    if has_auth_args {
                        usage_error("invalid command arguments (values omitted for safety)");
                    } else {
                        usage_error(&err.to_string());
                    }
                    ExitCode::from(64)
                }
            };
        }
    };

    if parsed.json && parsed.sarif {
        usage_error("--json and --sarif are mutually exclusive");
        return ExitCode::from(64);
    }

    let format = if parsed.json {
        OutputFormat::Json
    } else if parsed.sarif {
        OutputFormat::Sarif
    } else {
        OutputFormat::Human
    };

    if parsed.http.is_none() && (parsed.bearer_env.is_some() || !parsed.headers.is_empty()) {
        usage_error("--bearer-env and --header require --http");
        return ExitCode::from(64);
    }

    if parsed.list_rules {
        if parsed.stdio.is_some() || parsed.http.is_some() {
            usage_error("--list-rules cannot be combined with --stdio or --http");
            return ExitCode::from(64);
        }
        let text = match format {
            OutputFormat::Json => match json::render_rules() {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to serialize rules JSON: {err}");
                    return ExitCode::from(64);
                }
            },
            OutputFormat::Human | OutputFormat::Sarif => human::render_rules(),
        };
        if let Err(err) = write_output(&text, parsed.output.as_ref()) {
            eprintln!("error: failed to write output: {err}");
            return ExitCode::from(64);
        }
        return ExitCode::from(0);
    }

    let target = match (&parsed.stdio, &parsed.http) {
        (Some(_), Some(_)) => {
            usage_error("--stdio and --http are mutually exclusive");
            return ExitCode::from(64);
        }
        (None, None) => {
            usage_error(
                "missing target; pass either --stdio <COMMAND>, --http <URL>, or --list-rules",
            );
            return ExitCode::from(64);
        }
        (Some(cmd_raw), None) => {
            if parsed.args.is_empty() {
                match split_posix_words(cmd_raw) {
                    Ok(mut words) if !words.is_empty() => {
                        let executable = words.remove(0);
                        RunTarget::Stdio {
                            executable,
                            args: words,
                            display: cmd_raw.clone(),
                        }
                    }
                    Ok(_) => {
                        usage_error("--stdio command must not be empty");
                        return ExitCode::from(64);
                    }
                    Err(err) => {
                        usage_error(&format!("invalid --stdio quoting: {err}"));
                        return ExitCode::from(64);
                    }
                }
            } else {
                if cmd_raw.trim().is_empty() {
                    usage_error("--stdio executable must not be empty");
                    return ExitCode::from(64);
                }
                RunTarget::Stdio {
                    executable: cmd_raw.clone(),
                    args: parsed.args.clone(),
                    display: format!("{cmd_raw} {}", parsed.args.join(" ")),
                }
            }
        }
        (None, Some(url_raw)) => {
            match url::Url::parse(url_raw) {
                Ok(u) if matches!(u.scheme(), "http" | "https") && u.has_host() => {}
                Ok(_) => {
                    usage_error("--http URL must use http:// or https:// with a host");
                    return ExitCode::from(64);
                }
                Err(err) => {
                    usage_error(&format!("invalid --http URL '{url_raw}': {err}"));
                    return ExitCode::from(64);
                }
            }
            RunTarget::Http {
                endpoint: url_raw.clone(),
            }
        }
    };

    if !(50..=300_000).contains(&parsed.timeout) {
        usage_error("--timeout must be between 50 and 300000 ms");
        return ExitCode::from(64);
    }
    if parsed.suite_timeout < 50 {
        usage_error("--suite-timeout must be >= 50 ms");
        return ExitCode::from(64);
    }
    if parsed.max_pages == 0 {
        usage_error("--max-pages must be >= 1");
        return ExitCode::from(64);
    }

    let Some(requested_profile) = ProfileMode::parse_flag(&parsed.profile) else {
        usage_error(&format!(
            "invalid --profile '{}'; expected modern, compat, or auto",
            parsed.profile
        ));
        return ExitCode::from(64);
    };

    let custom_headers =
        match parse_headers(&parsed.headers, parsed.bearer_env.as_deref(), |name| {
            std::env::var(name)
        }) {
            Ok(h) => h,
            Err(err) => {
                usage_error(&err);
                return ExitCode::from(64);
            }
        };

    let (rule_filter, lint_config) = match build_filters(&parsed) {
        Ok(pair) => pair,
        Err(err) => {
            usage_error(&err);
            return ExitCode::from(64);
        }
    };

    let redactor = HeaderRedactor::new(&custom_headers);
    let transport_cfg = TransportConfig {
        request_timeout: Duration::from_millis(parsed.timeout),
        suite_timeout: Duration::from_millis(parsed.suite_timeout),
        shutdown_grace: Duration::from_millis(parsed.shutdown_grace_ms),
        custom_headers,
        verbose: parsed.verbose,
    };

    let exec = run_suite_with_max_pages(
        &target,
        requested_profile,
        &transport_cfg,
        &rule_filter,
        parsed.max_pages,
    )
    .await;
    let lint_findings = if exec.completed {
        run_lint(&lint_config, &exec.lint_bundle)
    } else {
        Vec::new()
    };

    let mut report = RunReport::from_execution(
        exec,
        lint_findings,
        parsed.timeout,
        parsed.suite_timeout,
        parsed.deny_warnings,
    );
    report.redact(&redactor);
    let exit_code = report.execution.exit_code;

    let rendered = match format {
        OutputFormat::Human => human::render(&report),
        OutputFormat::Json => match json::render(&report) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("error: failed to serialize JSON report: {err}");
                return ExitCode::from(exit_code);
            }
        },
        OutputFormat::Sarif => {
            match sarif::render(&report, &redactor.redact(&parsed.sarif_artifact_uri)) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to serialize SARIF report: {err}");
                    return ExitCode::from(exit_code);
                }
            }
        }
    };

    if let Err(err) = write_output(&rendered, parsed.output.as_ref()) {
        eprintln!("error: failed to write output file: {err}");
    }

    ExitCode::from(exit_code)
}

fn write_output(text: &str, path: Option<&PathBuf>) -> std::io::Result<()> {
    match path {
        Some(p) => fs::write(p, format!("{text}\n")),
        None => {
            println!("{text}");
            Ok(())
        }
    }
}

fn usage_error(message: &str) {
    let trimmed = message.trim();
    if trimmed.starts_with("error:") {
        eprintln!("{trimmed}");
    } else {
        eprintln!("error: {trimmed}");
    }
    eprintln!("  example: mcpcheck --stdio \"./my-mcp-server\"");
    eprintln!("  example: mcpcheck --http http://127.0.0.1:8080/mcp --json");
    eprintln!("  run `mcpcheck --help` for all options.");
}

fn parse_headers(
    raw_headers: &[String],
    bearer_env: Option<&str>,
    lookup: impl FnOnce(&str) -> Result<String, std::env::VarError>,
) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::with_capacity(raw_headers.len());
    for entry in raw_headers {
        let Some((hdr_name, hdr_val)) = entry.split_once(':') else {
            return Err("invalid --header; expected NAME:VALUE".to_owned());
        };
        let clean_name = hdr_name.trim();
        if clean_name.is_empty() {
            return Err("header name in --header must not be empty".to_owned());
        }
        if HeaderName::from_bytes(clean_name.as_bytes()).is_err() {
            return Err("invalid --header name".to_owned());
        }
        let value = hdr_val.trim_matches([' ', '\t']);
        if HeaderValue::from_str(value).is_err() {
            return Err("invalid --header value".to_owned());
        }
        out.push((clean_name.to_owned(), value.to_owned()));
    }
    if let Some(name) = bearer_env {
        if out
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case("authorization"))
        {
            return Err("--bearer-env cannot be combined with an Authorization header".to_owned());
        }
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err("--bearer-env requires an environment variable name".to_owned());
        }
        let value = lookup(name).map_err(|_| {
            format!("--bearer-env variable {name} is missing or is not valid UTF-8")
        })?;
        if value.trim().is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("--bearer-env variable must contain a nonempty bearer token without whitespace or control characters".to_owned());
        }
        out.push(("Authorization".to_owned(), format!("Bearer {value}")));
    }
    Ok(out)
}

fn build_filters(args: &CliArgs) -> Result<(RuleFilter, LintConfig), String> {
    let mut only_checks: Option<HashSet<CheckId>> = None;
    let mut only_lints: Option<HashSet<LintRuleId>> = None;

    if !args.only.is_empty() {
        let mut checks_set = HashSet::new();
        let mut lint_set = HashSet::new();
        for token_group in &args.only {
            for item in token_group.split(',').filter(|s| !s.trim().is_empty()) {
                if let Some(cid) = CheckId::parse(item) {
                    checks_set.insert(cid);
                } else if let Some(lid) = LintRuleId::parse(item) {
                    lint_set.insert(lid);
                } else {
                    return Err(format!(
                        "unknown rule ID '{}' in --only; run `mcpcheck --list-rules`",
                        item.trim()
                    ));
                }
            }
        }
        only_checks = Some(checks_set);
        only_lints = Some(lint_set);
    }

    let mut skip_checks = HashSet::new();
    let mut skip_lints = HashSet::new();
    for token_group in &args.skip {
        for item in token_group.split(',').filter(|s| !s.trim().is_empty()) {
            if let Some(cid) = CheckId::parse(item) {
                skip_checks.insert(cid);
            } else if let Some(lid) = LintRuleId::parse(item) {
                skip_lints.insert(lid);
            } else {
                return Err(format!(
                    "unknown rule ID '{}' in --skip; run `mcpcheck --list-rules`",
                    item.trim()
                ));
            }
        }
    }

    let rule_filter = RuleFilter {
        only_checks,
        skip_checks,
    };
    let lint_cfg = LintConfig {
        disabled: args.no_lint,
        only_rules: only_lints,
        skip_rules: skip_lints,
        max_description_bytes: args.max_description_bytes,
        max_schema_bytes: args.max_schema_bytes,
        max_schema_depth: args.max_schema_depth,
        max_subschemas: args.max_subschemas,
        max_total_tools_bytes: args.max_total_tools_bytes,
    };
    Ok((rule_filter, lint_cfg))
}

/// Minimal POSIX-style word splitter supporting single/double quotes and backslash escapes.
pub fn split_posix_words(input: &str) -> Result<Vec<String>, &'static str> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            in_word = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            in_word = true;
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => escaped = true,
                _ => current.push(ch),
            }
            in_word = true;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                in_word = true;
            }
            '\'' => {
                in_single = true;
                in_word = true;
            }
            '"' => {
                in_double = true;
                in_word = true;
            }
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            _ => {
                current.push(ch);
                in_word = true;
            }
        }
    }

    if escaped || in_single || in_double {
        return Err("unterminated quote or escape");
    }
    if in_word {
        words.push(current);
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_env_builds_authorization_header() {
        let cli = CliArgs::try_parse_from([
            "mcpcheck",
            "--http",
            "http://localhost/mcp",
            "--bearer-env",
            "MCP_TEST_ENV",
        ])
        .unwrap();
        let headers = parse_headers(&cli.headers, cli.bearer_env.as_deref(), |name| {
            assert_eq!(name, "MCP_TEST_ENV");
            Ok("fixture-value".to_owned())
        })
        .unwrap();
        assert_eq!(
            headers,
            [(
                "Authorization".to_owned(),
                "Bearer fixture-value".to_owned()
            )]
        );
    }

    #[test]
    fn bearer_env_rejects_missing_empty_and_invalid_values() {
        let err = parse_headers(&[], Some("MCP_TEST_ENV"), |_| {
            Err(std::env::VarError::NotPresent)
        })
        .unwrap_err();
        assert!(err.contains("MCP_TEST_ENV") && err.contains("missing"));
        for value in ["", " ", "invalid\nfixture-value"] {
            let err =
                parse_headers(&[], Some("MCP_TEST_ENV"), |_| Ok(value.to_owned())).unwrap_err();
            assert!(!err.contains("fixture-value"));
        }
        let err = parse_headers(
            &["aUtHoRiZaTiOn: Basic fixture-value".to_owned()],
            Some("MCP_TEST_ENV"),
            |_| panic!("unexpected env lookup"),
        )
        .unwrap_err();
        assert!(err.contains("cannot be combined"));
        assert!(!err.contains("fixture-value"));
    }

    #[test]
    fn malformed_headers_do_not_echo_values() {
        for header in ["dummy", "bad name: dummy", "Cookie: dummy\n"] {
            let err = parse_headers(&[header.to_owned()], None, |_| unreachable!()).unwrap_err();
            assert!(!err.contains("dummy"));
        }
    }

    #[test]
    fn posix_word_split_handles_quotes_and_escapes() {
        let words = split_posix_words(r#"./srv --arg "hello world" '--flag=1'"#).unwrap();
        assert_eq!(words, vec!["./srv", "--arg", "hello world", "--flag=1"]);
        assert!(split_posix_words("\"unclosed").is_err());
    }

    #[test]
    fn profile_flag_parses_aliases() {
        assert_eq!(ProfileMode::parse_flag("modern"), Some(ProfileMode::Modern));
        assert_eq!(
            ProfileMode::parse_flag("2026-07-28"),
            Some(ProfileMode::Modern)
        );
        assert_eq!(ProfileMode::parse_flag("compat"), Some(ProfileMode::Compat));
        assert_eq!(
            ProfileMode::parse_flag("2025-11-25"),
            Some(ProfileMode::Compat)
        );
        assert_eq!(ProfileMode::parse_flag("auto"), Some(ProfileMode::Auto));
        assert_eq!(ProfileMode::parse_flag("bogus"), None);
    }
}
