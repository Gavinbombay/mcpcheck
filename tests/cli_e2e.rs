//! End-to-end child-process CLI test (`harness = false`) driving real `stdio` and `127.0.0.1:0` HTTP.

mod fixtures;

use std::{
    env, fs,
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use serde_json::Value;

use crate::fixtures::{Scenario, http_server::HttpFixtureServer, stdio_server};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 3 && args[1] == "--act-as-stdio-server" {
        let scenario = Scenario::parse(&args[2]).expect("valid scenario");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(stdio_server::serve_process_stdio(scenario));
        return ExitCode::SUCCESS;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio multi-thread runtime");

    rt.block_on(run_all_e2e());
    println!("cli_e2e: all Job C E2E assertions passed");
    ExitCode::SUCCESS
}

fn mcpcheck_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mcpcheck"))
}

fn run_stdio_cli(
    bin: &Path,
    self_exe: &Path,
    scenario_name: &str,
    extra_args: &[&str],
) -> (i32, Value) {
    let mut cmd = Command::new(bin);
    cmd.args([
        "--stdio",
        &format!(
            "{} --act-as-stdio-server {scenario_name}",
            self_exe.display()
        ),
        "--json",
    ]);
    cmd.args(extra_args);
    let out = cmd.output().expect("run stdio mcpcheck");
    let code = out.status.code().expect("exit code");
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON for stdio {scenario_name} (rc={code}): {e}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, parsed)
}

async fn run_all_e2e() {
    let bin = mcpcheck_bin();
    let self_exe = env::current_exe().expect("current_exe");

    // 1. Exit 64: no args & unknown rule ID
    let out = Command::new(&bin).output().expect("run mcpcheck no args");
    assert_eq!(out.status.code(), Some(64));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("example:"));

    let out = Command::new(&bin)
        .args(["--http", "http://127.0.0.1:9/mcp", "--only", "MCP-NOPE-99"])
        .output()
        .expect("run unknown rule");
    assert_eq!(out.status.code(), Some(64));

    // 2. --version, --help, --list-rules --json
    let out = Command::new(&bin)
        .arg("--version")
        .output()
        .expect("--version");
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("mcpcheck 0.1.0"));

    let out = Command::new(&bin).arg("--help").output().expect("--help");
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Examples:"));

    let out = Command::new(&bin)
        .args(["--list-rules", "--json"])
        .output()
        .expect("--list-rules --json");
    assert_eq!(out.status.code(), Some(0));
    let rules_json: Value = serde_json::from_slice(&out.stdout).expect("valid rules JSON");
    assert_eq!(rules_json["rules"].as_array().map(Vec::len), Some(16));

    // 3. Real child stdio good_modern + --arg with path containing spaces + --output
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let spaced_dir = temp_dir.path().join("dir with spaces");
    fs::create_dir_all(&spaced_dir).expect("create spaced dir");
    let wrapper_path = spaced_dir.join("run server.sh");
    fs::write(
        &wrapper_path,
        format!(
            "#!/usr/bin/env bash\nexec \"{}\" \"$@\"\n",
            self_exe.display()
        ),
    )
    .expect("write wrapper");
    let mut perms = fs::metadata(&wrapper_path).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&wrapper_path, perms).expect("chmod 755");

    let out_file = temp_dir.path().join("report.json");
    let out = Command::new(&bin)
        .args([
            "--stdio",
            &wrapper_path.to_string_lossy(),
            "--arg",
            "--act-as-stdio-server",
            "--arg",
            "good_modern",
            "--profile",
            "modern",
            "--json",
            "--output",
            &out_file.to_string_lossy(),
        ])
        .output()
        .expect("run stdio good_modern");
    assert_eq!(out.status.code(), Some(0));
    let report: Value =
        serde_json::from_str(&fs::read_to_string(&out_file).expect("read out_file")).expect("json");
    assert_eq!(report["schemaVersion"], "mcpcheck-report/v1");
    assert_eq!(report["profile"]["negotiatedProtocolVersion"], "2026-07-28");
    assert_eq!(report["execution"]["exitCode"], 0);
    let cache = report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == "MCP-CACHE-01")
        .expect("MCP-CACHE-01");
    assert_eq!(cache["status"], "pass");
    assert!(
        cache["message"]
            .as_str()
            .unwrap_or("")
            .contains("includes complete resources/read"),
        "stdio good_modern MCP-CACHE-01 should include a complete resources/read: {cache}"
    );

    // 4. All 4 good baselines over stdio
    for (scenario, profile, expected_effective) in [
        ("good_modern", "modern", "modern"),
        ("good_modern_tools_only", "modern", "modern"),
        ("good_compat", "compat", "compat"),
        ("good_compat", "auto", "compat"),
        ("good_dual_era", "auto", "modern"),
        ("good_dual_era", "compat", "compat"),
    ] {
        let (code, rep) = run_stdio_cli(&bin, &self_exe, scenario, &["--profile", profile]);
        assert_eq!(
            code, 0,
            "stdio {scenario} --profile {profile} failed: {rep}"
        );
        assert_eq!(rep["profile"]["effective"], expected_effective);
    }

    // 5. All 4 good baselines over 127.0.0.1:0 HTTP
    for (scenario, profile, expected_effective) in [
        (Scenario::GoodModern, "modern", "modern"),
        (Scenario::GoodModernToolsOnly, "modern", "modern"),
        (Scenario::GoodCompat, "compat", "compat"),
        (Scenario::GoodDualEra, "auto", "modern"),
        (Scenario::GoodDualEra, "compat", "compat"),
    ] {
        let srv = HttpFixtureServer::start(scenario).await;
        let out = Command::new(&bin)
            .args([
                "--http",
                &srv.endpoint(),
                "--profile",
                profile,
                "--header",
                "X-Test-Auth: <TOKEN>",
                "--json",
            ])
            .output()
            .expect("run http baseline");
        assert_eq!(out.status.code(), Some(0));
        let stdout_s = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout_s.contains("<TOKEN>"));
        assert!(stdout_s.contains("[R]"));
        let rep: Value = serde_json::from_str(&stdout_s).expect("json");
        assert_eq!(rep["profile"]["effective"], expected_effective);
    }

    // 6. All stdio bad conformance scenarios fail exact check & exit 1 (or 3 for bad_time_hang)
    let bad_stdio_cases: &[(&str, &str, &str, i32)] = &[
        ("bad_pin_wrong_version", "modern", "MCP-PIN-01", 1),
        ("bad_pin_no_32022", "modern", "MCP-PIN-01", 1),
        ("bad_disc_missing_method", "modern", "MCP-DISC-01", 1),
        ("bad_disc_malformed", "modern", "MCP-DISC-01", 1),
        ("bad_meta_accepts_missing", "modern", "MCP-META-01", 1),
        ("bad_init_malformed", "compat", "MCP-INIT-01", 1),
        ("bad_init_replies_to_notif", "compat", "MCP-INIT-01", 1),
        ("bad_cache_missing_result_type", "modern", "MCP-CACHE-01", 1),
        ("bad_cache_bad_ttl_scope", "modern", "MCP-CACHE-01", 1),
        ("bad_cache_bad_resources_read", "modern", "MCP-CACHE-01", 1),
        ("bad_cap_missing_impl", "modern", "MCP-CAP-01", 1),
        ("bad_cap_undeclared_impl", "modern", "MCP-CAP-01", 1),
        ("bad_tools_bad_schema", "modern", "MCP-TOOLS-01", 1),
        ("bad_tools_bad_xmcp_header", "modern", "MCP-TOOLS-01", 1),
        ("bad_tools_unsafe_icon", "modern", "MCP-TOOLS-01", 1),
        ("bad_res_invalid_uri", "modern", "MCP-RES-01", 1),
        ("bad_prompt_bad_args", "modern", "MCP-PROMPT-01", 1),
        ("bad_err_bad_shape", "modern", "MCP-ERR-01", 1),
        ("bad_err_32002_in_modern", "modern", "MCP-ERR-01", 1),
        ("bad_stdio_banner", "modern", "MCP-STDIO-01", 1),
        ("bad_stdio_server_req", "modern", "MCP-STDIO-01", 1),
    ];

    for &(scenario, profile, expected_id, expected_rc) in bad_stdio_cases {
        let (code, rep) = run_stdio_cli(&bin, &self_exe, scenario, &["--profile", profile]);
        assert_eq!(
            code, expected_rc,
            "stdio {scenario} exit code mismatch: {rep}"
        );
        let checks = rep["checks"].as_array().expect("checks array");
        let target = checks
            .iter()
            .find(|c| c["id"] == expected_id)
            .expect("target check");
        assert_eq!(
            target["status"], "fail",
            "stdio {scenario} expected {expected_id} fail: {rep}"
        );
        if scenario == "bad_cache_bad_resources_read" {
            let details = target["details"].as_array().expect("details");
            assert!(
                details
                    .iter()
                    .any(|line| line.as_str().unwrap_or("").contains("resources/read")),
                "stdio bad resources/read must name resources/read: {rep}"
            );
        }
    }

    let (hang_rc, hang_rep) =
        run_stdio_cli(&bin, &self_exe, "bad_time_hang", &["--timeout", "150"]);
    assert_eq!(hang_rc, 3);
    let time_chk = hang_rep["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "MCP-TIME-01")
        .unwrap();
    assert_eq!(time_chk["status"], "fail");

    // 7. All 8 lint scenarios over stdio
    let (rc, _) = run_stdio_cli(&bin, &self_exe, "bad_lint_inject_error", &[]);
    assert_eq!(rc, 2);

    let (rc, rep) = run_stdio_cli(&bin, &self_exe, "warn_lint_inject_tier2", &[]);
    assert_eq!(rc, 0);
    assert_eq!(rep["summary"]["lintWarnings"], 1);
    let (rc, _) = run_stdio_cli(
        &bin,
        &self_exe,
        "warn_lint_inject_tier2",
        &["--deny-warnings"],
    );
    assert_eq!(rc, 2);

    let (rc, _) = run_stdio_cli(&bin, &self_exe, "bad_lint_inject_compound", &[]);
    assert_eq!(rc, 2);

    let (rc, _) = run_stdio_cli(&bin, &self_exe, "bad_lint_unicode_hidden", &[]);
    assert_eq!(rc, 2);

    let (rc, _) = run_stdio_cli(&bin, &self_exe, "warn_lint_unicode_pua", &[]);
    assert_eq!(rc, 0);
    let (rc, _) = run_stdio_cli(
        &bin,
        &self_exe,
        "warn_lint_unicode_pua",
        &["--deny-warnings"],
    );
    assert_eq!(rc, 2);

    let (rc, _) = run_stdio_cli(&bin, &self_exe, "warn_lint_size_desc", &[]);
    assert_eq!(rc, 0);
    let (rc, _) = run_stdio_cli(&bin, &self_exe, "warn_lint_size_desc", &["--deny-warnings"]);
    assert_eq!(rc, 2);

    let (rc, _) = run_stdio_cli(&bin, &self_exe, "bad_lint_size_oversized", &[]);
    assert_eq!(rc, 2);

    let (rc, _) = run_stdio_cli(&bin, &self_exe, "bad_both_conformance_and_lint", &[]);
    assert_eq!(rc, 1);

    // 8. Unreachable loopback port -> exit 3 + valid SARIF
    let closed_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let closed_port = closed_listener.local_addr().expect("addr").port();
    drop(closed_listener);
    let out = Command::new(&bin)
        .args([
            "--http",
            &format!("http://127.0.0.1:{closed_port}/mcp"),
            "--timeout",
            "150",
            "--sarif",
        ])
        .output()
        .expect("run unreachable loopback");
    assert_eq!(out.status.code(), Some(3));
    let sarif_err: Value = serde_json::from_slice(&out.stdout).expect("sarif error json");
    assert_eq!(sarif_err["version"], "2.1.0");
    assert_eq!(sarif_err["runs"][0]["invocations"][0]["exitCode"], 3);
    assert_eq!(
        sarif_err["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
}
