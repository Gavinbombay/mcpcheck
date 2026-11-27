//! Offline YAML 1.2 + `bash -n` validation of `.github/workflows/ci.yml` and `scripts/check-local.sh`.

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use saphyr::{LoadableYamlNode, Yaml};

#[test]
fn ci_workflow_yaml_and_bash_syntax_valid() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workflow_path = manifest_dir.join(".github/workflows/ci.yml");
    let raw = fs::read_to_string(&workflow_path).expect("read .github/workflows/ci.yml");

    assert!(!raw.contains('\t'), "YAML must not contain tab indentation");

    let docs = Yaml::load_from_str(&raw).expect("parse ci.yml as strict YAML 1.2");
    assert_eq!(
        docs.len(),
        1,
        "ci.yml must contain exactly one YAML document"
    );
    let doc = &docs[0];

    assert_eq!(doc["name"].as_str(), Some("mcpcheck-ci"));
    assert!(
        !doc["on"]["push"].is_badvalue(),
        "ci.yml must define on.push"
    );
    assert!(
        !doc["on"]["pull_request"].is_badvalue(),
        "ci.yml must define on.pull_request"
    );
    assert_eq!(
        doc["permissions"]["contents"].as_str(),
        Some("read"),
        "permissions.contents must be read"
    );

    let os_list = doc["jobs"]["check"]["strategy"]["matrix"]["os"]
        .as_vec()
        .expect("matrix.os must be a sequence");
    let os_names: Vec<&str> = os_list.iter().filter_map(|v| v.as_str()).collect();
    assert!(
        os_names.contains(&"ubuntu-latest"),
        "matrix must include ubuntu-latest"
    );
    assert!(
        os_names.contains(&"macos-latest"),
        "matrix must include macos-latest"
    );

    let steps = doc["jobs"]["check"]["steps"]
        .as_vec()
        .expect("jobs.check.steps must be a sequence");

    let mut run_scripts = Vec::new();
    for step in steps {
        if let Some(mapping) = step.as_mapping() {
            for (map_k, map_v) in mapping {
                if map_k.as_str() == Some("run")
                    && let Some(script) = map_v.as_str()
                {
                    run_scripts.push(script.to_owned());
                }
            }
        }
    }

    assert!(
        run_scripts
            .iter()
            .any(|s| s.contains("cargo fmt --all -- --check")),
        "missing cargo fmt check step"
    );
    assert!(
        run_scripts.iter().any(|s| s.contains("cargo clippy")),
        "missing cargo clippy step"
    );
    assert!(
        run_scripts.iter().any(|s| s.contains("cargo test")),
        "missing cargo test step"
    );
    assert!(
        run_scripts
            .iter()
            .any(|s| s.contains("cargo install --path .")),
        "missing cargo install step"
    );
    assert!(
        run_scripts
            .iter()
            .any(|s| s.contains("-eq 64") && s.contains("-eq 3")),
        "missing exit code 64 and 3 smoke checks"
    );

    for (idx, script) in run_scripts.iter().enumerate() {
        check_bash_syntax(&format!("ci.yml step #{idx}"), script);
    }

    let local_script = manifest_dir.join("scripts/check-local.sh");
    let local_raw = fs::read_to_string(&local_script).expect("read scripts/check-local.sh");
    check_bash_syntax("scripts/check-local.sh", &local_raw);
}

fn check_bash_syntax(label: &str, script: &str) {
    let mut child = Command::new("bash")
        .arg("-n")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bash -n");

    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("write script to bash -n");
    let output = child.wait_with_output().expect("wait bash -n");
    assert!(
        output.status.success(),
        "bash -n failed for {label}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
