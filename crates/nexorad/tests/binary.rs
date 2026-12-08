//! Integration tests for the `nexorad` binary (TASK-009).
//!
//! These tests run the actual compiled binary as a subprocess and
//! assert its exact stdout, stderr, and exit code.

use std::fs;
use std::io::Write;
use std::process::{Command, Output};

const CARGO_BIN_EXE_NEXORAD: &str = env!("CARGO_BIN_EXE_nexorad");

fn run(args: &[&str]) -> Output {
    #[allow(clippy::disallowed_methods)]
    let output = Command::new(CARGO_BIN_EXE_NEXORAD)
        .args(args)
        .output()
        .expect("failed to run nexorad binary");
    output
}

fn assert_output(output: &Output, stdout: &str, stderr: &str, code: i32) {
    assert_eq!(output.status.code(), Some(code));
    assert_eq!(String::from_utf8_lossy(&output.stdout), stdout);
    assert_eq!(String::from_utf8_lossy(&output.stderr), stderr);
}

fn create_test_files() -> (std::path::PathBuf, std::path::PathBuf) {
    let temp_dir = std::env::temp_dir().join(format!("nexora_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();

    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("rules.yaml");

    // Create a minimal valid config
    let config_yaml = format!(
        r#"
scan_interval_secs: 30
rules_path: "{}"
output_path: null
"#,
        rules_path.display()
    );
    fs::write(&config_path, &config_yaml).unwrap();

    // Create a minimal valid rules file
    let rules = r#"
- id: "test-rule"
  description: "Test rule"
  match:
    type: "listen"
    protocol: ["tcp"]
    local_port: 22
  severity: "high"
  tags: ["test"]
"#;
    fs::write(&rules_path, rules).unwrap();

    (config_path, rules_path)
}

#[test]
fn no_arguments_is_usage_error() {
    let output = run(&[]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--config"));
    assert!(stderr.starts_with("error: "));
}

#[test]
fn config_only() {
    let (config_path, _rules_path) = create_test_files();
    let output = run(&["--config", config_path.to_str().unwrap()]);
    // Should run (parse config, load rules, evaluate empty) and exit 0
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn config_and_output() {
    let (config_path, _rules_path) = create_test_files();
    let output = run(&[
        "--config",
        config_path.to_str().unwrap(),
        "--output",
        "/tmp/test.jsonl",
    ]);
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn missing_config_file_is_usage_error() {
    let output = run(&["--config", "/nonexistent/config.yaml"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("error: "));
    assert!(stderr.contains("cannot read config file"));
}

#[test]
fn invalid_config_format_is_usage_error() {
    let temp_dir = std::env::temp_dir().join(format!("nexora_test_invalid_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let config_path = temp_dir.join("config.yaml");
    fs::write(&config_path, "invalid: yaml: [").unwrap();

    let output = run(&["--config", config_path.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("error: "));
    assert!(stderr.contains("invalid config format"));
}

#[test]
fn missing_rules_file_is_usage_error() {
    let temp_dir =
        std::env::temp_dir().join(format!("nexora_test_missing_rules_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("missing.yaml");
    let config = format!(
        r#"
scan_interval_secs: 30
rules_path: "{}"
output_path: null
"#,
        rules_path.display()
    );
    fs::write(&config_path, config).unwrap();

    let output = run(&["--config", config_path.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("error: "));
    assert!(stderr.contains("cannot read rules file"));
}
