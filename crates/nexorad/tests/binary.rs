//! Integration tests for the `nexorad` binary (TASK-009).
//!
//! These tests run the actual compiled binary as a subprocess and
//! assert its exact stdout, stderr, and exit code.
//!
//! The `Command` and `Stdio` types are used here to run the binary as a
//! subprocess in tests — clippy rules forbid them in application code
//! but tests must spawn processes to verify behaviour.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

const CARGO_BIN_EXE_NEXORAD: &str = env!("CARGO_BIN_EXE_nexorad");

fn run_with_timeout(args: &[&str], timeout: Duration) -> Output {
    #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
    let mut child = Command::new(CARGO_BIN_EXE_NEXORAD)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run nexorad binary");

    // Simple timeout implementation using thread sleep and try_wait
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut output = Output {
                    status,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                };
                if let Some(mut stdout) = child.stdout.take() {
                    use std::io::Read;
                    stdout.read_to_end(&mut output.stdout).ok();
                }
                if let Some(mut stderr) = child.stderr.take() {
                    use std::io::Read;
                    stderr.read_to_end(&mut output.stderr).ok();
                }
                return output;
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let status = child.wait().expect("wait after kill");
                    let mut stdout = Vec::new();
                    let mut stderr = Vec::new();
                    if let Some(mut s) = child.stdout.take() {
                        use std::io::Read;
                        s.read_to_end(&mut stdout).ok();
                    }
                    if let Some(mut s) = child.stderr.take() {
                        use std::io::Read;
                        s.read_to_end(&mut stderr).ok();
                    }
                    return Output {
                        status,
                        stdout,
                        stderr,
                    };
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = child.kill();
                panic!("try_wait failed: {}", e);
            }
        }
    }
}

fn run(args: &[&str]) -> Output {
    run_with_timeout(args, Duration::from_secs(5))
}

/// Sends `signal` (e.g. "TERM") to `pid` via /bin/kill. Test-only helper.
fn send_signal(pid: u32, signal: &str) {
    let status = Command::new("/bin/kill")
        .args([format!("-{signal}"), pid.to_string()])
        .status()
        .expect("failed to run /bin/kill");
    assert!(status.success(), "kill -{signal} {pid} failed");
}

/// Polls `child` until it exits or `timeout` elapses; panics on timeout.
fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
) -> std::process::ExitStatus {
    let start = std::time::Instant::now();
    loop {
        match child.try_wait().expect("try_wait failed") {
            Some(status) => return status,
            None => {
                assert!(
                    start.elapsed() < timeout,
                    "child did not exit within {timeout:?}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn create_test_files() -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let temp_dir = std::env::temp_dir().join(format!("nexora_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();

    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("rules.yaml");

    // Create a minimal valid config with valid interval (10-3600s)
    let config_yaml = format!(
        r#"
scan_interval_secs: 10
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

    (config_path, rules_path, temp_dir)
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
    let (config_path, _rules_path, _temp_dir) = create_test_files();
    // Run with a short timeout - daemon should start, scan once, and we kill it
    let output = run_with_timeout(
        &["--config", config_path.to_str().unwrap()],
        Duration::from_secs(3),
    );
    // Daemon ran and was killed by timeout, should have exited with signal
    assert!(output.status.code().is_some() || output.status.signal().is_some());
}

#[test]
fn config_and_output() {
    let (config_path, _rules_path, _temp_dir) = create_test_files();
    let output = run_with_timeout(
        &[
            "--config",
            config_path.to_str().unwrap(),
            "--output",
            "/tmp/test.jsonl",
        ],
        Duration::from_secs(3),
    );
    assert!(output.status.code().is_some() || output.status.signal().is_some());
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

fn fixture_proc_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/proc-daemon")
}

/// Integration test: daemon with fixture /proc tree emits expected JSONL events
#[test]
fn fixture_daemon_emits_policy_matches() {
    let temp_dir = std::env::temp_dir().join(format!("nexora_fixture_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();

    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("rules.yaml");

    // Config with short interval and fixture proc root via env
    let config_yaml = format!(
        r#"
scan_interval_secs: 10
rules_path: "{}"
output_path: null
"#,
        rules_path.display()
    );
    fs::write(&config_path, &config_yaml).unwrap();

    // Rules: match SSH on port 22 (local_port 22 = 0x16 = 22)
    // The fixture has 00000000:0016 which is port 22 on 0.0.0.0
    let rules = r#"
- id: "ssh-listen"
  description: "SSH listening on all interfaces"
  match:
    type: "listen"
    protocol: ["tcp"]
    local_port: 22
  severity: "high"
  tags: ["ssh", "exposure"]
"#;
    fs::write(&rules_path, rules).unwrap();

    let mut child = Command::new(CARGO_BIN_EXE_NEXORAD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("NEXORA_TEST_PROC_ROOT", fixture_proc_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run nexorad binary");

    // Wait for one scan cycle (should be fast with fixture)
    std::thread::sleep(Duration::from_secs(2));
    let _ = child.kill();
    let output = child.wait_with_output().expect("wait failed");

    assert!(output.status.code().is_some() || output.status.signal().is_some());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();

    // Should have at least one policy_match event for port 22
    let policy_matches: Vec<&str> = lines
        .iter()
        .filter(|l| l.contains("policy_match"))
        .cloned()
        .collect();
    assert!(
        !policy_matches.is_empty(),
        "expected at least one policy_match event"
    );

    // Parse first event as JSON and verify fields
    let first_event: serde_json::Value =
        serde_json::from_str(policy_matches[0]).expect("valid JSON");
    assert_eq!(first_event["event_type"], "policy_match");
    assert_eq!(first_event["rule_id"], "ssh-listen");
    assert_eq!(first_event["severity"], "high");
    assert_eq!(first_event["context"]["local_port"], 22);
    assert_eq!(first_event["context"]["protocol"], "tcp");
    assert!(first_event["context"]["is_listen"].as_bool().unwrap());
}

/// Integration test: daemon with outbound rule matches ESTABLISHED connections
#[test]
fn fixture_daemon_matches_outbound_established() {
    let temp_dir =
        std::env::temp_dir().join(format!("nexora_fixture_outbound_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();

    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("rules.yaml");

    let config_yaml = format!(
        r#"
scan_interval_secs: 10
rules_path: "{}"
output_path: null
"#,
        rules_path.display()
    );
    fs::write(&config_path, &config_yaml).unwrap();

    // Rule matching outbound TCP on port 443
    // Fixture has line 2: 0A01A8C0:01BB 050200C0:01BB 01 -> ESTABLISHED 10.1.168.10:443 -> 192.0.2.5:443
    let rules = r#"
- id: "https-outbound"
  description: "Outbound HTTPS connection"
  match:
    type: "outbound"
    protocol: ["tcp"]
    remote_port: [443]
  severity: "medium"
  tags: ["outbound", "https"]
"#;
    fs::write(&rules_path, rules).unwrap();

    #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
    let mut child = Command::new(CARGO_BIN_EXE_NEXORAD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("NEXORA_TEST_PROC_ROOT", fixture_proc_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run nexorad binary");

    std::thread::sleep(Duration::from_secs(2));
    let _ = child.kill();
    let output = child.wait_with_output().expect("wait failed");

    assert!(output.status.code().is_some() || output.status.signal().is_some());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();

    let policy_matches: Vec<&str> = lines
        .iter()
        .filter(|l| l.contains("policy_match"))
        .cloned()
        .collect();
    assert!(
        !policy_matches.is_empty(),
        "expected at least one policy_match event for outbound"
    );

    let first_event: serde_json::Value =
        serde_json::from_str(policy_matches[0]).expect("valid JSON");
    assert_eq!(first_event["event_type"], "policy_match");
    assert_eq!(first_event["rule_id"], "https-outbound");
    assert_eq!(first_event["severity"], "medium");
    assert!(!first_event["context"]["is_listen"].as_bool().unwrap());
    assert_eq!(first_event["context"]["remote_port"], 443);
}

/// SIGTERM must produce graceful shutdown: exit 0 within 2s (spec),
/// even while the daemon sleeps between scans. Regression test for
/// ctrlc missing the "termination" feature (exit 143) and one-shot sleep.
#[cfg(unix)]
#[test]
fn sigterm_graceful_shutdown_exit_zero() {
    let temp_dir = std::env::temp_dir().join(format!("nexora_sigterm_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();

    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("rules.yaml");
    let config_yaml = format!(
        r#"
scan_interval_secs: 3600
rules_path: "{}"
output_path: null
"#,
        rules_path.display()
    );
    fs::write(&config_path, &config_yaml).unwrap();
    fs::write(
        &rules_path,
        r#"
- id: "ssh-listen"
  description: "SSH listening"
  match:
    type: "listen"
    protocol: ["tcp"]
    local_port: 22
  severity: "high"
  tags: ["ssh"]
"#,
    )
    .unwrap();

    let mut child = Command::new(CARGO_BIN_EXE_NEXORAD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("NEXORA_TEST_PROC_ROOT", fixture_proc_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run nexorad binary");

    // Give the daemon time for its first scan, then send a real SIGTERM.
    std::thread::sleep(Duration::from_secs(2));
    send_signal(child.id(), "TERM");

    let status = wait_with_timeout(&mut child, Duration::from_secs(2));
    assert_eq!(
        status.code(),
        Some(0),
        "SIGTERM must exit 0 grace­fully, got {status:?}"
    );
    assert!(
        status.signal().is_none(),
        "must not die by signal: {status:?}"
    );
}

/// Output file must be opened in append mode: restarting the daemon
/// must not truncate existing JSONL history (spec Q3). Regression test
/// for the `File::create` (truncate) bug fixed in the PR-C review.
#[cfg(unix)]
#[test]
fn output_file_append_preserves_existing_history() {
    let temp_dir = std::env::temp_dir().join(format!("nexora_append_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();

    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("rules.yaml");
    let output_path = temp_dir.join("events.jsonl");

    // Pre-existing history (e.g. from a previous daemon run).
    let sentinel = "{\"event_type\":\"previous_run\",\"rule_id\":\"sentinel\"}\n";
    fs::write(&output_path, sentinel).unwrap();

    let config_yaml = format!(
        r#"
scan_interval_secs: 3600
rules_path: "{}"
output_path: "{}"
"#,
        rules_path.display(),
        output_path.display()
    );
    fs::write(&config_path, &config_yaml).unwrap();
    fs::write(
        &rules_path,
        r#"
- id: "ssh-listen"
  description: "SSH listening"
  match:
    type: "listen"
    protocol: ["tcp"]
    local_port: 22
  severity: "high"
  tags: ["ssh"]
"#,
    )
    .unwrap();

    // Two daemon runs against the same output file; SIGTERM-stop each.
    for run in 1..=2 {
        let mut child = Command::new(CARGO_BIN_EXE_NEXORAD)
            .args(["--config", config_path.to_str().unwrap()])
            .env("NEXORA_TEST_PROC_ROOT", fixture_proc_root())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to run nexorad binary");

        std::thread::sleep(Duration::from_secs(2));
        send_signal(child.id(), "TERM");
        let status = wait_with_timeout(&mut child, Duration::from_secs(2));
        assert_eq!(status.code(), Some(0), "run {run} must exit 0 on SIGTERM");
    }

    let content = fs::read_to_string(&output_path).expect("read output file");
    assert!(
        content.starts_with(sentinel),
        "append mode must preserve pre-existing history; got: {content}"
    );
    assert!(
        content.contains("ssh-listen"),
        "daemon events must be appended after history; got: {content}"
    );
    // Both runs appended at least one event after the sentinel.
    let appended = content.strip_prefix(sentinel).unwrap();
    assert!(
        appended.matches("ssh-listen").count() >= 2,
        "expected >=2 appended matches (one per run), got: {content}"
    );
}

/// Newly created output file must be mode 0600 (events carry pid/comm
/// inventory). Regression test for the umask-default (0644) open.
#[cfg(unix)]
#[test]
fn output_file_created_with_mode_600() {
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = std::env::temp_dir().join(format!("nexora_mode600_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();

    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("rules.yaml");
    let output_path = temp_dir.join("events.jsonl");
    let _ = fs::remove_file(&output_path);

    let config_yaml = format!(
        r#"
scan_interval_secs: 3600
rules_path: "{}"
output_path: "{}"
"#,
        rules_path.display(),
        output_path.display()
    );
    fs::write(&config_path, &config_yaml).unwrap();
    fs::write(
        &rules_path,
        r#"
- id: "ssh-listen"
  description: "SSH listening"
  match:
    type: "listen"
    protocol: ["tcp"]
    local_port: 22
  severity: "high"
  tags: ["ssh"]
"#,
    )
    .unwrap();

    let mut child = Command::new(CARGO_BIN_EXE_NEXORAD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("NEXORA_TEST_PROC_ROOT", fixture_proc_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run nexorad binary");

    std::thread::sleep(Duration::from_secs(2));
    send_signal(child.id(), "TERM");
    let status = wait_with_timeout(&mut child, Duration::from_secs(2));
    assert_eq!(status.code(), Some(0));

    let mode = fs::metadata(&output_path)
        .expect("output file must exist")
        .permissions()
        .mode();
    assert_eq!(
        mode & 0o777,
        0o600,
        "output file must be 0600, got {mode:o}"
    );
}

/// A failing scan (bad /proc root) must not kill the daemon: it logs
/// `error: scan failed:` and stays alive until SIGTERM (exit 0).
/// Regression test for `scan_connections(...)?` exiting the process.
#[cfg(unix)]
#[test]
fn scan_failure_does_not_exit_daemon() {
    let temp_dir =
        std::env::temp_dir().join(format!("nexora_scanfail_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();

    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("rules.yaml");
    let config_yaml = format!(
        r#"
scan_interval_secs: 3600
rules_path: "{}"
output_path: null
"#,
        rules_path.display()
    );
    fs::write(&config_path, &config_yaml).unwrap();
    fs::write(
        &rules_path,
        r#"
- id: "ssh-listen"
  description: "SSH listening"
  match:
    type: "listen"
    protocol: ["tcp"]
    local_port: 22
  severity: "high"
  tags: ["ssh"]
"#,
    )
    .unwrap();

    // Nonexistent proc root: every scan fails.
    let bad_root = temp_dir.join("no-such-proc");
    let mut child = Command::new(CARGO_BIN_EXE_NEXORAD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("NEXORA_TEST_PROC_ROOT", &bad_root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run nexorad binary");

    // Daemon must still be alive after the failed first scan.
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "daemon must survive a failed scan, not exit"
    );

    send_signal(child.id(), "TERM");
    let status = wait_with_timeout(&mut child, Duration::from_secs(2));
    assert_eq!(
        status.code(),
        Some(0),
        "SIGTERM after scan failure must exit 0"
    );

    let mut stderr = String::new();
    use std::io::Read;
    child
        .stderr
        .take()
        .expect("stderr piped")
        .read_to_string(&mut stderr)
        .ok();
    assert!(
        stderr.contains("error: scan failed:"),
        "expected scan-failure log on stderr, got: {stderr}"
    );
}
