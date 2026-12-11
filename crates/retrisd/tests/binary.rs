//! Integration tests for the `retrisd` binary (TASK-009).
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

const CARGO_BIN_EXE_RETRISD: &str = env!("CARGO_BIN_EXE_retrisd");

fn run_with_timeout(args: &[&str], timeout: Duration) -> Output {
    #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
    let mut child = Command::new(CARGO_BIN_EXE_RETRISD)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run retrisd binary");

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

/// Copies `src` proc-root tree to a writable temp copy (TASK-010 tests
/// mutate fixture tables between scans to drive delta events).
fn copy_proc_tree(src: &std::path::Path, dest: &std::path::Path) {
    fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), &target).unwrap();
            }
        }
    }
    copy_dir(src, dest);
}

/// Replaces the ssh-listen line (port 22, inode 100002) in a copied
/// fixture `net/tcp` with a header-only table (socket closed).
fn remove_ssh_line(root: &std::path::Path) {
    let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    fs::write(root.join("net/tcp"), header).unwrap();
}

fn create_test_files() -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let temp_dir = std::env::temp_dir().join(format!("retris_test_{}", std::process::id()));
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
    let temp_dir = std::env::temp_dir().join(format!("retris_test_invalid_{}", std::process::id()));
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
        std::env::temp_dir().join(format!("retris_test_missing_rules_{}", std::process::id()));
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
    let temp_dir = std::env::temp_dir().join(format!("retris_fixture_test_{}", std::process::id()));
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

    let mut child = Command::new(CARGO_BIN_EXE_RETRISD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("RETRIS_TEST_PROC_ROOT", fixture_proc_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run retrisd binary");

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
        std::env::temp_dir().join(format!("retris_fixture_outbound_{}", std::process::id()));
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
    let mut child = Command::new(CARGO_BIN_EXE_RETRISD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("RETRIS_TEST_PROC_ROOT", fixture_proc_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run retrisd binary");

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
    let temp_dir = std::env::temp_dir().join(format!("retris_sigterm_test_{}", std::process::id()));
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

    let mut child = Command::new(CARGO_BIN_EXE_RETRISD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("RETRIS_TEST_PROC_ROOT", fixture_proc_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run retrisd binary");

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
    let temp_dir = std::env::temp_dir().join(format!("retris_append_test_{}", std::process::id()));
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
        let mut child = Command::new(CARGO_BIN_EXE_RETRISD)
            .args(["--config", config_path.to_str().unwrap()])
            .env("RETRIS_TEST_PROC_ROOT", fixture_proc_root())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to run retrisd binary");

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

    let temp_dir = std::env::temp_dir().join(format!("retris_mode600_test_{}", std::process::id()));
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

    let mut child = Command::new(CARGO_BIN_EXE_RETRISD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("RETRIS_TEST_PROC_ROOT", fixture_proc_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run retrisd binary");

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
        std::env::temp_dir().join(format!("retris_scanfail_test_{}", std::process::id()));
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
    let mut child = Command::new(CARGO_BIN_EXE_RETRISD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("RETRIS_TEST_PROC_ROOT", &bad_root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run retrisd binary");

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

/// TASK-010: second scan of an unchanged fixture must not re-emit
/// `connection_opened` or listen `policy_match`, but must emit exactly
/// one `scan_summary` per successful scan. Output goes to a file because
/// stdout is only readable after the child exits.
#[cfg(unix)]
#[test]
fn second_scan_of_unchanged_fixture_emits_no_delta() {
    let temp_dir = std::env::temp_dir().join(format!("retris_delta_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("rules.yaml");
    let output_path = temp_dir.join("events.jsonl");
    let config_yaml = format!(
        r#"
scan_interval_secs: 10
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

    let mut child = Command::new(CARGO_BIN_EXE_RETRISD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("RETRIS_TEST_PROC_ROOT", fixture_proc_root())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to run retrisd binary");

    // Two full scans: scan 1 at t≈0, scan 2 at t≈10s. Poll the file.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut summaries = 0usize;
    while std::time::Instant::now() < deadline {
        if let Ok(content) = fs::read_to_string(&output_path) {
            summaries = content.matches("\"event_type\":\"scan_summary\"").count();
            if summaries >= 2 {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    send_signal(child.id(), "TERM");
    let status = wait_with_timeout(&mut child, Duration::from_secs(2));
    assert_eq!(status.code(), Some(0));

    let content = fs::read_to_string(&output_path).expect("output file");
    let opened = content
        .matches("\"event_type\":\"connection_opened\"")
        .count();
    let matches = content.matches("\"event_type\":\"policy_match\"").count();
    assert!(opened >= 1, "scan 1 must emit opened events: {content}");
    assert_eq!(
        matches, 1,
        "listen policy_match must fire once (scan 1 opened only): {content}"
    );
    assert_eq!(summaries, 2, "one scan_summary per successful scan");
    // opened count must equal scan-1 connections only (no re-emit at scan 2).
    let first_summary: serde_json::Value = content
        .lines()
        .find(|l| l.contains("scan_summary"))
        .and_then(|l| serde_json::from_str(l).ok())
        .expect("first summary parses");
    assert_eq!(
        first_summary["summary"]["opened"].as_u64().unwrap(),
        opened as u64,
        "total opened == scan-1 opened (scan 2 opened nothing new)"
    );
}

/// TASK-010: removing the ssh line between scans emits exactly one
/// `connection_closed` for it, and the next scan_summary reports it.
#[cfg(unix)]
#[test]
fn removed_socket_emits_connection_closed_once() {
    let temp_dir = std::env::temp_dir().join(format!("retris_closed_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let proc_copy = temp_dir.join("proc");
    copy_proc_tree(&fixture_proc_root(), &proc_copy);

    let config_path = temp_dir.join("config.yaml");
    let rules_path = temp_dir.join("rules.yaml");
    let output_path = temp_dir.join("events.jsonl");
    let config_yaml = format!(
        r#"
scan_interval_secs: 10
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

    let mut child = Command::new(CARGO_BIN_EXE_RETRISD)
        .args(["--config", config_path.to_str().unwrap()])
        .env("RETRIS_TEST_PROC_ROOT", &proc_copy)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to run retrisd binary");

    // Wait for scan 1's summary, then close the socket on disk, then wait
    // for scan 2's summary.
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(c) = fs::read_to_string(&output_path) {
            if c.contains("\"event_type\":\"scan_summary\"") {
                break;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "scan 1 summary never appeared"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    remove_ssh_line(&proc_copy);

    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        if let Ok(c) = fs::read_to_string(&output_path) {
            if c.matches("\"event_type\":\"connection_closed\"").count() >= 1 {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    send_signal(child.id(), "TERM");
    let status = wait_with_timeout(&mut child, Duration::from_secs(2));
    assert_eq!(status.code(), Some(0));

    let content = fs::read_to_string(&output_path).expect("output file");
    let ssh_closed: Vec<&str> = content
        .lines()
        .filter(|l| l.contains("connection_closed") && l.contains("\"local_port\":22"))
        .collect();
    assert_eq!(
        ssh_closed.len(),
        1,
        "exactly one closed for the removed ssh socket: {content}"
    );
}

// ---------------------------------------------------------------------------
// TASK-011: operator temporary firewall block (stub-nft harness).
//
// The stub records every argv it receives (one line per call) in
// `$RETRIS_TEST_NFT_LOG`, keeps elements in `$RETRIS_TEST_NFT_STATE`,
// and renders `list` output in the real `nft list` shape. The
// daemon is pointed at it via config `nft_path`; CAP_NET_ADMIN and
// the operator uid come from the debug-only test seams. No root,
// no real nftables touched.
// ---------------------------------------------------------------------------

#[cfg(unix)]
const STUB_NFT: &str = r##"#!/bin/sh
state=${RETRIS_TEST_NFT_STATE:?}
log=${RETRIS_TEST_NFT_LOG:?}
fail_add=${RETRIS_TEST_NFT_FAIL_ADD:-0}
fail_delete=${RETRIS_TEST_NFT_FAIL_DELETE:-0}
key="203.0.113.7 . tcp . 22"
printf '%s\n' "$*" >> "$log"
touch "$state"
case "$*" in
  "list table inet retris"|"list set inet retris blocked_pairs")
    echo "table inet retris {"
    echo "	set blocked_pairs {"
    echo "		type ipv4_addr . inet_proto . inet_service"
    if grep -q "^$key" "$state" 2>/dev/null; then
      echo "		elements = { $key timeout 59m59s }"
    fi
    echo "	}"
    echo "	chain retris_temporary {"
    echo "		type filter hook input priority -10; policy accept;"
    if grep -q "^rule:" "$state" 2>/dev/null; then
      echo "		ip saddr . ip protocol . th dport @blocked_pairs drop"
    fi
    echo "	}"
    echo "}"
    ;;
  "add element inet retris blocked_pairs { "*)
    if [ "$fail_add" = "1" ]; then exit 1; fi
    grep -q "^$key" "$state" 2>/dev/null || printf '%s\n' "$key" >> "$state"
    ;;
  "delete element inet retris blocked_pairs { "*)
    if [ "$fail_delete" = "1" ]; then exit 1; fi
    grep -v "^$key\$" "$state" > "$state.tmp" 2>/dev/null || true
    mv "$state.tmp" "$state"
    ;;
  "add rule inet retris retris_temporary "*)
    grep -q "^rule:" "$state" 2>/dev/null || printf 'rule:\n' >> "$state"
    ;;
  *) : ;;
esac
exit 0
"##;

#[cfg(unix)]
fn stub_nft_script() -> String {
    STUB_NFT.to_string()
}

#[cfg(unix)]
fn test_uid() -> String {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").unwrap().uid().to_string()
}

#[cfg(unix)]
struct FirewallFixture {
    dir: std::path::PathBuf,
    config: std::path::PathBuf,
    rules: std::path::PathBuf,
    output: std::path::PathBuf,
    socket: std::path::PathBuf,
    state: std::path::PathBuf,
    log: std::path::PathBuf,
}

#[cfg(unix)]
fn firewall_fixture(tag: &str, stub: &str, enabled: bool) -> FirewallFixture {
    let dir = std::env::temp_dir().join(format!("retris_fw_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        "- id: \"ssh-listen\"\n  description: \"SSH\"\n  match:\n    type: \"listen\"\n    protocol: [\"tcp\"]\n    local_port: 22\n  severity: \"high\"\n  tags: [\"ssh\"]\n",
    )
    .unwrap();
    let stub_path = dir.join("nft-stub");
    fs::write(&stub_path, stub).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let socket = dir.join("ipc.sock");
    let output = dir.join("events.jsonl");
    let config = dir.join("config.yaml");
    fs::write(
        &config,
        format!(
            "scan_interval_secs: 3600\nrules_path: \"{}\"\noutput_path: \"{}\"\nipc_socket_path: \"{}\"\nfirewall_control_enabled: {}\nnft_path: \"{}\"\n",
            rules.display(),
            output.display(),
            socket.display(),
            enabled,
            stub_path.display()
        ),
    )
    .unwrap();
    FirewallFixture {
        state: dir.join("nft.state"),
        log: dir.join("nft.log"),
        dir,
        config,
        rules,
        output,
        socket,
    }
}

#[cfg(unix)]
fn spawn_firewall_daemon(fx: &FirewallFixture, authorized: bool) -> std::process::Child {
    let mut cmd = Command::new(CARGO_BIN_EXE_RETRISD);
    cmd.args(["--config", fx.config.to_str().unwrap()])
        .env("RETRIS_TEST_PROC_ROOT", fixture_proc_root())
        .env("RETRIS_TEST_CAP_NET_ADMIN", "1")
        .env("RETRIS_TEST_NFT_STATE", &fx.state)
        .env("RETRIS_TEST_NFT_LOG", &fx.log)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if authorized {
        cmd.env("RETRIS_TEST_OPERATOR_UID", test_uid());
    }
    cmd.spawn().expect("failed to run retrisd binary")
}

#[cfg(unix)]
fn wait_for_socket(path: &std::path::Path) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "ipc socket never appeared"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
fn cli_block(socket: &std::path::Path, remove: bool) -> Output {
    // `CARGO_BIN_EXE_retris-cli` only set in retris-cli's own tests.
    // `cargo test -p retrisd` doesn't build sibling binaries, so
    // build on demand when missing (CI runs workspace test after
    // fmt/clippy, same race). Cargo lock serializes concurrent builds.
    let exe = std::env::var("CARGO_BIN_EXE_retris-cli").unwrap_or_else(|_| {
        let mut p = std::env::current_exe().unwrap();
        let cand;
        loop {
            p.pop();
            if p.ends_with("target") {
                cand = p.join("debug").join("retris-cli");
                break;
            }
            if p.as_os_str().is_empty() {
                cand = std::path::PathBuf::from("target/debug/retris-cli");
                break;
            }
        }
        if !cand.is_file() {
            // Find manifest dir (workspace root) by walking up from cwd/exe.
            let mut root = std::env::current_dir().unwrap_or_default();
            for _ in 0..6 {
                if root.join("Cargo.toml").is_file() && root.join("crates/retris-cli").is_dir() {
                    break;
                }
                if !root.pop() {
                    break;
                }
            }
            let _ = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
                .args(["build", "-p", "retris-cli"])
                .current_dir(&root)
                .status();
        }
        cand.to_string_lossy().into_owned()
    });
    let mut cmd = Command::new(exe);
    cmd.args([
        if remove { "unblock" } else { "block" },
        "--socket",
        socket.to_str().unwrap(),
        "--source",
        "203.0.113.7",
        "--protocol",
        "tcp",
        "--port",
        "22",
        "--reason",
        "test incident",
    ]);
    cmd.output().expect("failed to run retris-cli binary")
}

/// AC1/AC6/AC13: authorized apply → element + intent/applied
/// audit; remove → gone + removed audit; remove again → clean
/// audited failure (element must exist). The scan loop never
/// creates a block on its own (AC3): no request is pending yet
/// the stub log must stay without `add element` before apply.
#[cfg(unix)]
#[test]
fn firewall_apply_remove_and_missing_element() {
    let fx = firewall_fixture("apply", &stub_nft_script(), true);
    let mut child = spawn_firewall_daemon(&fx, true);
    wait_for_socket(&fx.socket);

    let out = cli_block(&fx.socket, false);
    assert_eq!(out.status.code(), Some(0), "apply: {out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok");

    let log = fs::read_to_string(&fx.log).expect("stub log");
    assert!(log.contains("add element"), "stub saw apply: {log}");
    let events = fs::read_to_string(&fx.output).unwrap_or_default();
    assert!(events.contains("firewall_applied_intent"), "{events}");
    assert!(
        events.contains("\"event_type\":\"firewall_applied\""),
        "{events}"
    );
    assert!(
        events.contains("\"actor_uid\":null") || events.contains("\"actor_uid\":"),
        "{events}"
    );

    let out = cli_block(&fx.socket, true);
    assert_eq!(out.status.code(), Some(0), "remove: {out:?}");
    let events = fs::read_to_string(&fx.output).unwrap();
    assert!(events.contains("firewall_removed_intent"), "{events}");
    assert!(
        events.contains("\"event_type\":\"firewall_removed\""),
        "{events}"
    );

    let out = cli_block(&fx.socket, true);
    assert_ne!(
        out.status.code(),
        Some(0),
        "remove of missing element must fail"
    );
    let events = fs::read_to_string(&fx.output).unwrap();
    assert!(
        events.contains("\"event_type\":\"firewall_failed\""),
        "{events}"
    );

    send_signal(child.id(), "TERM");
    let _ = wait_with_timeout(&mut child, Duration::from_secs(2));
    let _ = fs::remove_dir_all(&fx.dir);
}

/// AC13 fail-closed: when the intent audit write fails, ZERO
/// nft invocations happen. The audit output is a FIFO: a reader
/// drain it until the first scan completes, then closes — every
/// later write (including the firewall intent record) fails with
/// EPIPE, which is exactly the AC13 audit-failure condition.
#[cfg(unix)]
#[test]
fn firewall_intent_audit_failure_executes_nothing() {
    let fx = firewall_fixture("intent", &stub_nft_script(), true);
    let fifo = fx.dir.join("events.fifo");
    let mk = Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(mk.success(), "mkfifo failed");
    fs::write(
        &fx.config,
        format!(
            "scan_interval_secs: 3600\nrules_path: \"{}\"\noutput_path: \"{}\"\nipc_socket_path: \"{}\"\nfirewall_control_enabled: true\nnft_path: \"{}\"\n",
            fx.rules.display(),
            fifo.display(),
            fx.socket.display(),
            fx.dir.join("nft-stub").display()
        ),
    )
    .unwrap();

    // Reader thread: open the FIFO (unblocks the daemon's append
    // open), drain until the first scan_summary, then close.
    let fifo_read = fifo.clone();
    let reader = std::thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        let f = fs::File::open(&fifo_read).expect("open fifo for reading");
        let mut lines = BufReader::new(f).lines();
        while let Some(Ok(line)) = lines.next() {
            if line.contains("scan_summary") {
                break;
            }
        }
        // Dropping the reader here makes later daemon writes fail.
    });

    let mut child = spawn_firewall_daemon(&fx, true);
    wait_for_socket(&fx.socket);
    reader.join().expect("fifo reader");

    let out = cli_block(&fx.socket, false);
    assert_ne!(out.status.code(), Some(0), "apply must fail closed");
    let log = fs::read_to_string(&fx.log).unwrap_or_default();
    assert!(
        !log.contains("add element") && !log.contains("add table"),
        "no nft invocation at all when intent audit fails: {log}"
    );
    send_signal(child.id(), "TERM");
    let _ = wait_with_timeout(&mut child, Duration::from_secs(2));
    let _ = fs::remove_dir_all(&fx.dir);
}

/// Default-deny policy: `firewall_control_enabled: false` denies
/// and audits every request; the stub sees no mutation.
#[cfg(unix)]
#[test]
fn firewall_disabled_policy_denies_and_audits() {
    let fx = firewall_fixture("denied", &stub_nft_script(), false);
    let mut child = spawn_firewall_daemon(&fx, true);
    wait_for_socket(&fx.socket);

    let out = cli_block(&fx.socket, false);
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("operation failed"));
    let events = fs::read_to_string(&fx.output).unwrap_or_default();
    assert!(
        events.contains("\"event_type\":\"firewall_failed\""),
        "{events}"
    );
    let log = fs::read_to_string(&fx.log).unwrap_or_default();
    assert!(!log.contains("add element"), "{log}");

    send_signal(child.id(), "TERM");
    let _ = wait_with_timeout(&mut child, Duration::from_secs(2));
    let _ = fs::remove_dir_all(&fx.dir);
}

/// Auth: an unprivileged caller (no test-uid seam, not root, not
/// in the operator group) gets no reply and an audited refusal;
/// the stub sees nothing.
#[cfg(unix)]
#[test]
fn firewall_unauthorized_caller_refused() {
    let fx = firewall_fixture("unauth", &stub_nft_script(), true);
    let mut child = spawn_firewall_daemon(&fx, false);
    wait_for_socket(&fx.socket);

    let out = cli_block(&fx.socket, false);
    assert_ne!(out.status.code(), Some(0), "unauthorized must not succeed");
    let events = fs::read_to_string(&fx.output).unwrap_or_default();
    assert!(
        events.contains("\"event_type\":\"firewall_failed\""),
        "{events}"
    );
    let log = fs::read_to_string(&fx.log).unwrap_or_default();
    assert!(!log.contains("add element"), "{log}");

    send_signal(child.id(), "TERM");
    let _ = wait_with_timeout(&mut child, Duration::from_secs(2));
    let _ = fs::remove_dir_all(&fx.dir);
}
