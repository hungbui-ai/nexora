//! Integration tests for the TASK-013 SSH journal poll loop.
//!
//! The daemon binary is not spawned for the poll behaviour: the poll
//! loop is a library module, so these tests drive it in-process against
//! a fake `journalctl` stub script. The stub records every argv it sees
//! and replays synthetic JSON records, so argv shape, seed behaviour,
//! failure handling, cursor semantics, and budget truncation are all
//! asserted without touching a real journal. Two daemon-level tests at
//! the end cover the wiring and the AC3 invariant.
//!
//! No test reads a real journal or a real log file: every record comes
//! from `retris_core::ssh_journal_fixtures`.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use retris_core::ssh_journal_fixtures::{journal_json_line, FixtureClass, FIXTURES, SEQNUM_ID};
use retrisd::cursor_store::CursorLoad;
use retrisd::ssh_journal::{
    AuditSink, PollOutcome, SshJournalConfig, SshJournalMonitor, DEFAULT_MAX_AUTH_EVENTS_PER_POLL,
};
use retrisd::ssh_journal_events::ResultClass;
use retrisd::ssh_journal_parser::classify_message;

const CARGO_BIN_EXE_RETRISD: &str = env!("CARGO_BIN_EXE_retrisd");

/// The fake `journalctl`. Behaviour is driven by files in the test
/// directory; every invocation appends its argv to `argv.log`.
const STUB_JOURNALCTL: &str = r#"#!/bin/sh
dir=__JOURNAL_DIR__
printf '%s\n' "$*" >> "$dir/argv.log"
mode=$(cat "$dir/mode" 2>/dev/null || echo ok)
if [ "$mode" = "permission" ]; then
  echo "journalctl: Permission denied" >&2
  exit 1
fi
if [ "$mode" = "fail" ]; then
  echo "journalctl: simulated failure" >&2
  exit 1
fi
case "$1" in
  --after-cursor=*) cat "$dir/poll.jsonl" 2>/dev/null ;;
  --cursor=*)
    if [ -f "$dir/probe_miss" ]; then
      cat "$dir/probe.jsonl" 2>/dev/null
    else
      c=${1#--cursor=}
      printf '{"__CURSOR":"%s","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted password for root from 203.0.113.9 port 22 ssh2"}\n' "$c"
    fi
    ;;
  *) cat "$dir/seed.jsonl" 2>/dev/null ;;
esac
exit 0
"#;

/// Renders the stub with the harness directory baked in, so no shared
/// process environment variable is needed and tests stay independent.
fn stub_script(dir: &Path) -> String {
    STUB_JOURNALCTL.replace("__JOURNAL_DIR__", &dir.display().to_string())
}

struct Harness {
    dir: PathBuf,
}

impl Harness {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("retris_sshjournal_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let stub = dir.join("journalctl-stub");
        fs::write(&stub, stub_script(&dir)).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { dir }
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.dir.join(name), content).unwrap();
    }

    fn stub(&self) -> PathBuf {
        self.dir.join("journalctl-stub")
    }

    fn cursor_path(&self) -> PathBuf {
        self.dir.join("ssh_cursor")
    }

    fn config(&self) -> SshJournalConfig {
        SshJournalConfig::new(self.stub(), self.cursor_path())
    }

    fn argv_log(&self) -> Vec<String> {
        fs::read_to_string(self.dir.join("argv.log"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.to_string())
            .collect()
    }

    fn cursor(&self) -> Option<String> {
        match retrisd::cursor_store::CursorStore::new(self.cursor_path()).load() {
            CursorLoad::Loaded(c) => Some(c),
            _ => None,
        }
    }

    fn seed_record(&self, cursor: &str) {
        self.write(
            "seed.jsonl",
            &format!(
                "{}\n",
                journal_json_line(
                    cursor,
                    900,
                    "sshd",
                    "Accepted password for root from 203.0.113.9 port 22 ssh2"
                )
            ),
        );
    }

    fn probe_matches(&self, _cursor: &str) {
        // The stub echoes the requested cursor by default, which is the
        // "the record still exists" case. Nothing to write.
    }

    /// Forces the resolvability read to return a *different* cursor:
    /// the record the daemon names is gone.
    fn probe_vanished(&self, other_cursor: &str) {
        self.write("probe_miss", "1");
        self.write(
            "probe.jsonl",
            &format!(
                "{}\n",
                journal_json_line(
                    other_cursor,
                    950,
                    "sshd",
                    "Accepted password for root from 203.0.113.9 port 22 ssh2"
                )
            ),
        );
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Default)]
struct Sink {
    lines: Vec<String>,
    /// Fail every write from this index onwards.
    fail_from: Option<usize>,
}

impl AuditSink for Sink {
    fn write_audit_line(&mut self, line: &str) -> std::io::Result<()> {
        if self.fail_from.is_some_and(|n| self.lines.len() >= n) {
            return Err(std::io::Error::other("audit sink down"));
        }
        self.lines.push(line.to_string());
        Ok(())
    }
}

fn parsed(sink: &Sink) -> Vec<serde_json::Value> {
    sink.lines
        .iter()
        .map(|l| serde_json::from_str(l).expect("audit line is JSON"))
        .collect()
}

fn event_types(sink: &Sink) -> Vec<String> {
    parsed(sink)
        .iter()
        .map(|v| v["event_type"].as_str().unwrap_or("").to_string())
        .collect()
}

fn count_type(sink: &Sink, event_type: &str) -> usize {
    event_types(sink)
        .iter()
        .filter(|t| *t == event_type)
        .count()
}

fn auth_events(sink: &Sink) -> Vec<serde_json::Value> {
    parsed(sink)
        .into_iter()
        .filter(|v| v["event_type"] == "ssh_auth_event")
        .collect()
}

fn seed_cursor() -> String {
    format!("{SEQNUM_ID}:seed")
}

fn cursor_for(seq: u64) -> String {
    format!("s={SEQNUM_ID};i={seq:x};b=0000;m=0;t=0;x=0")
}

// ---------------------------------------------------------------------------
// AC1 — argv shape, seed on first run, resume afterwards.
// ---------------------------------------------------------------------------

#[test]
fn seeds_on_first_run_then_resumes_from_the_persisted_cursor() {
    let h = Harness::new("seed_resume");
    let seed = seed_cursor();
    h.seed_record(&seed);
    h.probe_matches(&seed);
    let first = cursor_for(1);
    h.write(
        "poll.jsonl",
        &format!(
            "{}\n",
            journal_json_line(
                &first,
                901,
                "sshd",
                "Failed password for root from 203.0.113.7 port 22 ssh2"
            )
        ),
    );

    let mut monitor = SshJournalMonitor::new(h.config());
    let mut sink = Sink::default();

    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Seeded);
    assert!(sink.lines.is_empty(), "seed emits nothing");
    assert_eq!(h.cursor().as_deref(), Some(seed.as_str()));

    assert_eq!(
        monitor.poll_once(&mut sink),
        PollOutcome::Polled {
            auth_events: 1,
            unparsed: 0,
            truncated: false,
        }
    );
    assert_eq!(h.cursor().as_deref(), Some(first.as_str()));

    let events = auth_events(&sink);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["context"]["source_ipv4"], "203.0.113.7");
    assert_eq!(events[0]["context"]["result_class"], "failed_password");
    assert_eq!(events[0]["context"]["identifier"], "sshd");
    // No username, no raw log line, no extra keys.
    let mut keys: Vec<String> = events[0]["context"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "identifier".to_string(),
            "result_class".to_string(),
            "source_ipv4".to_string()
        ]
    );

    let argv = h.argv_log();
    assert_eq!(argv[0], "-n 1 -o json");
    assert_eq!(argv[1], format!("--cursor={seed} -n 1 -o json"));
    assert_eq!(
        argv[2],
        format!(
            "--after-cursor={seed} SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session -o json"
        )
    );
    assert_eq!(argv.len(), 3);
}

#[test]
fn seed_retries_when_the_journal_is_empty() {
    let h = Harness::new("seed_empty");
    let mut monitor = SshJournalMonitor::new(h.config());
    let mut sink = Sink::default();
    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::NoRecords);
    assert!(sink.lines.is_empty());
    assert_eq!(h.cursor(), None);

    // The journal gained its first entry; the next cycle seeds.
    let seed = seed_cursor();
    h.seed_record(&seed);
    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Seeded);
    assert_eq!(h.cursor().as_deref(), Some(seed.as_str()));
}

// ---------------------------------------------------------------------------
// AC2 — unreadable/missing source, one event per transition, recovery.
// ---------------------------------------------------------------------------

#[test]
fn permission_failure_emits_one_unavailable_then_available_on_recovery() {
    let h = Harness::new("permission");
    h.write("mode", "permission");
    let seed = seed_cursor();
    h.seed_record(&seed);
    h.probe_matches(&seed);

    let mut monitor = SshJournalMonitor::new(h.config());
    let mut sink = Sink::default();

    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Unavailable);
    assert_eq!(count_type(&sink, "ssh_source_unavailable"), 1);
    assert_eq!(count_type(&sink, "ssh_auth_event"), 0);
    assert_eq!(monitor.state(), retrisd::SourceState::Unavailable);

    // Still failing: transitions only, so no second event.
    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Unavailable);
    assert_eq!(count_type(&sink, "ssh_source_unavailable"), 1);

    // Recovery: one available event, then normal polling.
    h.write("mode", "ok");
    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Seeded);
    assert_eq!(count_type(&sink, "ssh_source_available"), 1);
    assert_eq!(monitor.state(), retrisd::SourceState::Available);
}

#[test]
fn absent_binary_emits_unavailable_without_panicking() {
    let h = Harness::new("absent");
    let mut config = h.config();
    config.journalctl_path = h.dir.join("does-not-exist");
    let mut monitor = SshJournalMonitor::new(config);
    let mut sink = Sink::default();

    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Unavailable);
    let events = parsed(&sink);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event_type"], "ssh_source_unavailable");
    assert_eq!(events[0]["context"]["reason"], "binary_missing");
}

// ---------------------------------------------------------------------------
// AC3 — cursor gap and corrupt cursor.
// ---------------------------------------------------------------------------

#[test]
fn vanished_cursor_emits_gap_and_reseeds_at_the_tail() {
    let h = Harness::new("gap");
    let dangling = seed_cursor();
    h.write("ssh_cursor", &format!("{dangling}\n"));
    // The probe returns a different cursor: the record is gone.
    h.probe_vanished(&cursor_for(7));
    let new_tail = cursor_for(99);
    h.seed_record(&new_tail);

    let mut monitor = SshJournalMonitor::new(h.config());
    let mut sink = Sink::default();

    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::CursorGap);
    assert_eq!(count_type(&sink, "ssh_cursor_gap"), 1);
    assert_eq!(count_type(&sink, "ssh_auth_event"), 0);
    assert_eq!(h.cursor().as_deref(), Some(new_tail.as_str()));
    assert_eq!(monitor.cursor(), Some(new_tail.as_str()));
}

#[test]
fn corrupt_cursor_emits_corrupt_and_reseeds() {
    let h = Harness::new("corrupt");
    h.write("ssh_cursor", "not a cursor\n");
    let new_tail = cursor_for(5);
    h.seed_record(&new_tail);

    let mut monitor = SshJournalMonitor::new(h.config());
    let mut sink = Sink::default();

    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::CursorCorrupt);
    assert_eq!(count_type(&sink, "ssh_cursor_corrupt"), 1);
    assert_eq!(h.cursor().as_deref(), Some(new_tail.as_str()));
}

// ---------------------------------------------------------------------------
// AC4 — cursor write failure is audited and the cursor is not advanced.
// ---------------------------------------------------------------------------

#[test]
fn cursor_write_failure_is_audited_and_replayed() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    if fs::metadata("/proc/self").unwrap().uid() == 0 {
        // Root ignores directory permissions; nothing to assert.
        return;
    }

    let h = Harness::new("cursor_write");
    let seed = seed_cursor();
    h.seed_record(&seed);
    h.probe_matches(&seed);
    let first = cursor_for(1);
    h.write(
        "poll.jsonl",
        &format!(
            "{}\n",
            journal_json_line(
                &first,
                901,
                "sshd",
                "Failed password for root from 203.0.113.7 port 22 ssh2"
            )
        ),
    );

    let mut monitor = SshJournalMonitor::new(h.config());
    let mut sink = Sink::default();
    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Seeded);

    // The cursor directory becomes unwritable: the rename fails.
    let mut perms = fs::metadata(&h.dir).unwrap().permissions();
    perms.set_mode(0o500);
    fs::set_permissions(&h.dir, perms).unwrap();

    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::CursorWriteFailed);
    assert_eq!(count_type(&sink, "ssh_cursor_write_failed"), 1);
    assert_eq!(monitor.cursor(), Some(seed.as_str()));

    let mut perms = fs::metadata(&h.dir).unwrap().permissions();
    perms.set_mode(0o700);
    fs::set_permissions(&h.dir, perms).unwrap();

    // Restored: the same record is replayed (at-least-once) and the
    // cursor finally advances.
    assert_eq!(
        monitor.poll_once(&mut sink),
        PollOutcome::Polled {
            auth_events: 1,
            unparsed: 0,
            truncated: false,
        }
    );
    assert_eq!(count_type(&sink, "ssh_auth_event"), 2);
    assert_eq!(h.cursor().as_deref(), Some(first.as_str()));
}

// ---------------------------------------------------------------------------
// AC8 — audit-write failure leaves the cursor unadvanced.
// ---------------------------------------------------------------------------

#[test]
fn audit_write_failure_leaves_the_cursor_unadvanced_and_replays() {
    let h = Harness::new("audit_fail");
    let seed = seed_cursor();
    h.seed_record(&seed);
    h.probe_matches(&seed);
    let first = cursor_for(1);
    h.write(
        "poll.jsonl",
        &format!(
            "{}\n",
            journal_json_line(
                &first,
                901,
                "sshd",
                "Failed password for invalid user admin from 203.0.113.8 port 22 ssh2"
            )
        ),
    );

    let mut monitor = SshJournalMonitor::new(h.config());
    let mut sink = Sink::default();
    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Seeded);

    let mut broken = Sink {
        lines: Vec::new(),
        fail_from: Some(0),
    };
    assert_eq!(
        monitor.poll_once(&mut broken),
        PollOutcome::AuditWriteFailed
    );
    assert_eq!(monitor.cursor(), Some(seed.as_str()));
    assert_eq!(h.cursor().as_deref(), Some(seed.as_str()));

    // Next cycle with a working sink: the record is replayed.
    assert_eq!(
        monitor.poll_once(&mut sink),
        PollOutcome::Polled {
            auth_events: 1,
            unparsed: 0,
            truncated: false,
        }
    );
    let events = auth_events(&sink);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["context"]["result_class"], "invalid_user");
    assert_eq!(h.cursor().as_deref(), Some(first.as_str()));
}

#[test]
fn pending_lifecycle_event_is_retried_before_the_next_poll() {
    let h = Harness::new("pending");
    h.write("mode", "permission");

    let mut monitor = SshJournalMonitor::new(h.config());
    let mut broken = Sink {
        lines: Vec::new(),
        fail_from: Some(0),
    };
    assert_eq!(
        monitor.poll_once(&mut broken),
        PollOutcome::AuditWriteFailed
    );
    assert_eq!(monitor.pending_len(), 1);

    // The sink recovers: the pending unavailable event is flushed
    // before anything else is read.
    let seed = seed_cursor();
    h.write("mode", "ok");
    h.seed_record(&seed);
    let mut sink = Sink::default();
    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Seeded);
    assert_eq!(count_type(&sink, "ssh_source_unavailable"), 1);
    assert_eq!(monitor.pending_len(), 0);
}

// ---------------------------------------------------------------------------
// AC5 — per-poll budget, truncation event, resume.
// ---------------------------------------------------------------------------

#[test]
fn budget_cut_emits_truncated_with_dropped_count_and_resumes() {
    let h = Harness::new("budget");
    let seed = seed_cursor();
    h.seed_record(&seed);
    h.probe_matches(&seed);

    let cursors: Vec<String> = (1..=5).map(cursor_for).collect();
    let all: String = cursors
        .iter()
        .map(|c| {
            format!(
                "{}\n",
                journal_json_line(
                    c,
                    901,
                    "sshd",
                    "Failed password for root from 203.0.113.7 port 22 ssh2"
                )
            )
        })
        .collect();
    h.write("poll.jsonl", &all);

    let mut config = h.config();
    config.max_auth_events_per_poll = 2;
    let mut monitor = SshJournalMonitor::new(config);
    let mut sink = Sink::default();
    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Seeded);

    assert_eq!(
        monitor.poll_once(&mut sink),
        PollOutcome::Polled {
            auth_events: 2,
            unparsed: 0,
            truncated: true,
        }
    );
    assert_eq!(count_type(&sink, "ssh_poll_truncated"), 1);
    let truncated = parsed(&sink)
        .into_iter()
        .find(|v| v["event_type"] == "ssh_poll_truncated")
        .unwrap();
    assert_eq!(truncated["context"]["dropped_count"], 3);
    // Cursor stops at the last emitted record, not at the last read.
    assert_eq!(h.cursor().as_deref(), Some(cursors[1].as_str()));

    // Remaining records are read on the next cycles: the budget still
    // applies per poll (two events), so it takes two more cycles.
    let rest: String = cursors[2..]
        .iter()
        .map(|c| {
            format!(
                "{}\n",
                journal_json_line(
                    c,
                    901,
                    "sshd",
                    "Failed password for root from 203.0.113.7 port 22 ssh2"
                )
            )
        })
        .collect();
    h.write("poll.jsonl", &rest);
    assert_eq!(
        monitor.poll_once(&mut sink),
        PollOutcome::Polled {
            auth_events: 2,
            unparsed: 0,
            truncated: true,
        }
    );
    h.write(
        "poll.jsonl",
        &format!(
            "{}\n",
            journal_json_line(
                &cursors[4],
                901,
                "sshd",
                "Failed password for root from 203.0.113.7 port 22 ssh2"
            )
        ),
    );
    assert_eq!(
        monitor.poll_once(&mut sink),
        PollOutcome::Polled {
            auth_events: 1,
            unparsed: 0,
            truncated: false,
        }
    );
    assert_eq!(count_type(&sink, "ssh_auth_event"), 5);
    assert_eq!(count_type(&sink, "ssh_poll_truncated"), 2);
    assert_eq!(h.cursor().as_deref(), Some(cursors[4].as_str()));
}

#[test]
fn accepted_records_are_consumed_but_never_emitted() {
    let h = Harness::new("accepted");
    let seed = seed_cursor();
    h.seed_record(&seed);
    h.probe_matches(&seed);
    let last = cursor_for(2);
    h.write(
        "poll.jsonl",
        &format!(
            "{}\n{}\n",
            journal_json_line(
                &cursor_for(1),
                901,
                "sshd",
                "Accepted password for root from 203.0.113.7 port 22 ssh2"
            ),
            journal_json_line(
                &last,
                902,
                "sshd",
                "Accepted publickey for root from 203.0.113.7 port 22 ssh2: ED25519 SHA256:AAAA"
            )
        ),
    );

    let mut monitor = SshJournalMonitor::new(h.config());
    let mut sink = Sink::default();
    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Seeded);
    assert_eq!(
        monitor.poll_once(&mut sink),
        PollOutcome::Polled {
            auth_events: 0,
            unparsed: 0,
            truncated: false,
        }
    );
    assert_eq!(count_type(&sink, "ssh_auth_event"), 0);
    // Consumed records still advance the cursor.
    assert_eq!(h.cursor().as_deref(), Some(last.as_str()));
}

#[test]
fn malformed_records_are_counted_not_emitted() {
    let h = Harness::new("unparsed");
    let seed = seed_cursor();
    h.seed_record(&seed);
    h.probe_matches(&seed);
    let last = cursor_for(3);
    h.write(
        "poll.jsonl",
        &format!(
            "{}\n{}\n{}\n",
            "not json at all",
            journal_json_line(
                &last,
                903,
                "sshd",
                "Failed password for root from 203.0.113.7 port 22"
            ),
            journal_json_line(
                &cursor_for(4),
                904,
                "sshd",
                "Failed password for root from 1.2.3.4 port 22 ssh2"
            )
        ),
    );

    let mut monitor = SshJournalMonitor::new(h.config());
    let mut sink = Sink::default();
    assert_eq!(monitor.poll_once(&mut sink), PollOutcome::Seeded);
    let outcome = monitor.poll_once(&mut sink);
    match outcome {
        PollOutcome::Polled {
            auth_events,
            truncated,
            ..
        } => {
            assert_eq!(auth_events, 1);
            assert!(!truncated);
        }
        other => panic!("unexpected outcome {other:?}"),
    }
    assert_eq!(count_type(&sink, "ssh_auth_event"), 1);
    assert_eq!(h.cursor().as_deref(), Some(cursor_for(4).as_str()));
}

// ---------------------------------------------------------------------------
// AC6 — classification parity with TASK-005.
// ---------------------------------------------------------------------------

#[test]
fn classification_matches_the_task_005_fixture_oracle() {
    for fixture in FIXTURES {
        let expected = match fixture.class {
            FixtureClass::FailedPassword => Some(ResultClass::FailedPassword),
            FixtureClass::InvalidUser => Some(ResultClass::InvalidUser),
            FixtureClass::NotAnEvent => None,
        };
        assert_eq!(
            classify_message(fixture.message),
            expected,
            "fixture {}",
            fixture.name
        );
        let is_event = expected.is_some();
        assert_eq!(
            retris_core::ssh_journal_fixtures::task_005_counts_as_event(fixture.message),
            is_event,
            "TASK-005 parity for fixture {}",
            fixture.name
        );
    }
}

// ---------------------------------------------------------------------------
// Defaults and configuration guards.
// ---------------------------------------------------------------------------

#[test]
fn default_budget_is_bounded() {
    assert_eq!(DEFAULT_MAX_AUTH_EVENTS_PER_POLL, 1_000);
    const { assert!(retrisd::MAX_POLL_OUTPUT_BYTES > 0) };
}

#[test]
fn relative_binary_path_is_rejected() {
    let config = SshJournalConfig::new("journalctl", "/tmp/cursor");
    assert!(config.validate().is_err());
}

// ---------------------------------------------------------------------------
// Daemon wiring: the scan loop is unaffected, and the AC3 invariant holds.
// ---------------------------------------------------------------------------

fn fixture_proc_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/proc-daemon")
}

struct DaemonFixture {
    dir: PathBuf,
    config: PathBuf,
    output: PathBuf,
    nft_log: PathBuf,
    nft_state: PathBuf,
}

fn daemon_fixture(tag: &str, journal_mode: &str, firewall: bool) -> DaemonFixture {
    let dir = std::env::temp_dir().join(format!(
        "retris_sshjournal_daemon_{tag}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // A policy rule that would match the SSH listener in the fixture
    // proc tree: the AC3 "would-match policy" condition.
    let rules = dir.join("rules.yaml");
    fs::write(
        &rules,
        "- id: \"ssh-listen\"\n  description: \"SSH\"\n  match:\n    type: \"listen\"\n    protocol: [\"tcp\"]\n    local_port: 22\n  severity: \"high\"\n  tags: [\"ssh\"]\n",
    )
    .unwrap();

    // Fake journalctl with the same file-driven behaviour as above.
    let journal_dir = dir.join("journal");
    fs::create_dir_all(&journal_dir).unwrap();
    fs::write(journal_dir.join("mode"), journal_mode).unwrap();
    let stub = journal_dir.join("journalctl-stub");
    fs::write(&stub, stub_script(&journal_dir)).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let seed = cursor_for(1);
    fs::write(
        journal_dir.join("seed.jsonl"),
        format!(
            "{}\n",
            journal_json_line(
                &seed,
                900,
                "sshd",
                "Accepted password for root from 203.0.113.9 port 22 ssh2"
            )
        ),
    )
    .unwrap();
    fs::write(
        journal_dir.join("probe.jsonl"),
        format!(
            "{}\n",
            journal_json_line(
                &seed,
                900,
                "sshd",
                "Accepted password for root from 203.0.113.9 port 22 ssh2"
            )
        ),
    )
    .unwrap();
    fs::write(
        journal_dir.join("poll.jsonl"),
        format!(
            "{}\n",
            journal_json_line(
                &cursor_for(2),
                901,
                "sshd",
                "Failed password for root from 203.0.113.7 port 22 ssh2"
            )
        ),
    )
    .unwrap();

    // Fake nft stub: records argv, never mutates anything real.
    let nft_stub = dir.join("nft-stub");
    fs::write(
        &nft_stub,
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$RETRIS_TEST_NFT_LOG\"\nexit 0\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&nft_stub, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let output = dir.join("events.jsonl");
    let config = dir.join("config.yaml");
    fs::write(
        &config,
        format!(
            "scan_interval_secs: 3600\nrules_path: \"{}\"\noutput_path: \"{}\"\nssh_journal_enabled: true\njournalctl_path: \"{}\"\nssh_cursor_path: \"{}\"\nfirewall_control_enabled: {}\nnft_path: \"{}\"\n",
            rules.display(),
            output.display(),
            stub.display(),
            journal_dir.join("cursor").display(),
            firewall,
            nft_stub.display()
        ),
    )
    .unwrap();

    DaemonFixture {
        dir: dir.clone(),
        config,
        output,
        nft_log: dir.join("nft.log"),
        nft_state: dir.join("nft.state"),
    }
}

fn spawn_daemon(fx: &DaemonFixture) -> std::process::Child {
    let mut cmd = Command::new(CARGO_BIN_EXE_RETRISD);
    cmd.args(["--config", fx.config.to_str().unwrap()])
        .env("RETRIS_TEST_PROC_ROOT", fixture_proc_root())
        .env("RETRIS_TEST_SCAN_INTERVAL_MS", "100")
        .env("RETRIS_TEST_CAP_NET_ADMIN", "1")
        .env("RETRIS_TEST_NFT_STATE", &fx.nft_state)
        .env("RETRIS_TEST_NFT_LOG", &fx.nft_log)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn().expect("spawn retrisd")
}

fn wait_for(path: &Path, needle: &str, timeout: Duration) -> String {
    let start = std::time::Instant::now();
    loop {
        let text = fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) || start.elapsed() >= timeout {
            return text;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn stop(mut child: std::process::Child) {
    let pid = child.id();
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let start = std::time::Instant::now();
    loop {
        match child.try_wait().unwrap() {
            Some(_) => return,
            None => {
                if start.elapsed() > Duration::from_secs(5) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// AC7 / AC3 invariant: SSH auth events and a would-match policy never
/// reach the TASK-011 firewall apply function.
#[test]
fn ssh_events_with_a_matching_policy_never_invoke_nft() {
    let fx = daemon_fixture("ac3", "ok", true);
    let child = spawn_daemon(&fx);

    let text = wait_for(&fx.output, "ssh_auth_event", Duration::from_secs(10));
    stop(child);

    assert!(
        text.contains("\"event_type\":\"ssh_auth_event\""),
        "expected an ssh auth event: {text}"
    );
    let nft = fs::read_to_string(&fx.nft_log).unwrap_or_default();
    assert!(
        !nft.contains("add element"),
        "SSH events must never reach firewall apply: {nft}"
    );
    assert!(
        !nft.contains("delete element"),
        "SSH events must never reach firewall removal: {nft}"
    );
    let _ = fs::remove_dir_all(&fx.dir);
}

/// AC2: a failing journal source does not stop the scan loop.
#[test]
fn journal_failure_does_not_stop_the_scan_loop() {
    let fx = daemon_fixture("scanloop", "permission", false);
    let child = spawn_daemon(&fx);

    let text = wait_for(
        &fx.output,
        "ssh_source_unavailable",
        Duration::from_secs(10),
    );
    stop(child);

    assert!(
        text.contains("\"event_type\":\"ssh_source_unavailable\""),
        "expected an unavailable event: {text}"
    );
    assert!(
        text.contains("\"event_type\":\"scan_summary\""),
        "scan loop must keep running: {text}"
    );
    // Transition-only: one event even across many cycles.
    let unavailable = text
        .lines()
        .filter(|l| l.contains("\"event_type\":\"ssh_source_unavailable\""))
        .count();
    assert_eq!(unavailable, 1, "{text}");
    let _ = fs::remove_dir_all(&fx.dir);
}

/// The daemon rejects the feature without a cursor path.
#[test]
fn daemon_rejects_ssh_journal_without_cursor_path() {
    let dir = std::env::temp_dir().join(format!("retris_sshjournal_cfg_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("rules.yaml");
    fs::write(&rules, "[]\n").unwrap();
    let config = dir.join("config.yaml");
    fs::write(
        &config,
        format!(
            "scan_interval_secs: 30\nrules_path: \"{}\"\nssh_journal_enabled: true\n",
            rules.display()
        ),
    )
    .unwrap();
    let output = Command::new(CARGO_BIN_EXE_RETRISD)
        .args(["--config", config.to_str().unwrap()])
        .output()
        .expect("run retrisd");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("ssh cursor path required"));
    let _ = fs::remove_dir_all(&dir);
}
