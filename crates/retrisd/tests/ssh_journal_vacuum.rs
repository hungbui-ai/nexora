//! Fedora vacuum probe for the TASK-013 cursor-gap mechanism (AC3).
//!
//! This is the only test in the suite that talks to the real journal.
//! It pins *which* signal tells the daemon its cursor is gone, because
//! the stub tests can only prove the code agrees with our assumption.
//!
//! ## What the probe established (Fedora 44, systemd 259)
//!
//! `journalctl --after-cursor=<vacuumed>` does **not** fail: it exits 0
//! and silently starts at the oldest surviving entry. Neither exit code
//! nor stderr can be used. A `__SEQNUM` continuity check is also
//! unusable, because the `SYSLOG_IDENTIFIER=` filter skips every
//! non-sshd record, so consecutive returned seqnums are never
//! contiguous.
//!
//! The mechanism the daemon uses is therefore an explicit resolvability
//! read: `journalctl --cursor=<c> -n 1 -o json`; if the returned
//! `__CURSOR` is not the stored one, the record no longer exists.
//!
//! ## Running it
//!
//! The test runs wherever the journal is readable (Fedora first) and
//! skips with a printed reason otherwise, so the Ubuntu CI job stays
//! green. `RETRIS_JOURNAL_PROBE=0` forces a skip.
//!
//! Vacuuming the live journal needs root, so the probe simulates the
//! *effect* — the seeded record is gone — by replacing the cursor with
//! one that names a record below the oldest surviving entry on the same
//! journal file. That is exactly the state `journalctl --vacuum-*`
//! leaves behind, and it exercises the same `journalctl` code path.

// The probe runs the real `journalctl` as a subprocess — clippy rules
// forbid `Command`/`Stdio` in application code, but a test that proves
// a real-journal behaviour must spawn the real binary.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::fs;
use std::path::PathBuf;

use retrisd::ssh_journal::{AuditSink, PollOutcome, SshJournalConfig, SshJournalMonitor};
use retrisd::ssh_journal_parser::parse_cursor;
use retrisd::PROD_JOURNALCTL_PATH;

struct Collect {
    lines: Vec<String>,
}

impl AuditSink for Collect {
    fn write_audit_line(&mut self, line: &str) -> std::io::Result<()> {
        self.lines.push(line.to_string());
        Ok(())
    }
}

fn count_events(sink: &Collect, event_type: &str) -> usize {
    sink.lines
        .iter()
        .filter(|l| l.contains(&format!("\"event_type\":\"{event_type}\"")))
        .count()
}

/// Reads the newest record from the real journal, or `None` when the
/// journal is empty or unreadable for this account.
fn journal_tail_cursor() -> Option<String> {
    let output = std::process::Command::new(PROD_JOURNALCTL_PATH)
        .args(["-n", "1", "-o", "json"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.lines().next().and_then(parse_cursor)
}

/// Turns a real cursor into one whose sequence number precedes the
/// oldest entry in the journal — the state a vacuum leaves behind.
fn vacuumed_cursor(cursor: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut replaced = false;
    for part in cursor.split(';') {
        if let Some(rest) = part.strip_prefix("i=") {
            if !rest.is_empty() {
                parts.push("i=000001".to_string());
                replaced = true;
                continue;
            }
        }
        parts.push(part.to_string());
    }
    if !replaced {
        return None;
    }
    Some(parts.join(";"))
}

#[test]
fn vacuumed_cursor_emits_ssh_cursor_gap_on_the_real_journal() {
    if std::env::var("RETRIS_JOURNAL_PROBE").as_deref() == Ok("0") {
        eprintln!("skipping vacuum probe: RETRIS_JOURNAL_PROBE=0");
        return;
    }
    let Some(tail) = journal_tail_cursor() else {
        eprintln!("skipping vacuum probe: journal not readable for this account");
        return;
    };
    let Some(vacuumed) = vacuumed_cursor(&tail) else {
        eprintln!("skipping vacuum probe: cursor has no sequence field");
        return;
    };

    let dir: PathBuf =
        std::env::temp_dir().join(format!("retris_sshjournal_vacuum_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let cursor_path = dir.join("cursor");

    let mut config = SshJournalConfig::new(PROD_JOURNALCTL_PATH, cursor_path.clone());
    config.max_auth_events_per_poll = 100;
    let mut monitor = SshJournalMonitor::new(config);
    let mut sink = Collect { lines: Vec::new() };

    // First cycle: seed at the tail. Nothing is emitted.
    assert_eq!(
        monitor.poll_once(&mut sink),
        PollOutcome::Seeded,
        "seeding the real journal tail must succeed"
    );
    assert!(sink.lines.is_empty(), "seed emits nothing");

    // Second cycle: the cursor resolves, so no gap is reported.
    // (It also reads any sshd records that arrived in between.)
    let second = monitor.poll_once(&mut sink);
    assert!(
        matches!(second, PollOutcome::Polled { .. }),
        "expected a normal poll, got {second:?}"
    );
    assert_eq!(count_events(&sink, "ssh_cursor_gap"), 0);

    // Simulate the vacuum: the record the cursor names is gone.
    fs::write(&cursor_path, format!("{vacuumed}\n")).unwrap();
    let mut after_vacuum = SshJournalMonitor::new(SshJournalConfig::new(
        PROD_JOURNALCTL_PATH,
        cursor_path.clone(),
    ));
    let outcome = after_vacuum.poll_once(&mut sink);

    assert_eq!(
        count_events(&sink, "ssh_cursor_gap"),
        1,
        "a vanished cursor must be audited as a gap (outcome {outcome:?})"
    );
    assert_eq!(
        outcome,
        PollOutcome::CursorGap,
        "the gap must be followed by a reseed at the tail"
    );
    // The cursor was reseeded to a real record, not discarded.
    let reseeded = fs::read_to_string(&cursor_path).unwrap();
    let reseeded = reseeded.trim();
    assert!(!reseeded.is_empty());
    assert_ne!(reseeded, vacuumed);

    let _ = fs::remove_dir_all(&dir);
}

/// The probe's own assumption: a cursor naming a record below the
/// oldest surviving entry is not found by the resolvability read, and
/// the daemon's `--after-cursor` call silently falls back instead of
/// failing. This records the evidence the mechanism note rests on.
#[test]
fn journalctl_after_cursor_does_not_fail_on_a_vanished_cursor() {
    if std::env::var("RETRIS_JOURNAL_PROBE").as_deref() == Ok("0") {
        return;
    }
    let Some(tail) = journal_tail_cursor() else {
        eprintln!("skipping journalctl probe: journal not readable");
        return;
    };
    let Some(vacuumed) = vacuumed_cursor(&tail) else {
        return;
    };

    let after = std::process::Command::new(PROD_JOURNALCTL_PATH)
        .arg(format!("--after-cursor={vacuumed}"))
        .args(["-n", "1", "-o", "json"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run journalctl");
    assert!(
        after.status.success(),
        "--after-cursor must not fail on a vanished cursor: {}",
        String::from_utf8_lossy(&after.stderr)
    );

    let probe = std::process::Command::new(PROD_JOURNALCTL_PATH)
        .arg(format!("--cursor={vacuumed}"))
        .args(["-n", "1", "-o", "json"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run journalctl");
    let text = String::from_utf8_lossy(&probe.stdout);
    let found = text.lines().next().and_then(parse_cursor);
    assert_ne!(
        found.as_deref(),
        Some(vacuumed.as_str()),
        "the resolvability read must not report a vanished cursor as found"
    );
}
