//! SSH authentication journal poll loop (TASK-013).
//!
//! Detection only. This module reads the systemd journal through a
//! `journalctl` subprocess (Option A of TASK-012, D-012-01), classifies
//! failed-password records with the TASK-005 rule, and writes
//! `ssh_auth_event` plus lifecycle events to the TASK-009 audit
//! stream. It never applies a firewall rule and never blocks anything:
//! there is no code path from here to the TASK-011 apply function
//! (AC3), and none is added by the daemon wiring.
//!
//! ## Subprocess discipline (TASK-011 pattern)
//!
//! `/usr/bin/journalctl` is injected as an absolute path at daemon
//! start; argv is fixed, vectorised, and never goes through a shell;
//! `PATH` is never consulted; stdin is `/dev/null`; stdout and stderr
//! are read with byte caps on side threads so a slow or hostile child
//! cannot block the caller past the exec timeout.
//!
//! ## Poll model and cursor
//!
//! One poll per daemon scan cycle. The cursor file holds the
//! `__CURSOR` of the last record whose events were written, so the
//! next poll resumes after it. The cursor advances only after the
//! batch's JSONL writes succeed: on an audit-write failure the cursor
//! stays put and the records are replayed next cycle (at-least-once;
//! duplicates are possible, silent loss is not).
//!
//! ## Cursor gap detection (mechanism pinned by the Fedora probe)
//!
//! `journalctl --after-cursor` does **not** fail on a cursor whose
//! record was vacuumed away — verified on Fedora 44 / systemd 259: it
//! silently falls back to the oldest available entry and exits 0
//! (`specs/task-013-live-ssh-auth-*`, vacuum probe). A `__SEQNUM`
//! continuity check is also not usable here, because the
//! `SYSLOG_IDENTIFIER=` filter deliberately skips non-sshd records, so
//! consecutive returned seqnums are never contiguous.
//!
//! The pinned mechanism is therefore an explicit resolvability probe:
//! one unfiltered `journalctl --cursor=<c> -n 1 -o json` per cycle. If
//! the returned `__CURSOR` is not the stored one, the record is gone:
//! emit `ssh_cursor_gap`, discard the cursor, and reseed at the tail.
//! That is a seek-failure equivalent — the record the cursor names no
//! longer exists — and it costs one extra bounded subprocess call per
//! cycle.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use retris_core::{current_timestamp_pub, iso8601_pub};

use crate::cursor_store::{discard, CursorLoad, CursorStore};
use crate::ssh_journal_events::{
    SshEvent, EVENT_CURSOR_CORRUPT, EVENT_CURSOR_GAP, EVENT_CURSOR_WRITE_FAILED,
    EVENT_SOURCE_AVAILABLE, EVENT_SOURCE_UNAVAILABLE, REASON_BINARY_MISSING, REASON_EXEC_FAILED,
    REASON_EXIT_STATUS, REASON_JOURNAL_UNAVAILABLE, REASON_PERMISSION_DENIED, REASON_TIMEOUT,
};
use crate::ssh_journal_parser::{parse_cursor, parse_line, LineKind};

/// Default absolute `journalctl` path (injected at daemon start; PATH
/// is never consulted). Tests inject a stub path instead.
pub const PROD_JOURNALCTL_PATH: &str = "/usr/bin/journalctl";
/// Per-poll stdout cap, following the TASK-010 1 MiB/scan precedent.
pub const MAX_POLL_OUTPUT_BYTES: usize = 1_048_576;
/// Per-poll auth-event budget. A poll that would exceed it stops
/// emitting, emits `ssh_poll_truncated`, and leaves the cursor at the
/// last emitted record; the remainder is read next cycle.
pub const DEFAULT_MAX_AUTH_EVENTS_PER_POLL: usize = 1_000;
/// Lines examined after a truncation purely to count dropped auth
/// records (so `dropped_count` is meaningful). Bounded work only.
pub const MAX_DROP_SCAN_LINES: usize = 50_000;
/// Stderr bytes read for failure classification. Never echoed.
pub const MAX_STDERR_BYTES: usize = 4_096;
/// Hard exec timeout; a hung child is killed and reported unavailable.
pub const JOURNALCTL_TIMEOUT: Duration = Duration::from_secs(15);

/// Where the audit lines go. The daemon implements this over its
/// TASK-009 output destination; tests implement it with a `Vec`.
pub trait AuditSink {
    /// Appends one JSON line (without the trailing newline).
    fn write_audit_line(&mut self, line: &str) -> std::io::Result<()>;
}

/// Journal poll configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshJournalConfig {
    /// Absolute path of the `journalctl` binary.
    pub journalctl_path: PathBuf,
    /// Daemon-owned cursor file.
    pub cursor_path: PathBuf,
    /// Per-poll auth-event budget.
    pub max_auth_events_per_poll: usize,
    /// Per-poll stdout byte cap.
    pub max_poll_output_bytes: usize,
}

impl SshJournalConfig {
    /// Production defaults for the non-tunable fields.
    pub fn new(journalctl_path: impl Into<PathBuf>, cursor_path: impl Into<PathBuf>) -> Self {
        Self {
            journalctl_path: journalctl_path.into(),
            cursor_path: cursor_path.into(),
            max_auth_events_per_poll: DEFAULT_MAX_AUTH_EVENTS_PER_POLL,
            max_poll_output_bytes: MAX_POLL_OUTPUT_BYTES,
        }
    }

    /// Rejects a relative or empty binary path: the absolute path is a
    /// security property (no PATH lookup, no working-directory
    /// resolution), so it is validated rather than defaulted.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.journalctl_path.is_absolute() {
            return Err("journalctl path must be absolute");
        }
        if self.cursor_path.as_os_str().is_empty() {
            return Err("cursor path required");
        }
        if self.max_auth_events_per_poll == 0 {
            return Err("auth event budget must be positive");
        }
        if self.max_poll_output_bytes == 0 {
            return Err("poll output budget must be positive");
        }
        Ok(())
    }
}

/// Reachability of the journal source. Only transitions are audited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceState {
    /// Nothing observed yet. A first-poll failure emits `unavailable`.
    Unknown,
    /// The last poll failed; `ssh_source_unavailable` was emitted.
    Unavailable,
    /// The last poll succeeded.
    Available,
}

/// Result of one [`SshJournalMonitor::poll_once`] call. Callers do not
/// branch on this — the daemon only logs it — but tests assert it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// First run: the tail cursor was persisted, nothing was emitted.
    Seeded,
    /// The journal is empty, so there is no tail to seed from yet.
    NoRecords,
    /// The source is (still) unavailable; no auth events were emitted.
    Unavailable,
    /// Polled successfully.
    Polled {
        /// Auth events emitted this poll.
        auth_events: usize,
        /// Records that could not be used.
        unparsed: u64,
        /// The per-poll budget cut the batch short.
        truncated: bool,
    },
    /// The persisted cursor no longer resolved; gap audited and reseeded.
    CursorGap,
    /// The cursor file was corrupt; audited and reseeded.
    CursorCorrupt,
    /// The cursor could not be written; it was not advanced.
    CursorWriteFailed,
    /// An audit write failed; the cursor was not advanced.
    AuditWriteFailed,
}

/// The journal poll state machine. One instance per daemon.
#[derive(Debug)]
pub struct SshJournalMonitor {
    config: SshJournalConfig,
    store: CursorStore,
    state: SourceState,
    cursor: Option<String>,
    loaded: bool,
    pending: Vec<SshEvent>,
}

impl SshJournalMonitor {
    /// Creates a monitor. No I/O happens until the first `poll_once`.
    pub fn new(config: SshJournalConfig) -> Self {
        let store = CursorStore::new(&config.cursor_path);
        Self {
            config,
            store,
            state: SourceState::Unknown,
            cursor: None,
            loaded: false,
            pending: Vec::new(),
        }
    }

    /// Current source state.
    pub fn state(&self) -> SourceState {
        self.state
    }

    /// The cursor currently in force (after the last successful write).
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }

    /// Events kept in memory after a failed audit write.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Runs one poll cycle: pending events, then seed/probe/poll.
    ///
    /// Never returns an error: a failure is audited (or kept pending)
    /// and the daemon scan loop continues. The caller only logs.
    pub fn poll_once(&mut self, sink: &mut dyn AuditSink) -> PollOutcome {
        if !self.flush_pending(sink) {
            return PollOutcome::AuditWriteFailed;
        }

        if !self.loaded {
            self.loaded = true;
            match self.store.load() {
                CursorLoad::Loaded(cursor) => self.cursor = Some(cursor),
                CursorLoad::Missing => self.cursor = None,
                CursorLoad::Corrupt => {
                    discard(self.store.path());
                    self.cursor = None;
                    if !self.emit_or_pend(
                        sink,
                        SshEvent::lifecycle(
                            timestamp(),
                            EVENT_CURSOR_CORRUPT,
                            "cursor_unparseable",
                        ),
                    ) {
                        return PollOutcome::CursorCorrupt;
                    }
                    // Fall through to the seed below.
                    let outcome = self.seed(sink);
                    return match outcome {
                        PollOutcome::Seeded => PollOutcome::CursorCorrupt,
                        other => other,
                    };
                }
            }
        }

        let Some(cursor) = self.cursor.clone() else {
            return self.seed(sink);
        };

        match self.cursor_resolves(cursor.as_str()) {
            Ok(true) => {}
            Ok(false) => {
                if !self.emit_or_pend(
                    sink,
                    SshEvent::lifecycle(timestamp(), EVENT_CURSOR_GAP, "cursor_not_found"),
                ) {
                    return PollOutcome::AuditWriteFailed;
                }
                discard(self.store.path());
                self.cursor = None;
                return match self.seed(sink) {
                    PollOutcome::Seeded => PollOutcome::CursorGap,
                    other => other,
                };
            }
            Err(reason) => {
                if !self.mark_unavailable(sink, reason) {
                    return PollOutcome::AuditWriteFailed;
                }
                return PollOutcome::Unavailable;
            }
        }

        self.poll_records(sink, cursor.as_str())
    }

    /// Reads the journal tail and persists its cursor. Emits nothing
    /// but an availability transition: first run never backfills.
    fn seed(&mut self, sink: &mut dyn AuditSink) -> PollOutcome {
        let argv = seed_argv();
        let output = match run_journalctl(
            &self.config.journalctl_path,
            &argv,
            self.config.max_poll_output_bytes,
        ) {
            Ok(output) => output,
            Err(reason) => {
                if !self.mark_unavailable(sink, reason) {
                    return PollOutcome::AuditWriteFailed;
                }
                return PollOutcome::Unavailable;
            }
        };

        let cursor = match String::from_utf8_lossy(&output.stdout).lines().last() {
            Some(last) => parse_cursor(last),
            None => None,
        };
        let Some(cursor) = cursor else {
            // Empty journal: nothing to seed. Retry next poll.
            self.mark_available(sink);
            return PollOutcome::NoRecords;
        };

        if self.store.store(&cursor).is_err() {
            let _ = self.emit_or_pend(
                sink,
                SshEvent::lifecycle(
                    timestamp(),
                    EVENT_CURSOR_WRITE_FAILED,
                    "cursor_write_failed",
                ),
            );
            return PollOutcome::CursorWriteFailed;
        }
        self.cursor = Some(cursor);
        self.mark_available(sink);
        PollOutcome::Seeded
    }

    /// Answers "does the journal still contain the record this cursor
    /// names?" with one unfiltered single-record read.
    fn cursor_resolves(&self, cursor: &str) -> Result<bool, &'static str> {
        let argv = probe_argv(cursor);
        let output = run_journalctl(
            &self.config.journalctl_path,
            &argv,
            self.config.max_poll_output_bytes,
        )?;
        let text = String::from_utf8_lossy(&output.stdout);
        match text.lines().next().and_then(parse_cursor) {
            Some(found) => Ok(found == cursor),
            // No record at all: the journal is empty, so the cursor's
            // record is gone. Audited as a gap, reseeded when possible.
            None => Ok(false),
        }
    }

    /// One filtered poll starting after `cursor`.
    fn poll_records(&mut self, sink: &mut dyn AuditSink, cursor: &str) -> PollOutcome {
        let argv = poll_argv(cursor);
        let output = match run_journalctl(
            &self.config.journalctl_path,
            &argv,
            self.config.max_poll_output_bytes,
        ) {
            Ok(output) => output,
            Err(reason) => {
                if !self.mark_unavailable(sink, reason) {
                    return PollOutcome::AuditWriteFailed;
                }
                return PollOutcome::Unavailable;
            }
        };
        self.mark_available(sink);

        let text = String::from_utf8_lossy(&output.stdout);
        let mut batch: Vec<SshEvent> = Vec::new();
        let mut last_consumed: Option<String> = None;
        let mut last_emitted: Option<String> = None;
        let mut unparsed: u64 = 0;
        let mut dropped: u64 = 0;
        let mut drop_scan: usize = 0;
        let mut budget_hit = false;
        let mut stop_scanning = false;

        for line in text.lines() {
            if stop_scanning {
                break;
            }
            match parse_line(line) {
                LineKind::Auth {
                    cursor,
                    identifier,
                    class,
                    source,
                } => {
                    if budget_hit || batch.len() >= self.config.max_auth_events_per_poll {
                        // Count what the budget cut so the audit event
                        // carries a real number, then stop.
                        budget_hit = true;
                        dropped += 1;
                        drop_scan += 1;
                        if drop_scan >= MAX_DROP_SCAN_LINES {
                            stop_scanning = true;
                        }
                        continue;
                    }
                    batch.push(SshEvent::auth(timestamp(), source, class, &identifier));
                    last_consumed = Some(cursor.clone());
                    last_emitted = Some(cursor);
                }
                LineKind::Ignored { cursor } => {
                    if !budget_hit {
                        last_consumed = Some(cursor);
                    }
                }
                LineKind::Unparsed => {
                    if !budget_hit {
                        unparsed += 1;
                    }
                }
            }
        }

        let truncated = budget_hit || output.stdout_truncated;
        let auth_events = batch.len();

        // Write the batch first; a failure stops here and leaves the
        // cursor unadvanced, so the records are replayed next cycle.
        for event in &batch {
            if write_event(sink, event).is_err() {
                return PollOutcome::AuditWriteFailed;
            }
        }
        if truncated && !self.emit_or_pend(sink, SshEvent::truncated(timestamp(), dropped)) {
            return PollOutcome::AuditWriteFailed;
        }

        let advance = if truncated {
            last_emitted
        } else {
            last_consumed
        };
        if let Some(advance) = advance {
            if self.store.store(&advance).is_err() {
                let _ = self.emit_or_pend(
                    sink,
                    SshEvent::lifecycle(
                        timestamp(),
                        EVENT_CURSOR_WRITE_FAILED,
                        "cursor_write_failed",
                    ),
                );
                return PollOutcome::CursorWriteFailed;
            }
            self.cursor = Some(advance);
        }

        PollOutcome::Polled {
            auth_events,
            unparsed,
            truncated,
        }
    }

    /// Emits `ssh_source_available` when recovering from `unavailable`.
    /// `unknown` → `available` is silent (nothing was audited yet).
    fn mark_available(&mut self, sink: &mut dyn AuditSink) {
        if self.state == SourceState::Unavailable {
            let _ = self.emit_or_pend(
                sink,
                SshEvent::lifecycle(timestamp(), EVENT_SOURCE_AVAILABLE, "journal_readable"),
            );
        }
        self.state = SourceState::Available;
    }

    /// Emits `ssh_source_unavailable` once per transition.
    fn mark_unavailable(&mut self, sink: &mut dyn AuditSink, reason: &'static str) -> bool {
        if self.state == SourceState::Unavailable {
            return true;
        }
        self.state = SourceState::Unavailable;
        self.emit_or_pend(
            sink,
            SshEvent::lifecycle(timestamp(), EVENT_SOURCE_UNAVAILABLE, reason),
        )
    }

    /// Writes one lifecycle event, keeping it pending on failure. The
    /// state change has already happened, so a dropped event would be
    /// lost forever; an unadvanced cursor would replay it instead.
    fn emit_or_pend(&mut self, sink: &mut dyn AuditSink, event: SshEvent) -> bool {
        match write_event(sink, &event) {
            Ok(()) => true,
            Err(()) => {
                self.pending.push(event);
                false
            }
        }
    }

    /// Retries pending lifecycle events in order. False means the sink
    /// is still failing; the remainder stays pending.
    fn flush_pending(&mut self, sink: &mut dyn AuditSink) -> bool {
        while let Some(event) = self.pending.first() {
            if write_event(sink, event).is_err() {
                return false;
            }
            self.pending.remove(0);
        }
        true
    }
}

/// Serializes and writes one event. `Err(())` means the sink failed.
fn write_event(sink: &mut dyn AuditSink, event: &SshEvent) -> Result<(), ()> {
    let json = event.to_json().map_err(|_| ())?;
    sink.write_audit_line(&json).map_err(|_| ())
}

/// ISO 8601 timestamp for "now", same format as the TASK-009 events.
fn timestamp() -> String {
    iso8601_pub(current_timestamp_pub())
}

/// Seed argv: read only the journal tail. No filter — the tail is the
/// journal's tail, not the sshd tail, so an idle sshd still seeds.
pub fn seed_argv() -> Vec<String> {
    ["-n", "1", "-o", "json"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Cursor-resolvability argv: unfiltered single-record read at the
/// stored cursor.
pub fn probe_argv(cursor: &str) -> Vec<String> {
    let mut argv = vec![format!("--cursor={cursor}")];
    argv.extend(seed_argv());
    argv
}

/// Poll argv. `SYSLOG_IDENTIFIER=` positional matches are used instead
/// of a unit match so socket-activated `sshd-session` records are
/// included too.
pub fn poll_argv(cursor: &str) -> Vec<String> {
    vec![
        format!("--after-cursor={cursor}"),
        "SYSLOG_IDENTIFIER=sshd".to_string(),
        "SYSLOG_IDENTIFIER=sshd-session".to_string(),
        "-o".to_string(),
        "json".to_string(),
    ]
}

/// One journalctl read, byte-capped.
struct ExecOutput {
    stdout: Vec<u8>,
    stdout_truncated: bool,
}

/// Runs one journalctl argv (vector exec, no shell) with the hard
/// timeout and the caller's stdout cap. Every failure is a sanitized
/// reason class; raw stderr never leaves this function.
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
fn run_journalctl(
    journalctl_path: &Path,
    argv: &[String],
    stdout_cap: usize,
) -> Result<ExecOutput, &'static str> {
    let mut child = std::process::Command::new(journalctl_path)
        .args(argv)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => REASON_BINARY_MISSING,
            std::io::ErrorKind::PermissionDenied => REASON_PERMISSION_DENIED,
            _ => REASON_EXEC_FAILED,
        })?;

    let stdout = child.stdout.take().ok_or(REASON_EXEC_FAILED)?;
    let stderr = child.stderr.take().ok_or(REASON_EXEC_FAILED)?;
    let out_reader = std::thread::spawn(move || read_capped(stdout, stdout_cap));
    let err_reader = std::thread::spawn(move || read_capped(stderr, MAX_STDERR_BYTES));

    let deadline = Instant::now() + JOURNALCTL_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_reader.join();
                    let _ = err_reader.join();
                    return Err(REASON_TIMEOUT);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(REASON_EXIT_STATUS);
            }
        }
    };

    let (stdout_bytes, stdout_truncated) = out_reader.join().unwrap_or_default();
    let (stderr_bytes, _) = err_reader.join().unwrap_or_default();
    if !status.success() {
        return Err(classify_failure(&stderr_bytes));
    }
    Ok(ExecOutput {
        stdout: stdout_bytes,
        stdout_truncated,
    })
}

/// Reads at most `cap` bytes; the flag says whether the stream had
/// more. Never blocks past the child's lifetime because the child is
/// waited (or killed) by the caller.
fn read_capped(mut pipe: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return (buf, false),
            Ok(n) => {
                let room = cap.saturating_sub(buf.len());
                if room == 0 {
                    return (buf, true);
                }
                let take = n.min(room);
                buf.extend_from_slice(&chunk[..take]);
                if take < n {
                    return (buf, true);
                }
            }
            Err(_) => return (buf, false),
        }
    }
}

/// Maps a non-zero exit to a sanitized reason class using a bounded
/// stderr head. The raw text is never stored or emitted.
fn classify_failure(stderr: &[u8]) -> &'static str {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if text.contains("permission denied") {
        REASON_PERMISSION_DENIED
    } else if text.contains("no journal files") || text.contains("failed to open journal") {
        REASON_JOURNAL_UNAVAILABLE
    } else {
        REASON_EXIT_STATUS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct VecSink {
        lines: Vec<String>,
    }

    impl AuditSink for VecSink {
        fn write_audit_line(&mut self, line: &str) -> std::io::Result<()> {
            self.lines.push(line.to_string());
            Ok(())
        }
    }

    #[test]
    fn poll_argv_is_fixed_and_filtered() {
        assert_eq!(
            poll_argv("s=abc"),
            vec![
                "--after-cursor=s=abc".to_string(),
                "SYSLOG_IDENTIFIER=sshd".to_string(),
                "SYSLOG_IDENTIFIER=sshd-session".to_string(),
                "-o".to_string(),
                "json".to_string(),
            ]
        );
    }

    #[test]
    fn seed_and_probe_argv_read_only_the_tail() {
        assert_eq!(seed_argv(), vec!["-n", "1", "-o", "json"]);
        assert_eq!(probe_argv("c"), vec!["--cursor=c", "-n", "1", "-o", "json"]);
    }

    #[test]
    fn config_rejects_relative_binary_path() {
        let mut config = SshJournalConfig::new("journalctl", "/tmp/cursor");
        assert!(config.validate().is_err());
        config.journalctl_path = PathBuf::from("/usr/bin/journalctl");
        assert!(config.validate().is_ok());
    }

    #[test]
    fn read_capped_reports_truncation() {
        let data = vec![b'x'; 10];
        assert_eq!(read_capped(&data[..], 100), (data.clone(), false));
        let (buf, truncated) = read_capped(&data[..], 4);
        assert_eq!(buf.len(), 4);
        assert!(truncated);
    }

    #[test]
    fn failure_classification_is_sanitized() {
        assert_eq!(
            classify_failure(b"journalctl: Permission denied"),
            REASON_PERMISSION_DENIED
        );
        assert_eq!(
            classify_failure(b"No journal files were found."),
            REASON_JOURNAL_UNAVAILABLE
        );
        assert_eq!(classify_failure(b"boom"), REASON_EXIT_STATUS);
    }

    #[test]
    fn vec_sink_records_lines() {
        let mut sink = VecSink::default();
        sink.write_audit_line("{}").unwrap();
        assert_eq!(sink.lines, vec!["{}".to_string()]);
    }
}
