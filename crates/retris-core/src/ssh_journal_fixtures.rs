//! Synthetic SSH journal fixtures (TASK-013).
//!
//! Hand-written `journalctl -o json` records and sshd message shapes,
//! used by the TASK-013 parser and poll tests. There are no live
//! captures: every fixture is synthetic, so no real host's usernames,
//! addresses, or journal identifiers are carried in the repository.
//!
//! The fixture set is also the parity oracle for AC6: each message
//! declares the class the TASK-013 classifier must produce, and
//! [`task_005_counts_as_event`] answers the same question with the
//! TASK-005 detector, so a test can assert the two agree.
//!
//! Test-only. The module is compiled for this crate's own tests and
//! for the `retrisd` integration tests via the `test-fixtures` feature;
//! a release build does not contain it.

use crate::detection::count_failed_passwords;

/// What the TASK-013 classifier must produce for a fixture message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureClass {
    /// `failed_password`.
    FailedPassword,
    /// `invalid_user`.
    InvalidUser,
    /// Not a failed-password event (ignored or out of scope).
    NotAnEvent,
}

/// One synthetic sshd message and its expected classification.
#[derive(Debug, Clone, Copy)]
pub struct SshJournalFixture {
    /// Stable fixture name used in assertion messages.
    pub name: &'static str,
    /// The sshd `MESSAGE` text.
    pub message: &'static str,
    /// Expected TASK-013 result.
    pub class: FixtureClass,
    /// Expected canonical source address, if the fixture is an event.
    pub source: Option<&'static str>,
}

/// The fixture set: positive failed-password shapes, the invalid-user
/// shape, attacker-influenced usernames, and the shapes that must never
/// be emitted.
pub const FIXTURES: &[SshJournalFixture] = &[
    SshJournalFixture {
        name: "failed_password_root",
        message: "Failed password for root from 203.0.113.7 port 22 ssh2",
        class: FixtureClass::FailedPassword,
        source: Some("203.0.113.7"),
    },
    SshJournalFixture {
        name: "failed_password_syslog_prefixed",
        message: "Nov 22 10:00:00 myhost sshd[1234]: Failed password for root from 203.0.113.7 port 22 ssh2",
        class: FixtureClass::FailedPassword,
        source: Some("203.0.113.7"),
    },
    SshJournalFixture {
        name: "failed_password_leading_zero_octets",
        message: "Failed password for root from 203.0.113.007 port 22 ssh2",
        class: FixtureClass::FailedPassword,
        source: Some("203.0.113.7"),
    },
    SshJournalFixture {
        name: "failed_password_username_decoy",
        message: "Failed password for evil from 198.51.100.99 from 203.0.113.7 port 22 ssh2",
        class: FixtureClass::FailedPassword,
        source: Some("203.0.113.7"),
    },
    SshJournalFixture {
        name: "invalid_user_admin",
        message: "Failed password for invalid user admin from 203.0.113.7 port 22 ssh2",
        class: FixtureClass::InvalidUser,
        source: Some("203.0.113.7"),
    },
    SshJournalFixture {
        name: "invalid_user_decoy_username",
        message: "Failed password for invalid user evil from 198.51.100.99 from 203.0.113.7 port 22 ssh2",
        class: FixtureClass::InvalidUser,
        source: Some("203.0.113.7"),
    },
    SshJournalFixture {
        name: "accepted_password",
        message: "Accepted password for root from 203.0.113.7 port 22 ssh2",
        class: FixtureClass::NotAnEvent,
        source: None,
    },
    SshJournalFixture {
        name: "accepted_publickey",
        message: "Accepted publickey for root from 203.0.113.7 port 22 ssh2: ED25519 SHA256:AAAA",
        class: FixtureClass::NotAnEvent,
        source: None,
    },
    SshJournalFixture {
        name: "keyboard_interactive_failed",
        message: "Failed keyboard-interactive/pam for root from 203.0.113.7 port 22 ssh2",
        class: FixtureClass::NotAnEvent,
        source: None,
    },
    SshJournalFixture {
        name: "ipv6_source",
        message: "Failed password for root from 2001:db8::1 port 22 ssh2",
        class: FixtureClass::NotAnEvent,
        source: None,
    },
    SshJournalFixture {
        name: "truncated_missing_suffix",
        message: "Failed password for root from 203.0.113.7 port 22",
        class: FixtureClass::NotAnEvent,
        source: None,
    },
    SshJournalFixture {
        name: "connection_closed",
        message: "Connection closed by 203.0.113.7 port 22 [preauth]",
        class: FixtureClass::NotAnEvent,
        source: None,
    },
];

/// Builds one `journalctl -o json` line. `message` is escaped; the
/// fixtures carry no quotes or control characters, but the builder is
/// correct for arbitrary input so a test can pass hostile text.
pub fn journal_json_line(cursor: &str, seqnum: u64, identifier: &str, message: &str) -> String {
    format!(
        concat!(
            r#"{{"__CURSOR":"{}","__SEQNUM":{},"__SEQNUM_ID":"{}","#,
            r#""SYSLOG_IDENTIFIER":"{}","MESSAGE":"{}"}}"#
        ),
        escape_json(cursor),
        seqnum,
        SEQNUM_ID,
        escape_json(identifier),
        escape_json(message)
    )
}

/// A stable synthetic seqnum id (not a real journal's).
pub const SEQNUM_ID: &str = "00000000000000000000000000000000";

/// Minimal JSON string escaping for the fixture builder.
pub fn escape_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// TASK-005 parity oracle: would the shipped detector count this
/// message as a failed-password event? Five identical lines reach the
/// detection threshold, so a non-empty finding set means "event".
pub fn task_005_counts_as_event(message: &str) -> bool {
    let lines = std::iter::repeat_n(message, 5);
    let (findings, _) = count_failed_passwords(lines);
    !findings.is_empty()
}

/// TASK-005 source address for a message, if it is an event.
pub fn task_005_source(message: &str) -> Option<String> {
    let lines = std::iter::repeat_n(message, 5);
    let (findings, _) = count_failed_passwords(lines);
    findings.first().map(|f| f.source.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_fixture_matches_the_task_005_oracle() {
        for fixture in FIXTURES {
            let is_event = fixture.class != FixtureClass::NotAnEvent;
            assert_eq!(
                task_005_counts_as_event(fixture.message),
                is_event,
                "TASK-005 disagrees on fixture {}",
                fixture.name
            );
            if let Some(source) = fixture.source {
                assert_eq!(
                    task_005_source(fixture.message).as_deref(),
                    Some(source),
                    "TASK-005 source differs for {}",
                    fixture.name
                );
            }
        }
    }

    #[test]
    fn json_builder_escapes_hostile_text() {
        let line = journal_json_line("c", 1, "sshd", "quote\" newline\n slash\\");
        assert!(line.contains(r#"quote\" newline\n slash\\"#));
    }

    #[test]
    fn json_builder_is_valid_json() {
        // No serde_json here (retris-core has no JSON dependency); the
        // shape is asserted literally instead.
        let line = journal_json_line("s=abc;i=1", 7, "sshd-session", "Failed password for x");
        assert!(line.starts_with(r#"{"__CURSOR":"s=abc;i=1","__SEQNUM":7,"#));
        assert!(line.contains(r#""SYSLOG_IDENTIFIER":"sshd-session""#));
        assert!(line.ends_with('}'));
    }
}
