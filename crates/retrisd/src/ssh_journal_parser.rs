//! Bounded parser for `journalctl -o json` lines (TASK-013).
//!
//! Journal output is untrusted input: any local process can write to
//! the journal, and a hostile message can contain any bytes. The
//! parser therefore never panics, never allocates beyond a cap, and
//! never interprets more than the fields it needs:
//!
//! - `__CURSOR` — the resume position (validated, bounded);
//! - `SYSLOG_IDENTIFIER` — `sshd` or `sshd-session`;
//! - `MESSAGE` — classified with the TASK-005 rule below.
//!
//! Every other field is ignored and never copied. The raw journal line
//! is never carried past this module: the audit stream gets a derived
//! event only.
//!
//! ## Classification rule (identical to TASK-005)
//!
//! A message is a failed-password event if and only if (a) it contains
//! the substring `Failed password for `; (b) the last occurrence of
//! ` from ` after that substring is followed by a token that parses as
//! an IPv4 address; and (c) the remainder of the message after that
//! token is exactly ` port ` followed by one or more ASCII digits that
//! parse as a `u16`, followed by ` ssh2`, and the message ends there.
//!
//! The last-occurrence rule and the suffix anchor exist because the
//! username is attacker-influenced: a username containing
//! ` from 198.51.100.99` must not misattribute the event.
//!
//! The result class is taken from the marker remainder: an
//! `invalid user ` prefix → [`ResultClass::InvalidUser`], otherwise
//! [`ResultClass::FailedPassword`]. Anything else — including `Accepted`
//! (successful-login) records, which are out of scope — is
//! [`LineKind::Ignored`] and is not emitted.

use std::net::Ipv4Addr;

use serde_json::Value;

use crate::cursor_store::CURSOR_MAX_BYTES;
use crate::ssh_journal_events::ResultClass;

/// Maximum accepted length of one journalctl JSON line, in bytes. Same
/// 1 MiB discipline as the TASK-005 line cap: a longer record is never
/// an event (it is counted as unparsed).
pub const MAX_JOURNAL_RECORD_BYTES: usize = 1_048_576;

/// The substring that marks a failed-password journal message.
const MARKER: &str = "Failed password for ";
/// The prefix that distinguishes an invalid-user attempt.
const INVALID_USER: &str = "invalid user ";

/// What one journal line parses to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineKind {
    /// A classified failed authentication with everything needed to
    /// emit an `ssh_auth_event`.
    Auth {
        /// Resume cursor of this record.
        cursor: String,
        /// `sshd` or `sshd-session`.
        identifier: String,
        /// Failure class.
        class: ResultClass,
        /// Canonical source IPv4 address.
        source: Ipv4Addr,
    },
    /// A well-formed record that carries no failed authentication
    /// (for example an `Accepted` line). Consumed, never emitted.
    Ignored {
        /// Resume cursor of this record (records are consumed even
        /// when they are not emitted).
        cursor: String,
    },
    /// A record that could not be used: invalid JSON, missing or
    /// mistyped required fields, or over the size cap. Counted.
    Unparsed,
}

/// Parses one `-o json` line.
pub fn parse_line(line: &str) -> LineKind {
    if line.len() > MAX_JOURNAL_RECORD_BYTES {
        return LineKind::Unparsed;
    }
    let value: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => return LineKind::Unparsed,
    };
    let Some(cursor) = cursor_of(&value) else {
        return LineKind::Unparsed;
    };
    let Some(identifier) = value.get("SYSLOG_IDENTIFIER").and_then(Value::as_str) else {
        return LineKind::Unparsed;
    };
    if !is_ssh_identifier(identifier) {
        return LineKind::Ignored { cursor };
    }
    let Some(message) = value.get("MESSAGE").and_then(Value::as_str) else {
        // Binary or structured messages carry no sshd text.
        return LineKind::Ignored { cursor };
    };
    match classify_full(message) {
        Some((class, source)) => LineKind::Auth {
            cursor,
            identifier: identifier.to_string(),
            class,
            source,
        },
        None => LineKind::Ignored { cursor },
    }
}

/// Extracts the `__CURSOR` from one journal line without classifying
/// it. Used by the seed and cursor-resolvability reads.
pub fn parse_cursor(line: &str) -> Option<String> {
    if line.len() > MAX_JOURNAL_RECORD_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(line).ok()?;
    cursor_of(&value)
}

/// Returns the validated `__CURSOR` of a parsed record.
fn cursor_of(value: &Value) -> Option<String> {
    let raw = value.get("__CURSOR").and_then(Value::as_str)?;
    if raw.is_empty() || raw.len() > CURSOR_MAX_BYTES {
        return None;
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(raw.to_string())
}

/// True for the two journal identifiers in scope.
fn is_ssh_identifier(identifier: &str) -> bool {
    identifier == "sshd" || identifier == "sshd-session"
}

/// Classifies one sshd message. `None` means "not a failed-password
/// event"; see the module docs for the exact rule.
pub fn classify_message(message: &str) -> Option<ResultClass> {
    classify_full(message).map(|(class, _)| class)
}

/// Classifies one sshd message and returns its source address.
fn classify_full(message: &str) -> Option<(ResultClass, Ipv4Addr)> {
    let marker_at = message.find(MARKER)?;
    let after_marker = &message[marker_at + MARKER.len()..];
    let class = if after_marker.starts_with(INVALID_USER) {
        ResultClass::InvalidUser
    } else {
        ResultClass::FailedPassword
    };
    let relative = after_marker.rfind(" from ")?;
    let after_from = &after_marker[relative + " from ".len()..];
    let token_end = after_from
        .find(|c: char| c.is_whitespace())
        .unwrap_or(after_from.len());
    let token = &after_from[..token_end];
    let remainder = &after_from[token_end..];
    let source = parse_ipv4(token)?;
    let rest = remainder.strip_prefix(" port ")?;
    let digit_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_len == 0 {
        return None;
    }
    if rest[..digit_len].parse::<u16>().is_err() {
        return None;
    }
    if &rest[digit_len..] != " ssh2" {
        return None;
    }
    Some((class, source))
}

/// The source address of a classified message, or `None`.
pub fn source_of(message: &str) -> Option<Ipv4Addr> {
    classify_full(message).map(|(_, source)| source)
}

/// Parses a token as an IPv4 address: exactly four parts, each one to
/// three ASCII digits, each a `u8`. Returns the canonical address
/// (leading zeros removed).
fn parse_ipv4(token: &str) -> Option<Ipv4Addr> {
    let mut parts = token.split('.');
    let a = parse_octet(parts.next()?)?;
    let b = parse_octet(parts.next()?)?;
    let c = parse_octet(parts.next()?)?;
    let d = parse_octet(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::new(a, b, c, d))
}

/// Parses one IPv4 octet: one to three ASCII digits, value 0–255.
fn parse_octet(part: &str) -> Option<u8> {
    if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u8>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(identifier: &str, message: &str) -> String {
        format!(
            r#"{{"__CURSOR":"s=abc;i=1;b=def","__SEQNUM":42,"SYSLOG_IDENTIFIER":"{identifier}","MESSAGE":"{message}"}}"#
        )
    }

    fn ignored(cursor: &str) -> LineKind {
        LineKind::Ignored {
            cursor: cursor.to_string(),
        }
    }

    #[test]
    fn parses_failed_password_record() {
        let line = record(
            "sshd",
            "Failed password for root from 203.0.113.7 port 22 ssh2",
        );
        assert_eq!(
            parse_line(&line),
            LineKind::Auth {
                cursor: "s=abc;i=1;b=def".to_string(),
                identifier: "sshd".to_string(),
                class: ResultClass::FailedPassword,
                source: "203.0.113.7".parse().unwrap(),
            }
        );
    }

    #[test]
    fn parses_invalid_user_record() {
        let line = record(
            "sshd-session",
            "Failed password for invalid user admin from 203.0.113.7 port 22 ssh2",
        );
        match parse_line(&line) {
            LineKind::Auth {
                class,
                identifier,
                source,
                ..
            } => {
                assert_eq!(class, ResultClass::InvalidUser);
                assert_eq!(identifier, "sshd-session");
                assert_eq!(source, "203.0.113.7".parse::<Ipv4Addr>().unwrap());
            }
            other => panic!("expected auth, got {other:?}"),
        }
    }

    #[test]
    fn accepted_records_are_ignored_but_consumed() {
        let line = record(
            "sshd",
            "Accepted password for root from 203.0.113.7 port 22 ssh2",
        );
        assert_eq!(parse_line(&line), ignored("s=abc;i=1;b=def"));
    }

    #[test]
    fn unrelated_messages_are_ignored() {
        for message in [
            "Connection closed by 203.0.113.7 port 22 [preauth]",
            "Server listening on 0.0.0.0 port 22.",
            "",
        ] {
            assert_eq!(
                parse_line(&record("sshd", message)),
                ignored("s=abc;i=1;b=def")
            );
        }
    }

    #[test]
    fn other_identifiers_are_ignored() {
        assert_eq!(
            parse_line(&record(
                "sudo",
                "Failed password for root from 1.2.3.4 port 22 ssh2"
            )),
            ignored("s=abc;i=1;b=def")
        );
    }

    #[test]
    fn invalid_json_and_missing_fields_are_unparsed() {
        assert_eq!(parse_line("not json"), LineKind::Unparsed);
        assert_eq!(parse_line("{}"), LineKind::Unparsed);
        assert_eq!(
            parse_line(r#"{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"x"}"#),
            LineKind::Unparsed
        );
        assert_eq!(
            parse_line(r#"{"__CURSOR":"c","MESSAGE":"x"}"#),
            LineKind::Unparsed
        );
    }

    #[test]
    fn non_string_message_is_ignored() {
        let line = r#"{"__CURSOR":"c","SYSLOG_IDENTIFIER":"sshd","MESSAGE":[70,65,73,76]}"#;
        assert_eq!(parse_line(line), ignored("c"));
    }

    #[test]
    fn overlong_line_is_unparsed() {
        let line = "x".repeat(MAX_JOURNAL_RECORD_BYTES + 1);
        assert_eq!(parse_line(&line), LineKind::Unparsed);
    }

    #[test]
    fn classification_matches_task_005_shapes() {
        let cases: &[(&str, Option<ResultClass>)] = &[
            (
                "Failed password for root from 203.0.113.7 port 22 ssh2",
                Some(ResultClass::FailedPassword),
            ),
            (
                "Nov 22 10:00:00 myhost sshd[1]: Failed password for root from 203.0.113.7 port 22 ssh2",
                Some(ResultClass::FailedPassword),
            ),
            (
                "Failed password for invalid user admin from 203.0.113.7 port 22 ssh2",
                Some(ResultClass::InvalidUser),
            ),
            (
                "Failed password for x from 9.9.9.9 port 22 ssh2 from 203.0.113.7 port 22 ssh2",
                Some(ResultClass::FailedPassword),
            ),
            ("Failed password for root from 203.0.113.7 port 22", None),
            ("Failed password for root from 203.0.113.7 port 22 ssh1", None),
            ("Failed password for root from 2001:db8::1 port 22 ssh2", None),
            ("Failed password for ", None),
            ("Accepted password for root from 203.0.113.7 port 22 ssh2", None),
        ];
        for (message, expected) in cases {
            assert_eq!(classify_message(message), *expected, "{message}");
        }
    }

    #[test]
    fn source_is_the_last_from_token() {
        assert_eq!(
            source_of("Failed password for evil from 198.51.100.99 from 203.0.113.7 port 22 ssh2"),
            Some("203.0.113.7".parse().unwrap())
        );
    }

    #[test]
    fn cursor_extraction_validates() {
        assert_eq!(
            parse_cursor(&record("sshd", "x")).as_deref(),
            Some("s=abc;i=1;b=def")
        );
        assert_eq!(parse_cursor(r#"{"__CURSOR":"a b"}"#), None);
        assert_eq!(
            parse_cursor(&format!(
                r#"{{"__CURSOR":"{}"}}"#,
                "x".repeat(CURSOR_MAX_BYTES + 1)
            )),
            None
        );
    }
}
