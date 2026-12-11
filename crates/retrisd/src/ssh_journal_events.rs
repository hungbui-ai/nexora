//! `ssh_auth_event` and SSH journal lifecycle events (TASK-013).
//!
//! One JSON object per line, appended to the TASK-009 audit stream
//! (mode 0600). The wire shape is deliberately small and additive to
//! the existing stream:
//!
//! ```json
//! {"timestamp":"2026-12-11T00:00:00Z","event_type":"ssh_auth_event",
//!  "context":{"source_ipv4":"203.0.113.7","result_class":"failed_password",
//!             "identifier":"sshd"}}
//! ```
//!
//! Privacy rules (ADR-005, minimal collection): the username is parsed
//! past to reach the source address and is never carried; no raw log
//! line is ever included; a lifecycle event carries a sanitized reason
//! class, never raw `journalctl` stderr.

use std::net::Ipv4Addr;

use serde::Serialize;

/// Audit event type for one classified failed SSH authentication.
pub const EVENT_AUTH: &str = "ssh_auth_event";
/// The journal source became unreadable.
pub const EVENT_SOURCE_UNAVAILABLE: &str = "ssh_source_unavailable";
/// The journal source became readable again.
pub const EVENT_SOURCE_AVAILABLE: &str = "ssh_source_available";
/// The persisted cursor no longer resolves (expired/vacuumed).
pub const EVENT_CURSOR_GAP: &str = "ssh_cursor_gap";
/// The persisted cursor file was unreadable or unparseable.
pub const EVENT_CURSOR_CORRUPT: &str = "ssh_cursor_corrupt";
/// The atomic cursor write failed; the cursor was not advanced.
pub const EVENT_CURSOR_WRITE_FAILED: &str = "ssh_cursor_write_failed";
/// The per-poll budget cut a batch short.
pub const EVENT_POLL_TRUNCATED: &str = "ssh_poll_truncated";

/// Sanitized reason classes carried by `ssh_source_unavailable`. These
/// are the only strings this module ever emits; raw stderr text is
/// never echoed into the audit stream.
pub const REASON_BINARY_MISSING: &str = "binary_missing";
/// The binary exists but cannot be executed by this account.
pub const REASON_PERMISSION_DENIED: &str = "permission_denied";
/// The process could not be spawned for another reason.
pub const REASON_EXEC_FAILED: &str = "exec_failed";
/// The subprocess exceeded the exec timeout and was killed.
pub const REASON_TIMEOUT: &str = "timeout";
/// The journal is unreadable or absent on this host.
pub const REASON_JOURNAL_UNAVAILABLE: &str = "journal_unavailable";
/// The subprocess exited non-zero for an unclassified reason.
pub const REASON_EXIT_STATUS: &str = "exit_status";

/// Classification of one failed SSH authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultClass {
    /// `Failed password for <user> from <IPv4> port <port> ssh2`.
    FailedPassword,
    /// `Failed password for invalid user <user> from <IPv4> ...`.
    InvalidUser,
}

impl ResultClass {
    /// The wire value (matches the serialized enum spelling).
    pub fn as_str(self) -> &'static str {
        match self {
            ResultClass::FailedPassword => "failed_password",
            ResultClass::InvalidUser => "invalid_user",
        }
    }
}

/// Event context. Fields are omitted when absent, so an auth event
/// carries exactly the three documented keys and a lifecycle event
/// carries only its own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SshContext {
    /// Canonical source IPv4 address (auth events only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ipv4: Option<String>,
    /// `failed_password` or `invalid_user` (auth events only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_class: Option<String>,
    /// Journal identifier: `sshd` or `sshd-session` (auth events only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    /// Sanitized reason class (lifecycle events only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Auth records dropped by the per-poll budget (truncation only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_count: Option<u64>,
}

/// One audit event for the TASK-009 JSONL stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SshEvent {
    /// ISO 8601 UTC timestamp, same format as the TASK-009 events.
    pub timestamp: String,
    /// Event type (one of the `EVENT_*` constants).
    pub event_type: &'static str,
    /// Event-specific context.
    pub context: SshContext,
}

impl SshEvent {
    /// One classified failed authentication.
    pub fn auth(
        timestamp: String,
        source_ipv4: Ipv4Addr,
        result_class: ResultClass,
        identifier: &str,
    ) -> Self {
        Self {
            timestamp,
            event_type: EVENT_AUTH,
            context: SshContext {
                source_ipv4: Some(source_ipv4.to_string()),
                result_class: Some(result_class.as_str().to_string()),
                identifier: Some(identifier.to_string()),
                ..SshContext::default()
            },
        }
    }

    /// A lifecycle event with a sanitized reason class.
    pub fn lifecycle(timestamp: String, event_type: &'static str, reason: &str) -> Self {
        Self {
            timestamp,
            event_type,
            context: SshContext {
                reason: Some(reason.to_string()),
                ..SshContext::default()
            },
        }
    }

    /// `ssh_poll_truncated` with the number of dropped auth records.
    pub fn truncated(timestamp: String, dropped_count: u64) -> Self {
        Self {
            timestamp,
            event_type: EVENT_POLL_TRUNCATED,
            context: SshContext {
                dropped_count: Some(dropped_count),
                ..SshContext::default()
            },
        }
    }

    /// Serializes the event as one JSON line body (no newline).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_event_carries_exactly_three_context_keys() {
        let event = SshEvent::auth(
            "2026-12-11T00:00:00Z".to_string(),
            "203.0.113.7".parse().unwrap(),
            ResultClass::InvalidUser,
            "sshd-session",
        );
        let json = event.to_json().unwrap();
        assert_eq!(
            json,
            concat!(
                r#"{"timestamp":"2026-12-11T00:00:00Z","event_type":"ssh_auth_event","#,
                r#""context":{"source_ipv4":"203.0.113.7","result_class":"invalid_user","#,
                r#""identifier":"sshd-session"}}"#
            )
        );
    }

    #[test]
    fn lifecycle_event_carries_only_its_reason() {
        let event = SshEvent::lifecycle(
            "2026-12-11T00:00:00Z".to_string(),
            EVENT_SOURCE_UNAVAILABLE,
            REASON_PERMISSION_DENIED,
        );
        let json = event.to_json().unwrap();
        assert_eq!(
            json,
            concat!(
                r#"{"timestamp":"2026-12-11T00:00:00Z","#,
                r#""event_type":"ssh_source_unavailable","#,
                r#""context":{"reason":"permission_denied"}}"#
            )
        );
    }

    #[test]
    fn truncation_event_carries_dropped_count() {
        let event = SshEvent::truncated("2026-12-11T00:00:00Z".to_string(), 7);
        let json = event.to_json().unwrap();
        assert!(json.contains(r#""event_type":"ssh_poll_truncated""#));
        assert!(json.contains(r#""dropped_count":7"#));
    }

    #[test]
    fn result_class_wire_values_are_stable() {
        assert_eq!(ResultClass::FailedPassword.as_str(), "failed_password");
        assert_eq!(ResultClass::InvalidUser.as_str(), "invalid_user");
    }
}
