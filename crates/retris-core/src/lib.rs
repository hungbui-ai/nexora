//! Shared core library for Retris.
//!
//! This crate exposes the workspace version, an identifier string,
//! the shared error/result contracts (TASK-003), the SSH
//! brute-force detection parser (TASK-005), the host exposure
//! inventory parser and aggregator (TASK-007), and the continuous
//! monitoring daemon core (TASK-009).
//!
//! The contract surface is re-exported at the crate root:
//! [`Error`], [`ErrorKind`], and [`Result`], plus [`VERSION`] and
//! [`identifier()`]. The detection surface is likewise re-exported
//! from [`detection`]: [`SSH_BRUTE_FORCE_THRESHOLD`],
//! [`SshBruteForceFinding`], [`BruteForceCounter`], and
//! [`count_failed_passwords`]. The exposure surface is likewise
//! re-exported from [`exposure`]: the resource-limit constants,
//! [`SocketProtocol`], [`SocketEntry`], [`OwnerPair`],
//! [`ReportOwner`], [`ReportLine`], [`AggregatedReport`],
//! [`parse_proc_net_line`], [`sanitise_comm`], [`aggregate`], and
//! [`render_report`]. The monitor surface is re-exported from
//! [`monitor`]: [`DaemonConfig`], [`PolicyRule`], [`PolicyEngine`],
//! [`ConnectionEntry`], [`ScanResult`], [`JsonlEvent`],
//! [`OwnerResolution`], [`scan_owners`], [`ConnectionTracker`],
//! [`Delta`], and [`MAX_TRACKED_CONNECTIONS`] (TASK-010). The
//! firewall surface is likewise re-exported from [`firewall`]:
//! [`BlockRequest`], [`BlockProtocol`], [`LockoutContext`], and the
//! nft argv builders/parsers (TASK-011).

pub mod detection;
pub mod error;
pub mod exposure;
pub mod firewall;
pub mod ipc;
pub mod monitor;
/// Synthetic SSH journal fixtures (TASK-013). Test-only: compiled for
/// this crate's tests and, via the `test-fixtures` feature, for the
/// `retrisd` integration tests. Not part of the product surface.
#[cfg(any(test, feature = "test-fixtures"))]
#[doc(hidden)]
pub mod ssh_journal_fixtures;

pub use detection::{
    count_failed_passwords, BruteForceCounter, SshBruteForceFinding, SSH_BRUTE_FORCE_THRESHOLD,
};
pub use error::{Error, ErrorKind, Result};
pub use exposure::{
    aggregate, build_report, build_summary, exposure_class, parse_proc_net_line, render_report,
    render_summary, sanitise_comm, AggregatedReport, ExposureClass, OwnerPair, ReportLine,
    ReportOwner, SocketEntry, SocketProtocol, SummaryLine, MAX_FDS_EXAMINED, MAX_PROCESSES_SCANNED,
    MAX_PROC_NET_LINE_BYTES, MAX_REPORT_BYTES, MAX_REPORT_LINES, MAX_SOCKET_ENTRIES,
    MAX_SOCKET_TABLE_LINES, SUMMARY_DEFAULT_TOP, SUMMARY_MAX_TOP,
};
pub use firewall::{
    add_element_argv, delete_element_argv, ensure_chain_argv, ensure_rule_argv, ensure_set_argv,
    ensure_table_argv, list_set_argv, list_table_argv, listed_contains, listed_contains_triple,
    parse_block_duration, parse_block_port, parse_block_source, parse_listed_elements,
    parse_own_ipv4_addrs, table_has_enforcement_rule, validate_block, BlockProtocol, BlockRequest,
    ListedElement, LockoutContext, DEFAULT_BLOCK_DURATION_SECS, MAX_BLOCK_DURATION_SECS,
    MAX_NFT_ELEMENTS, MAX_NFT_OUTPUT_BYTES, MIN_BLOCK_DURATION_SECS, NFT_CHAIN, NFT_SET, NFT_TABLE,
    PROD_NFT_PATH,
};
pub use ipc::{
    ack_message, decode_request, decode_response, encode_request, encode_response, validate_reason,
    FirewallOp, IpcError, OpResponse, Request, ACK_DENIED, ACK_FAILED, ACK_INVALID, ACK_OK,
    HEADER_LEN, MAX_REASON_CHARS, MAX_REQUEST_BYTES, OP_BLOCK_APPLY, OP_BLOCK_REMOVE,
    PROTOCOL_MAGIC, PROTOCOL_VERSION,
};
pub use monitor::{
    current_timestamp_pub, is_counting_rule, iso8601_pub, scan_connections, scan_owners,
    ConnectionEntry, ConnectionTracker, DaemonConfig, Delta, FirewallContext, JsonlContext,
    JsonlEvent, OwnerResolution, PolicyEngine, PolicyMatch, PolicyRule, ScanResult, ScanSummary,
    MAX_SCAN_OUTPUT_BYTES, MAX_TRACKED_CONNECTIONS,
};

/// The version of the Retris workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns an identifier string containing the crate name and version,
/// for example `"retris-core 0.1.0"`.
pub fn identifier() -> String {
    format!("retris-core {VERSION}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_starts_with_name_and_version() {
        assert!(identifier().starts_with("retris-core 0.1.0"));
    }

    #[test]
    fn version_has_three_dot_separated_parts() {
        assert_eq!(VERSION.split('.').count(), 3);
    }
}
