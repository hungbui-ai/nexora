//! Operator-approved temporary firewall block (TASK-011).
//!
//! Pure validation, nft argv construction, and read-back parsing.
//! No I/O, no process execution: the daemon owns exec, timeouts,
//! and audit ordering. The operator command never blocks
//! automatically — policy/scans have no path to these types.

use std::net::Ipv4Addr;

use crate::error::{Error, Result};

/// Kernel timeout bounds for one block element, in seconds.
/// Every block carries `timeout <duration>`; expiry is
/// kernel-enforced and needs no living agent.
pub const MIN_BLOCK_DURATION_SECS: u64 = 60;
/// Default block duration (1 hour) when the operator omits it.
pub const DEFAULT_BLOCK_DURATION_SECS: u64 = 3600;
/// Hard maximum block duration (24 hours).
pub const MAX_BLOCK_DURATION_SECS: u64 = 86_400;

/// Exec output cap (1 MiB read into memory) and read-back element
/// cap for the nft backend; exceedance is failure.
pub const MAX_NFT_OUTPUT_BYTES: usize = 1_048_576;
/// Maximum elements trusted from one read-back listing.
pub const MAX_NFT_ELEMENTS: usize = 10_000;

/// Production nft path. PATH is never consulted; tests inject a
/// fake-harness stub path instead.
pub const PROD_NFT_PATH: &str = "/usr/sbin/nft";

/// The dedicated table, chain, and set names. All argv is confined
/// to these names; the default firewall policy is never touched.
pub const NFT_TABLE: &str = "nexora";
/// Input chain created by the daemon (policy accept, priority -10).
pub const NFT_CHAIN: &str = "nexora_temporary";
/// Concat set of timed (source, protocol, port) elements.
pub const NFT_SET: &str = "blocked_pairs";

/// Transport protocol of one block: TCP (6) or UDP (17) only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockProtocol {
    Tcp,
    Udp,
}

impl BlockProtocol {
    /// IANA protocol number used in the concat element.
    pub fn number(self) -> u8 {
        match self {
            BlockProtocol::Tcp => 6,
            BlockProtocol::Udp => 17,
        }
    }

    /// Name as rendered by `nft list` (`tcp` / `udp`).
    pub fn name(self) -> &'static str {
        match self {
            BlockProtocol::Tcp => "tcp",
            BlockProtocol::Udp => "udp",
        }
    }

    /// Parses the operator/CLI spelling (`tcp` or `udp` only).
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "tcp" => Ok(BlockProtocol::Tcp),
            "udp" => Ok(BlockProtocol::Udp),
            _ => Err(Error::usage("invalid protocol")),
        }
    }
}

/// One validated temporary block request: exactly one element
/// identity `(source, protocol, port)` plus its kernel timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRequest {
    /// Source IPv4 address to block.
    pub source: Ipv4Addr,
    /// TCP or UDP.
    pub protocol: BlockProtocol,
    /// Destination port (1–65535).
    pub port: u16,
    /// Kernel element timeout in seconds (60–86400).
    pub duration_secs: u64,
}

/// The lockout/context inputs a block request is checked against
/// before any mutation. Supplied by the daemon from the live
/// socket table and routing/host state, never from the
/// environment and never from the caller.
#[derive(Debug, Clone, Default)]
pub struct LockoutContext {
    /// Remote addresses of the operator's ESTABLISHED SSH sessions.
    pub ssh_peers: Vec<Ipv4Addr>,
    /// The host's own IPv4 addresses.
    pub own_addrs: Vec<Ipv4Addr>,
}

fn is_refused_address(source: Ipv4Addr, ctx: &LockoutContext) -> bool {
    // 0.0.0.0/8 (unspecified/software), 127.0.0.0/8 (loopback),
    // 169.254.0.0/16 (link-local), 224.0.0.0/4 (multicast),
    // 240.0.0.0/4 (reserved, incl. 255.255.255.255 broadcast).
    let [a, b, _, _] = source.octets();
    a == 0
        || a == 127
        || (a == 169 && b == 254)
        || a >= 224
        || ctx.ssh_peers.contains(&source)
        || ctx.own_addrs.contains(&source)
}

/// Validates one block request against ranges and the lockout
/// context. Documentation ranges (192.0.2.0/24, 198.51.100.0/24,
/// 203.0.113.0/24) and other global addresses are allowed.
pub fn validate_block(req: &BlockRequest, ctx: &LockoutContext) -> Result<()> {
    if req.port == 0 {
        return Err(Error::usage("invalid port"));
    }
    if !(MIN_BLOCK_DURATION_SECS..=MAX_BLOCK_DURATION_SECS).contains(&req.duration_secs) {
        return Err(Error::usage("invalid duration"));
    }
    if is_refused_address(req.source, ctx) {
        return Err(Error::usage("refusing to block this address"));
    }
    Ok(())
}

/// Parses the operator's `--source` spelling: strict dotted-quad
/// IPv4 only. `Ipv4Addr::from_str` already rejects hex/octal
/// forms, prefixes, and shell metacharacters.
pub fn parse_block_source(s: &str) -> Result<Ipv4Addr> {
    s.parse::<Ipv4Addr>()
        .map_err(|_| Error::usage("invalid source address"))
}

/// Parses the operator's `--port` spelling: decimal 1–65535 only
/// (no sign, no whitespace, no metacharacters).
pub fn parse_block_port(s: &str) -> Result<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::usage("invalid port"));
    }
    match s.parse::<u32>() {
        Ok(v) if (1..=65_535).contains(&v) => Ok(v as u16),
        _ => Err(Error::usage("invalid port")),
    }
}

/// Parses the operator's `--duration` spelling: decimal seconds
/// within 60–86400 only.
pub fn parse_block_duration(s: &str) -> Result<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::usage("invalid duration"));
    }
    match s.parse::<u64>() {
        Ok(v) if (MIN_BLOCK_DURATION_SECS..=MAX_BLOCK_DURATION_SECS).contains(&v) => Ok(v),
        _ => Err(Error::usage("invalid duration")),
    }
}

/// The element identity rendered inside `{ ... }`: `<src> . <proto> . <port>`.
fn element_key(req: &BlockRequest) -> String {
    format!("{} . {} . {}", req.source, req.protocol.number(), req.port)
}

/// Ensures table/chain/set exist. `add` is idempotent for tables,
/// chains, and sets (verified against nftables 1.1.6), so repeat
/// applies are no-ops here; the enforcement *rule* is not
/// idempotent and is handled separately via `ensure_rule_argv`.
pub fn ensure_table_argv() -> Vec<String> {
    vec![
        "add".into(),
        "table".into(),
        "inet".into(),
        NFT_TABLE.into(),
    ]
}

/// Ensures the input chain exists (policy accept; never changes
/// the default policy).
pub fn ensure_chain_argv() -> Vec<String> {
    vec![
        "add".into(),
        "chain".into(),
        "inet".into(),
        NFT_TABLE.into(),
        NFT_CHAIN.into(),
        "{ type filter hook input priority -10; policy accept; }".into(),
    ]
}

/// Ensures the concat timeout set exists.
pub fn ensure_set_argv() -> Vec<String> {
    vec![
        "add".into(),
        "set".into(),
        "inet".into(),
        NFT_TABLE.into(),
        NFT_SET.into(),
        "{ type ipv4_addr . inet_proto . inet_service; flags timeout; }".into(),
    ]
}

/// The single enforcement rule. Plain rules carry no timeout —
/// expiry lives on the elements. NOT idempotent: the daemon adds
/// it only when read-back shows it absent.
pub fn ensure_rule_argv() -> Vec<String> {
    vec![
        "add".into(),
        "rule".into(),
        "inet".into(),
        NFT_TABLE.into(),
        NFT_CHAIN.into(),
        "ip saddr . ip protocol . th dport @blocked_pairs drop".into(),
    ]
}

/// Adds (or refreshes, for an existing element) one timed block.
pub fn add_element_argv(req: &BlockRequest) -> Vec<String> {
    vec![
        "add".into(),
        "element".into(),
        "inet".into(),
        NFT_TABLE.into(),
        NFT_SET.into(),
        format!("{{ {} timeout {}s }}", element_key(req), req.duration_secs),
    ]
}

/// Deletes exactly one element triple. Deleting a missing element
/// exits non-zero in nft; the daemon treats that as an audited
/// failure (AC6), so callers read back first.
pub fn delete_element_argv(req: &BlockRequest) -> Vec<String> {
    vec![
        "delete".into(),
        "element".into(),
        "inet".into(),
        NFT_TABLE.into(),
        NFT_SET.into(),
        format!("{{ {} }}", element_key(req)),
    ]
}

/// Lists the set for read-back verification / residue reap.
pub fn list_set_argv() -> Vec<String> {
    vec![
        "list".into(),
        "set".into(),
        "inet".into(),
        NFT_TABLE.into(),
        NFT_SET.into(),
    ]
}

/// Lists the whole nexora table (enforcement-rule presence check
/// and pre-existing-element report on startup).
pub fn list_table_argv() -> Vec<String> {
    vec![
        "list".into(),
        "table".into(),
        "inet".into(),
        NFT_TABLE.into(),
    ]
}

/// True when `list table` output already contains the enforcement
/// rule (so the daemon must not add a duplicate).
pub fn table_has_enforcement_rule(list_output: &str) -> bool {
    list_output.contains(&format!("@{NFT_SET}"))
}

/// One element parsed back from `nft list set` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedElement {
    pub source: Ipv4Addr,
    pub protocol: BlockProtocol,
    pub port: u16,
    /// Timeout as rendered by nft (`timeout 1h`), when present.
    pub has_timeout: bool,
}

/// Parses `nft list set` output into elements. Each element is on
/// one `elements = { ... }` line: `<src> . <tcp|udp|6|17> . <port>`
/// optionally followed by `timeout <d>` / `expires <d>`. More
/// than [`MAX_NFT_ELEMENTS`] elements is a failure (backend
/// error), never partial trust.
pub fn parse_listed_elements(output: &str) -> Result<Vec<ListedElement>> {
    let mut out = Vec::new();
    for line in output.lines() {
        let Some(rest) = line.split("elements = {").nth(1) else {
            continue;
        };
        let inner = rest.split('}').next().unwrap_or("");
        for chunk in inner.split(',') {
            let chunk = chunk.trim();
            if chunk.is_empty() {
                continue;
            }
            let fields: Vec<&str> = chunk.split_whitespace().collect();
            if fields.len() < 5 || fields[1] != "." || fields[3] != "." {
                return Err(Error::internal("cannot parse nft output"));
            }
            let source: Ipv4Addr = fields[0]
                .parse()
                .map_err(|_| Error::internal("cannot parse nft output"))?;
            let protocol = match fields[2] {
                "tcp" | "6" => BlockProtocol::Tcp,
                "udp" | "17" => BlockProtocol::Udp,
                _ => return Err(Error::internal("cannot parse nft output")),
            };
            let port: u16 = fields[4]
                .parse()
                .map_err(|_| Error::internal("cannot parse nft output"))?;
            let has_timeout = fields.get(5) == Some(&"timeout");
            out.push(ListedElement {
                source,
                protocol,
                port,
                has_timeout,
            });
            if out.len() > MAX_NFT_ELEMENTS {
                return Err(Error::internal("cannot parse nft output"));
            }
        }
    }
    Ok(out)
}

/// True when the read-back listing contains exactly this triple
/// with a timeout (AC1 verification).
pub fn listed_contains(elements: &[ListedElement], req: &BlockRequest) -> bool {
    elements.iter().any(|e| {
        e.source == req.source && e.protocol == req.protocol && e.port == req.port && e.has_timeout
    })
}

/// True when the listing contains this triple at all (timeout or
/// not). Used by the remove path: existence decides between the
/// delete and the audited missing-element failure (AC6), and by
/// the re-block path to tell a refresh from a first apply.
pub fn listed_contains_triple(elements: &[ListedElement], req: &BlockRequest) -> bool {
    elements
        .iter()
        .any(|e| e.source == req.source && e.protocol == req.protocol && e.port == req.port)
}

/// Parses the host's own IPv4 addresses from `/proc/net/fib_trie`
/// `host LOCAL` leaves. fib_trie prints `-- <addr>` followed by a
/// `/N host LOCAL` line; the address is kept only when the next
/// `/`-line says `host LOCAL`. Pure text parsing, line-capped.
/// Malformed lines are skipped: a missing address only weakens
/// this one guard, and the other refused classes (loopback,
/// link-local, multicast, 0/8, current SSH peer) still apply.
pub fn parse_own_ipv4_addrs(fib_trie: &str) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    let mut pending: Option<Ipv4Addr> = None;
    for (i, line) in fib_trie.lines().enumerate() {
        if i >= 100_000 {
            break;
        }
        let t = line.trim();
        // fib_trie leaves look like `|-- <addr>`: the address is
        // the last whitespace token on a line starting with `|`.
        if t.starts_with('|') {
            pending = t
                .split_whitespace()
                .last()
                .and_then(|a| a.parse::<Ipv4Addr>().ok());
        } else if t.starts_with('/') {
            if t.contains("host LOCAL") {
                if let Some(addr) = pending.take() {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            } else {
                pending = None;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(source: &str, protocol: BlockProtocol, port: u16, secs: u64) -> BlockRequest {
        BlockRequest {
            source: source.parse().unwrap(),
            protocol,
            port,
            duration_secs: secs,
        }
    }

    fn ctx() -> LockoutContext {
        LockoutContext {
            ssh_peers: vec!["198.51.100.9".parse().unwrap()],
            own_addrs: vec!["192.0.2.5".parse().unwrap()],
        }
    }

    #[test]
    fn valid_request_passes() {
        assert!(validate_block(&req("203.0.113.7", BlockProtocol::Tcp, 22, 3600), &ctx()).is_ok());
        // documentation ranges are allowed; boundary durations pass
        assert!(validate_block(&req("192.0.2.9", BlockProtocol::Udp, 53, 60), &ctx()).is_ok());
        assert!(validate_block(
            &req("198.51.100.9", BlockProtocol::Tcp, 1, 86_400),
            &LockoutContext::default()
        )
        .is_ok());
    }

    #[test]
    fn refused_address_classes() {
        for bad in [
            "0.0.0.0",
            "0.1.2.3", // 0.0.0.0/8
            "127.0.0.1",
            "127.5.0.9",   // loopback
            "169.254.1.1", // link-local
            "224.0.0.1",
            "239.255.255.255", // multicast
            "240.0.0.1",
            "255.255.255.255", // reserved / broadcast
            "198.51.100.9",    // current SSH peer (in ctx)
            "192.0.2.5",       // host's own address (in ctx)
        ] {
            let r = req(bad, BlockProtocol::Tcp, 22, 3600);
            assert!(validate_block(&r, &ctx()).is_err(), "must refuse {bad}");
        }
    }

    #[test]
    fn refused_port_and_duration() {
        assert!(validate_block(&req("203.0.113.7", BlockProtocol::Tcp, 0, 3600), &ctx()).is_err());
        for secs in [0u64, 59, 86_401, u64::MAX] {
            assert!(
                validate_block(&req("203.0.113.7", BlockProtocol::Tcp, 22, secs), &ctx()).is_err(),
                "must refuse duration {secs}"
            );
        }
    }

    #[test]
    fn strict_parse_rejects_metacharacters() {
        for bad in [
            "1.2.3.4;rm",
            "1.2.3.4|cat",
            "$(id)",
            "1.2.3.4/32",
            " 1.2.3.4",
            "1.2.3.4 ",
            "0x01020304",
            "::1",
            "example.com",
            "",
        ] {
            assert!(parse_block_source(bad).is_err(), "source {bad:?}");
        }
        assert_eq!(
            parse_block_source("203.0.113.7").unwrap(),
            Ipv4Addr::new(203, 0, 113, 7)
        );
        for bad in [
            "22;id",
            "22|id",
            "-1",
            "+22",
            " 22",
            "22 ",
            "0",
            "65536",
            "99999999999999999999",
            "0x16",
            "",
        ] {
            assert!(parse_block_port(bad).is_err(), "port {bad:?}");
        }
        assert_eq!(parse_block_port("22").unwrap(), 22);
        assert_eq!(parse_block_port("65535").unwrap(), 65535);
        for bad in ["3600;id", "-60", "59", "86401", " 60", ""] {
            assert!(parse_block_duration(bad).is_err(), "duration {bad:?}");
        }
        assert_eq!(parse_block_duration("60").unwrap(), 60);
        assert_eq!(parse_block_duration("86400").unwrap(), 86_400);
        assert!(BlockProtocol::parse("tcp").is_ok());
        assert!(BlockProtocol::parse("udp").is_ok());
        for bad in ["TCP", "sctp", "6", "tcp;id", ""] {
            assert!(BlockProtocol::parse(bad).is_err(), "proto {bad:?}");
        }
    }

    #[test]
    fn argv_shapes_are_exact_and_confined() {
        let r = req("203.0.113.7", BlockProtocol::Tcp, 22, 3600);
        let add = add_element_argv(&r);
        assert_eq!(
            add,
            vec![
                "add",
                "element",
                "inet",
                "nexora",
                "blocked_pairs",
                "{ 203.0.113.7 . 6 . 22 timeout 3600s }"
            ]
        );
        assert_eq!(
            delete_element_argv(&r),
            vec![
                "delete",
                "element",
                "inet",
                "nexora",
                "blocked_pairs",
                "{ 203.0.113.7 . 6 . 22 }"
            ]
        );
        let u = req("203.0.113.7", BlockProtocol::Udp, 53, 60);
        assert_eq!(
            add_element_argv(&u)[5],
            "{ 203.0.113.7 . 17 . 53 timeout 60s }"
        );
        // every argv across the surface stays inside table inet nexora
        for argv in [
            ensure_table_argv(),
            ensure_chain_argv(),
            ensure_set_argv(),
            ensure_rule_argv(),
            add,
            list_set_argv(),
            list_table_argv(),
        ] {
            let joined = argv.join(" ");
            assert!(joined.contains("nexora"), "argv not confined: {joined}");
            assert!(
                !joined.contains("policy drop"),
                "argv must never change default policy: {joined}"
            );
            // ';' appears only inside the two fixed structural argv
            // (chain/set creation); element argv carries no separator.
            if joined.contains(';') {
                assert!(
                    joined.contains("policy accept") || joined.contains("flags timeout"),
                    "unexpected metachar: {joined}"
                );
            }
        }
        assert_eq!(
            ensure_chain_argv()[5],
            "{ type filter hook input priority -10; policy accept; }"
        );
        assert_eq!(
            ensure_rule_argv()[5],
            "ip saddr . ip protocol . th dport @blocked_pairs drop"
        );
    }

    const LIST_ONE: &str = "table inet nexora {\n\tset blocked_pairs {\n\t\ttype ipv4_addr . inet_proto . inet_service\n\t\tflags timeout\n\t\telements = { 203.0.113.7 . tcp . 22 timeout 1h expires 59m59s997ms }\n\t}\n}\n";
    const LIST_TWO: &str = "table inet nexora {\n\tset blocked_pairs {\n\t\ttype ipv4_addr . inet_proto . inet_service\n\t\tflags timeout\n\t\telements = { 203.0.113.7 . tcp . 22 timeout 1h expires 59m59s997ms, 198.51.100.3 . udp . 53 timeout 10m }\n\t}\n}\n";
    const LIST_EMPTY: &str = "table inet nexora {\n\tset blocked_pairs {\n\t\ttype ipv4_addr . inet_proto . inet_service\n\t\tflags timeout\n\t}\n}\n";

    #[test]
    fn parse_listed_elements_round_trip() {
        let one = parse_listed_elements(LIST_ONE).unwrap();
        assert_eq!(one.len(), 1);
        let r = req("203.0.113.7", BlockProtocol::Tcp, 22, 3600);
        assert!(listed_contains(&one, &r));
        let two = parse_listed_elements(LIST_TWO).unwrap();
        assert_eq!(two.len(), 2);
        assert!(listed_contains(
            &two,
            &req("198.51.100.3", BlockProtocol::Udp, 53, 600)
        ));
        assert!(!listed_contains(
            &two,
            &req("198.51.100.3", BlockProtocol::Tcp, 53, 600)
        ));
        assert!(parse_listed_elements(LIST_EMPTY).unwrap().is_empty());
        assert!(parse_listed_elements("garbage\n").unwrap().is_empty());
    }

    #[test]
    fn parse_listed_elements_rejects_garbage_and_overflow() {
        assert!(parse_listed_elements("elements = { not-an-ip . tcp . 22 }\n").is_err());
        assert!(parse_listed_elements("elements = { 203.0.113.7 . sctp . 22 }\n").is_err());
        let elem = "203.0.113.7 . tcp . 22 timeout 1h";
        let many = format!(
            "elements = {{ {} }}\n",
            vec![elem; MAX_NFT_ELEMENTS + 1].join(", ")
        );
        assert!(parse_listed_elements(&many).is_err());
    }

    #[test]
    fn numeric_proto_and_missing_timeout() {
        let out = "elements = { 203.0.113.7 . 6 . 22 }\n";
        let els = parse_listed_elements(out).unwrap();
        assert_eq!(els[0].protocol, BlockProtocol::Tcp);
        assert!(!els[0].has_timeout);
        assert!(!listed_contains(
            &els,
            &req("203.0.113.7", BlockProtocol::Tcp, 22, 3600)
        ));
    }

    #[test]
    fn table_has_enforcement_rule_detection() {
        let with = "chain nexora_temporary {\n\t\tip saddr . ip protocol . th dport @blocked_pairs drop\n\t}\n";
        assert!(table_has_enforcement_rule(with));
        assert!(!table_has_enforcement_rule("chain other {\n\t}\n"));
    }

    #[test]
    fn constants_match_spec_bounds() {
        assert_eq!(MIN_BLOCK_DURATION_SECS, 60);
        assert_eq!(DEFAULT_BLOCK_DURATION_SECS, 3600);
        assert_eq!(MAX_BLOCK_DURATION_SECS, 86_400);
        assert_eq!(MAX_NFT_OUTPUT_BYTES, 1_048_576);
        assert_eq!(MAX_NFT_ELEMENTS, 10_000);
        assert_eq!(PROD_NFT_PATH, "/usr/sbin/nft");
        assert_eq!(BlockProtocol::Tcp.number(), 6);
        assert_eq!(BlockProtocol::Udp.number(), 17);
    }

    #[test]
    fn parse_own_addrs_from_fib_trie() {
        let fib = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     +-- 10.90.1.0/24 2 1 2\n           +-- 10.90.1.0/26 2 0 2\n              |-- 10.90.1.0\n                 /24 link UNICAST\n              |-- 10.90.1.43\n                 /32 host LOCAL\n           |-- 10.90.1.255\n              /32 link BROADCAST\n     +-- 127.0.0.0/8 2 0 2\n        |-- 127.0.0.1\n           /32 host LOCAL\n";
        let own = parse_own_ipv4_addrs(fib);
        assert_eq!(
            own,
            vec![Ipv4Addr::new(10, 90, 1, 43), Ipv4Addr::new(127, 0, 0, 1)]
        );
        assert!(parse_own_ipv4_addrs("").is_empty());
        assert!(parse_own_ipv4_addrs("garbage\n").is_empty());
    }

    #[test]
    fn listed_contains_triple_ignores_timeout() {
        let els = parse_listed_elements("elements = { 203.0.113.7 . tcp . 22 }\n").unwrap();
        let r = req("203.0.113.7", BlockProtocol::Tcp, 22, 3600);
        assert!(listed_contains_triple(&els, &r));
        assert!(!listed_contains(&els, &r));
        assert!(!listed_contains_triple(
            &els,
            &req("203.0.113.8", BlockProtocol::Tcp, 22, 3600)
        ));
    }
}
