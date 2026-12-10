# nexora

Open-source Linux-first security agent and local security engine for Nexora.

> This repository contains a Rust workspace with a shared core library,
> a continuous monitoring daemon, and a CLI binary. The CLI implements
> three read-only detection reports: SSH brute-force detection (TASK-005),
> host-exposure inventory (TASK-007), and host-exposure summary (TASK-008).
> The daemon (TASK-009, TASK-010) performs periodic scanning of listening
> and outbound connections, tracks connection open/close deltas, evaluates
> policy rules, and emits JSONL events for SIEM integration. No protection,
> firewall, vulnerability, remediation, scoring, or AI behaviour — those
> belong to later roadmap phases.

## Workspace layout

- `crates/nexora-core` — shared core library: version and identifier,
  shared error contracts (TASK-003), SSH brute-force detection (TASK-005),
  host-exposure inventory parser and report builder (TASK-007),
  host-exposure summary (TASK-008), and continuous monitoring core
  (TASK-009: scanner, policy engine, JSONL serializer; TASK-010:
  connection tracker with delta events).
- `crates/nexorad` — continuous monitoring daemon. Scans `/proc/net`
  tables for listening and outbound connections, evaluates YAML policy
  rules, emits JSONL events to stdout or file. Supports configurable
  interval (10–3600s), SIGTERM graceful shutdown.
- `crates/nexora-cli` — CLI binary. Supports `--version` (`-V`),
  `--help` (`-h`), `detect-ssh-brute-force --log <path>` (TASK-005),
  `report-host-exposure` (TASK-007), and `report-host-exposure-summary [--top N]` (TASK-008).

## Detection report (TASK-005)

```sh
cargo run -p nexora-cli -- detect-ssh-brute-force --log /path/to/auth.log
```

Reads the operator-supplied log file line by line (streaming,
1 MiB per-line cap) and prints an exact, deterministic report to
stdout: the SSH sources with 5 or more failed-password events
(IPv4 only, no time window), ordered by count descending then
address ascending, plus the total lines read and the unparsed
failed-password line count. Usernames and log content are never
printed. Zero findings is a successful run (exit 0). A missing or
unreadable file exits 1 with `error: cannot read log file`; bad
arguments exit 2. The command is read-only, unprivileged, and
stateless: it writes nothing, needs no privilege, and starts no
daemon.

## Host exposure inventory report (TASK-007)

```sh
cargo run -p nexora-cli -- report-host-exposure
```

Reads the local socket tables (`/proc/net/tcp`, `/proc/net/tcp6`,
`/proc/net/udp`, `/proc/net/udp6`) line by line (streaming,
65,536-byte per-line cap) and resolves each socket's owner from
`/proc/<pid>/fd` and `/proc/<pid>/comm`, then prints an exact,
deterministic report to stdout: one line per (socket, process)
pair — `protocol local-address port pid process-name` — plus the
counts `sockets listed`, `sockets with unknown owner`, `lines read`,
and `unparsed socket lines`. Lines are ordered by protocol, local
address (byte order), port, then PID; unknown owners sort after
known owners. Only listening TCP sockets are listed (non-LISTEN
TCP lines count as unparsed); every bound UDP socket is listed.
An empty inventory is a successful run (exit 0). A missing or
unreadable socket table exits 1 with
`error: cannot read socket inventory`; exceeding any resource
limit (10,000 sockets, 10,000 report lines, 1,000,000 table lines,
10,000 processes, 100,000 file descriptors, or a 1 MiB report)
exits 1 with `error: socket inventory exceeds limits` and an empty
stdout — there is no partial report and no silent truncation. Bad
arguments exit 2.

The command is read-only, unprivileged, and stateless: it writes
nothing, needs no privilege, starts no daemon, and keeps no state
between runs. It is a point-in-time snapshot of the local host
only: it cannot block, allow, or close a socket, and it says
nothing about traffic or about sockets on other hosts. The process
name is a hint, not an identity — a process can change its name
after the report is taken, and a socket whose owner cannot be
resolved is listed as `unknown unknown` rather than guessed. A UDP
entry is a bound socket, not a listener. The report never includes
a UID, username, command line, environment, executable path, or
remote socket address.

Rust edition 2021, Cargo resolver 2, version 0.1.0, licence
MIT OR Apache-2.0. External dependencies: `serde_yaml` (config/rules),
`serde_json` (JSONL output), `ctrlc` (signal handling). `Cargo.lock` is checked in.

## Continuous monitoring daemon (TASK-009, TASK-010 delta events)

```sh
# Create config file
cat > /etc/nexora/config.yaml << 'EOF'
scan_interval_secs: 30
rules_path: "/etc/nexora/rules.yaml"
output_path: "/var/log/nexora/events.jsonl"
EOF

# Create rules file
cat > /etc/nexora/rules.yaml << 'EOF'
- id: "public-ssh"
  description: "SSH listening on public interface"
  match:
    type: "listen"
    protocol: ["tcp", "tcp6"]
    local_port: 22
    exposure_class: "public"
  severity: "high"
  tags: ["exposure", "ssh"]

- id: "c2-beacon"
  description: "Repeated outbound to same rare destination"
  match:
    type: "outbound"
    protocol: ["tcp"]
    remote_port: [443, 80, 8080, 8443]
    min_connections: 5
    window_seconds: 300
    unique_destinations: 1
  severity: "critical"
  tags: ["c2", "beacon"]
EOF

# Run daemon
cargo run -p nexorad -- --config /etc/nexora/config.yaml
```

The daemon runs foreground, scanning `/proc/net` tables every `scan_interval_secs`
(default 30s, range 10–3600s). Each scan:

1. **Host-exposure inventory** — listening TCP (state 0A/LISTEN) and bound UDP sockets
2. **Outbound connections** — TCP ESTABLISHED (state 01), active UDP (heuristic: tx/rx queue delta)
3. **Owner resolution** — maps socket inodes to PID and process name via `/proc/<pid>/fd`
   (listening sockets and outbound TCP connections)
4. **Connection delta** — the tracker diffs each scan's connection keys
   `(protocol, local/remote addr:port, inode)` against the previous scan and emits
   `connection_opened` when a key appears and `connection_closed` (with the last-seen
   context) when it disappears. First scan emits `opened` for every key; identity ignores
   tx/rx queue depths, so activity alone never produces a delta. At most 10,000 keys are
   tracked (LRU); keys aged out silently never produce a `connection_closed`.
5. **Policy evaluation** — counting/outbound rules (min_connections/window) still evaluate
   against the full current connection set on every scan; other rule types evaluate only
   against connections opened in this scan, so a long-lived listener produces one
   `policy_match`, not one per scan.
6. **Output** — emit order per scan is `connection_closed`, then `connection_opened`, then
   `policy_match`, then `scan_summary`. Output is JSONL to stdout (default) or file
   (`output_path`, append mode). A per-scan 1 MiB output cap drops the remainder of an
   oversized scan (one `warning: scan output truncated` line on stderr); the valid prefix
   is kept.

JSONL event schema (`policy_match` shown; `connection_opened`/`connection_closed` share the
same shape with their own `event_type`, closed events carry the last-seen connection):
```json
{
  "timestamp": "2026-12-08T10:30:45Z",
  "event_type": "policy_match",
  "rule_id": "public-ssh",
  "severity": "high",
  "context": {
    "protocol": "tcp",
    "local_addr": "0.0.0.0",
    "local_port": 22,
    "remote_addr": "0.0.0.0",
    "remote_port": 0,
    "pid": 1234,
    "comm": "sshd",
    "inode": 456789,
    "exposure_class": "public",
    "is_listen": true
  }
}
```

`scan_summary` is emitted once per successful scan (additive field):
```json
{
  "timestamp": "2026-12-08T10:31:15Z",
  "event_type": "scan_summary",
  "summary": {"connections": 42, "opened": 1, "closed": 0, "lines_read": 1204, "unparsed_lines": 3}
}
```

Signal handling: SIGINT/SIGTERM trigger graceful shutdown — flushes pending output, exits 0.

Constraints: unprivileged (reads `/proc` only), no network bind. Output file is opened
in append mode (external rotation). The 10,000-key tracker window silently ages out idle
keys (LRU) — forgetful continuation, see spec TASK-010; the per-scan 1 MiB output cap is
enforced. Known heuristic limitation: if the kernel reuses an inode for the same 5-tuple
within one scan interval, the delta misses that `opened`/`closed` pair.

## Operator temporary firewall block (TASK-011)

The first protective capability: an **operator-explicit** temporary `nft` block of one
`(source, protocol, port)` triple. Nothing blocks automatically — scans, rules, and
detections have no path to the apply operation. Expiry is kernel-enforced (`timeout`
on the set element), so it needs no living agent. All operations are confined to a
dedicated table `inet nexora`, chain `nexora_temporary` (priority -10, policy accept),
and concat set `blocked_pairs`; the default firewall policy is never touched.

Enabled only by administrator config (default off; detection-only mode needs no socket
and no privilege):

```yaml
ipc_socket_path: "/run/nexora/ipc.sock"   # unset = channel disabled
firewall_control_enabled: true            # default false: deny + audit everything
nft_path: "/usr/sbin/nft"                 # optional, default; PATH never consulted
```

The daemon holds `CAP_NET_ADMIN` as an ambient/file capability on its dedicated
account (D13-011; never root, never sudo/setuid). Callers authenticate from the
kernel (`SO_PEERCRED` at accept) and must be root or a member of the
`nexora-operators` group; policy is re-checked per request, default-deny. The flow
is fail-closed (AC13): an intent audit record is written **before** any `nft` exec
(a failed intent write means zero invocations), lockout sources (own addresses,
current SSH peers, loopback/link-local/multicast/reserved) are refused, every step
is read-back verified, and a post-apply audit failure rolls the element back.

```sh
# Block 203.0.113.7 -> tcp/22 for 1h (default), with audit reason
cargo run -p nexora-cli -- block --socket /run/nexora/ipc.sock \
  --source 203.0.113.7 --protocol tcp --port 22 --reason "brute force incident"

# Remove it early (element must exist; --duration 60..86400 on apply only)
cargo run -p nexora-cli -- unblock --socket /run/nexora/ipc.sock \
  --source 203.0.113.7 --protocol tcp --port 22 --reason "false positive"
```

Re-applying an existing triple refreshes its kernel timeout (deliberate, audited).
Removing a missing element is a clean audited failure. Replies are fixed strings
(`ok`, `request denied`, `invalid request`, `operation failed`) — never caller input.
Audit events (`firewall_applied_intent`, `firewall_applied`, `firewall_removed_intent`,
`firewall_removed`, `firewall_expired`, `firewall_failed`) carry `actor_uid`, source,
protocol, port, and duration in the JSONL stream. See `docs/spec-task-011.html`.

## Building

```sh
cargo build --workspace
```

## Testing

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace
```

## Developing

```sh
cargo run -p nexora-cli -- --version
cargo run -p nexora-cli -- --help
cargo run -p nexorad
```

Continuous integration runs the same four checks (format, Clippy,
test, build) on `ubuntu-24.04` for every push and pull request
(see `.github/workflows/ci.yml`).
