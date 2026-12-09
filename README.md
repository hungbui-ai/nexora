# nexora

Open-source Linux-first security agent and local security engine for Nexora.

> This repository contains a Rust workspace with a shared core library,
> a continuous monitoring daemon, and a CLI binary. The CLI implements
> three read-only detection reports: SSH brute-force detection (TASK-005),
> host-exposure inventory (TASK-007), and host-exposure summary (TASK-008).
> The daemon (TASK-009) performs periodic scanning of listening and
> outbound connections, evaluates policy rules, and emits JSONL events
> for SIEM integration. No protection, firewall, vulnerability, remediation,
> scoring, or AI behaviour — those belong to later roadmap phases.

## Workspace layout

- `crates/nexora-core` — shared core library: version and identifier,
  shared error contracts (TASK-003), SSH brute-force detection (TASK-005),
  host-exposure inventory parser and report builder (TASK-007),
  host-exposure summary (TASK-008), and continuous monitoring core
  (TASK-009: scanner, policy engine, JSONL serializer).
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

## Continuous monitoring daemon (TASK-009)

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
4. **Policy evaluation** — rules matched against connections produce `policy_match` JSONL events
5. **Output** — JSONL lines to stdout (default) or file (`output_path`)

JSONL event schema:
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

Rules DSL (YAML):
- `match.type`: `"listen"` or `"outbound"`
- `match.protocol`: array of `"tcp"`, `"tcp6"`, `"udp"`, `"udp6"` (default: all)
- `match.local_port`: exact port (listen)
- `match.local_port_range`: `[min, max]` inclusive (listen)
- `match.exposure_class`: `"any"` | `"loopback"` | `"private"` | `"public"` (listen)
- `match.owner`: `"known"` | `"unknown"` (listen)
- `match.remote_port`: array of ports (outbound)
- `match.min_connections`: minimum connections to same destination in window (outbound)
- `match.window_seconds`: time window for connection counting (outbound, default 300)
- `match.unique_destinations`: max unique destinations for beacon detection (outbound)
- `severity`: `"low"` | `"medium"` | `"high"` | `"critical"`
- `tags`: array of strings for categorization

Signal handling: SIGINT/SIGTERM trigger graceful shutdown — flushes pending output, exits 0.

Constraints: unprivileged (reads `/proc` only), no network bind. Output file is opened
in append mode (external rotation). ponytail: in-memory LRU window and per-scan 1 MiB
output cap from the spec are not yet enforced — socket-table caps from TASK-007 still
apply (fail-fast on oversized inventory).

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
