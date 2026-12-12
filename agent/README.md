# Gyangmi Sentinel agent

A small Rust program that runs on an endpoint you own or are authorized to monitor. It:

- tails the log files named in the server policy (auth, syslog, application logs) and sends each
  new line to the server, which parses it with the same normalizers as uploaded logs;
- watches files and directories for integrity changes (created, modified, deleted, permission or
  owner changes) with SHA-256 hashes;
- reports processes that started since the previous snapshot (name, PID, parent, user, command
  line; never memory contents);
- sends a heartbeat with inventory (OS, kernel, IP addresses) and health metrics.

It **never executes commands** from the server. The policy only changes what it reads.

## Build

Requires Rust 1.88 or newer (`rustup update stable`).

```bash
cd agent
cargo build --release
./target/release/gyangmi-agent --help
```

## Enroll and run

1. In the web UI, open **Endpoint Inventory → Create enrollment token** (Admin role). The token
   is shown once and is single-use by default.
2. On the endpoint:

```bash
sudo ./target/release/gyangmi-agent enroll --server https://sentinel.example.com --token gse_...
sudo ./target/release/gyangmi-agent run
```

For a lab where the server runs on the same machine over plain http, add `--allow-http` to
`enroll`. Plain http sends the agent key unencrypted, so use it only on a trusted network.

`gyangmi-agent status` shows the enrollment and queue without printing the key.

The agent keeps its key, policy, read positions and queued events in the state directory
(`$GYANGMI_AGENT_DIR`, else `~/.gyangmi-agent`, else `/var/lib/gyangmi-agent`) with owner-only
permissions. Events are queued on disk (up to 50,000) while the server is unreachable; when the
queue is full the oldest are dropped and the count is reported in the next heartbeat.

If the endpoint is revoked in the UI, the agent exits with code 2. Enroll again with a new token
and `--force`.

## Run as a service (Linux)

See [`packaging/gyangmi-agent.service`](packaging/gyangmi-agent.service) for a hardened systemd
unit and the install commands.

## Limits

- Linux is the primary target; macOS works for file integrity, processes and plain-text logs
  (macOS keeps most system logs in the unified log, which is not read). Windows is not supported yet.
- Log lines written and rotated away between two polls (2 s) can be missed.
- The first process snapshot after start is a baseline and is not reported.
- File integrity scans are bounded (20,000 files, depth 8, hashes up to 50 MB) and do not follow
  symbolic links.
