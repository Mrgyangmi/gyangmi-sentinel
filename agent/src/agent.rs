//! The agent's main loop: heartbeat, tail logs, scan files, watch processes, send events.

use crate::client::{ApiError, Client, Policy};
use crate::config::{self, Config};
use crate::fim::Fim;
use crate::inventory::{self, Metrics};
use crate::process::ProcessWatcher;
use crate::spool::{self, Spool};
use crate::tail::Tailer;
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const STATE_FILE: &str = "state.json";
pub const POLICY_FILE: &str = "policy.json";
pub const SPOOL_FILE: &str = "spool.json";
/// Events per request (the server accepts up to 1000).
pub const BATCH: usize = 500;
/// Bytes of JSON per request, below the 1 MB limit of the bundled reverse proxy.
pub const BATCH_BYTES: usize = 900 * 1024;
const TICK: Duration = Duration::from_secs(2);
const READ_PER_TICK: usize = 1024 * 1024;
const MIN_BACKOFF: u64 = 5;
const MAX_BACKOFF: u64 = 300;

#[derive(Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub tailer: Tailer,
    #[serde(default)]
    pub fim: Fim,
}

pub struct Options {
    /// Run every collector once, send what was collected, and exit (for testing).
    pub once: bool,
    /// Read log files from the beginning the first time they are seen.
    pub from_start: bool,
}

fn now_rfc3339() -> String {
    crate::timefmt::now_rfc3339()
}

pub fn load_json<T: for<'de> Deserialize<'de> + Default>(path: &Path) -> T {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let text = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    config::write_private(path, &text)
}

pub fn load_policy(dir: &Path) -> Policy {
    std::fs::read_to_string(dir.join(POLICY_FILE))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

pub fn save_policy(dir: &Path, policy: &Policy) -> Result<(), String> {
    save_json(&dir.join(POLICY_FILE), policy)
}

/// One log line as an event for the server's `agent` normalizer.
pub fn log_event(line: &crate::tail::Line, path: &str, log_type: &str, observed: &str) -> Value {
    json!({
        "timestamp": observed,
        "message": line.text,
        "fields": {"kind": "log", "log_type": log_type, "path": path,
                   "inode": line.inode, "offset": line.offset},
    })
}

pub fn fields_event(fields: Value, observed: &str) -> Value {
    json!({"timestamp": observed, "fields": fields})
}

pub struct Agent {
    dir: PathBuf,
    client: Client,
    policy: Policy,
    state: State,
    spool: Spool,
    metrics: Metrics,
    processes: ProcessWatcher,
    backoff: u64,
}

#[derive(Debug, PartialEq)]
pub enum Stop {
    /// Asked to stop (Ctrl+C, SIGTERM) or `--once` finished.
    Done,
    /// The server refused the agent key: the endpoint was revoked or deleted.
    Revoked,
}

impl Agent {
    pub fn new(dir: &Path, cfg: &Config, opts: &Options) -> Self {
        let mut state: State = load_json(&dir.join(STATE_FILE));
        state.tailer.from_start = opts.from_start;
        Agent {
            dir: dir.to_path_buf(),
            client: Client::new(&cfg.server_url, Some(cfg.agent_key.clone())),
            policy: load_policy(dir),
            state,
            spool: Spool::open(dir.join(SPOOL_FILE), spool::DEFAULT_MAX_EVENTS),
            metrics: Metrics::new(),
            processes: ProcessWatcher::new(),
            backoff: 0,
        }
    }

    fn heartbeat(&mut self) -> Result<(), ApiError> {
        let resp = self.client.heartbeat(
            &inventory::inventory(),
            &self.metrics.collect(),
            self.spool.dropped,
        )?;
        if resp.policy != self.policy {
            info!("policy version {} received", resp.policy.version);
            self.policy = resp.policy;
            if let Err(e) = save_policy(&self.dir, &self.policy) {
                warn!("cannot save policy: {e}");
            }
        }
        Ok(())
    }

    fn tail_logs(&mut self) {
        let observed = now_rfc3339();
        let paths: Vec<String> = self
            .policy
            .log_files
            .iter()
            .map(|f| f.path.clone())
            .collect();
        self.state.tailer.retain(&paths);
        for lf in self.policy.log_files.clone() {
            match self.state.tailer.poll(&lf.path, READ_PER_TICK) {
                Ok(lines) => {
                    if !lines.is_empty() {
                        debug!("{}: {} new line(s)", lf.path, lines.len());
                    }
                    for line in &lines {
                        self.spool
                            .push(log_event(line, &lf.path, &lf.log_type, &observed));
                    }
                }
                Err(e) => debug!("cannot read {}: {e}", lf.path),
            }
        }
    }

    fn scan_files(&mut self) {
        let observed = now_rfc3339();
        let changes = self.state.fim.scan(&self.policy.fim_paths);
        if !changes.is_empty() {
            info!("file integrity: {} change(s)", changes.len());
        }
        for c in changes {
            self.spool.push(fields_event(c.to_fields(), &observed));
        }
    }

    fn watch_processes(&mut self) {
        let observed = now_rfc3339();
        for fields in self.processes.poll() {
            self.spool.push(fields_event(fields, &observed));
        }
    }

    /// Send queued events in batches. Returns the delay before the next attempt.
    fn flush(&mut self) -> Result<Duration, ApiError> {
        for _ in 0..20 {
            if self.spool.is_empty() {
                break;
            }
            let batch = self.spool.peek_bounded(BATCH, BATCH_BYTES);
            match self.client.send_events(&batch) {
                Ok(r) => {
                    if r.failed > 0 {
                        let first = r.failures.first().map(|f| f.reason.as_str()).unwrap_or("");
                        warn!(
                            "server rejected {} event(s) as invalid (first reason: {first})",
                            r.failed
                        );
                    }
                    debug!(
                        "sent {} event(s): {} accepted, {} duplicates",
                        batch.len(),
                        r.accepted,
                        r.duplicates
                    );
                    self.spool.confirm(batch.len());
                    self.backoff = 0;
                }
                Err(ApiError::Unauthorized) => return Err(ApiError::Unauthorized),
                Err(ApiError::RateLimited(s)) => return Ok(Duration::from_secs(s)),
                Err(ApiError::Http(code, body)) if (400..500).contains(&code) => {
                    // The batch itself is unacceptable; keeping it would block the queue forever.
                    warn!(
                        "server refused a batch of {} event(s) ({code}): {body}; dropping it",
                        batch.len()
                    );
                    self.spool.dropped += batch.len() as u64;
                    self.spool.confirm(batch.len());
                }
                Err(e) => {
                    self.backoff = (self.backoff * 2).clamp(MIN_BACKOFF, MAX_BACKOFF);
                    warn!(
                        "cannot send events ({e}); {} queued, retrying in {} s",
                        self.spool.len(),
                        self.backoff
                    );
                    return Ok(Duration::from_secs(self.backoff));
                }
            }
        }
        Ok(Duration::ZERO)
    }

    fn save(&mut self) {
        if let Err(e) = save_json(&self.dir.join(STATE_FILE), &self.state) {
            warn!("cannot save state: {e}");
        }
        if let Err(e) = self.spool.save() {
            warn!("cannot save queued events: {e}");
        }
    }

    pub fn run(&mut self, opts: &Options, stop: Arc<AtomicBool>) -> Stop {
        let start = Instant::now();
        let (mut next_hb, mut next_fim, mut next_proc, mut next_flush) =
            (start, start, start, start);
        let mut next_save = start + Duration::from_secs(10);
        loop {
            let now = Instant::now();
            if now >= next_hb {
                match self.heartbeat() {
                    Ok(()) => {
                        next_hb = now + Duration::from_secs(self.policy.heartbeat_seconds.max(5))
                    }
                    Err(ApiError::Unauthorized) => {
                        self.save();
                        return Stop::Revoked;
                    }
                    Err(e) => {
                        warn!("heartbeat failed: {e}");
                        next_hb =
                            now + Duration::from_secs(self.policy.heartbeat_seconds.clamp(5, 60));
                    }
                }
            }
            self.tail_logs();
            if now >= next_fim {
                self.scan_files();
                next_fim = now + Duration::from_secs(self.policy.fim_interval_seconds.max(30));
            }
            if now >= next_proc {
                self.watch_processes();
                next_proc = now + Duration::from_secs(self.policy.process_interval_seconds.max(10));
            }
            if now >= next_flush && !self.spool.is_empty() {
                match self.flush() {
                    Ok(delay) => next_flush = Instant::now() + delay,
                    Err(_) => {
                        self.save();
                        return Stop::Revoked;
                    }
                }
            }
            if opts.once || stop.load(Ordering::SeqCst) {
                self.save();
                return Stop::Done;
            }
            if now >= next_save {
                self.save();
                next_save = now + Duration::from_secs(10);
            }
            let wake = Instant::now() + TICK;
            while Instant::now() < wake {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }

    pub fn queued(&self) -> usize {
        self.spool.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tail::Line;

    #[test]
    fn log_event_shape_matches_the_server_contract() {
        let line = Line {
            text: "Failed password for root".into(),
            offset: 42,
            inode: 7,
        };
        let e = log_event(
            &line,
            "/var/log/auth.log",
            "linux_auth",
            "2026-12-12T10:00:00.000Z",
        );
        assert_eq!(e["fields"]["kind"], "log");
        assert_eq!(e["fields"]["log_type"], "linux_auth");
        assert_eq!(e["fields"]["offset"], 42);
        assert_eq!(e["message"], "Failed password for root");
        assert!(
            e.get("host").is_none(),
            "the server sets host from the enrolled endpoint"
        );
    }

    #[test]
    fn state_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = State::default();
        st.tailer.files.insert(
            "/x".into(),
            crate::tail::FileState {
                inode: 1,
                offset: 9,
                head: 0,
            },
        );
        save_json(&dir.path().join(STATE_FILE), &st).unwrap();
        let back: State = load_json(&dir.path().join(STATE_FILE));
        assert_eq!(back.tailer.files["/x"].offset, 9);
    }
}
