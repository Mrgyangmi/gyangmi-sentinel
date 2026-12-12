//! Bounded on-disk queue of events waiting to be sent, so a server outage or agent restart does
//! not lose them. When full, the oldest events are dropped and counted (reported in heartbeats).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;

pub const DEFAULT_MAX_EVENTS: usize = 50_000;

#[derive(Serialize, Deserialize, Default)]
struct Stored {
    dropped: u64,
    events: VecDeque<Value>,
}

pub struct Spool {
    path: PathBuf,
    max: usize,
    events: VecDeque<Value>,
    pub dropped: u64,
    dirty: bool,
}

impl Spool {
    pub fn open(path: PathBuf, max: usize) -> Self {
        let stored: Stored = fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        let mut spool = Spool {
            path,
            max,
            events: stored.events,
            dropped: stored.dropped,
            dirty: false,
        };
        spool.trim();
        spool
    }

    fn trim(&mut self) {
        while self.events.len() > self.max {
            self.events.pop_front();
            self.dropped += 1;
            self.dirty = true;
        }
    }

    pub fn push(&mut self, event: Value) {
        self.events.push_back(event);
        self.dirty = true;
        self.trim();
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// The oldest `n` events (not removed until `confirm`).
    #[cfg(test)]
    pub fn peek(&self, n: usize) -> Vec<Value> {
        self.peek_bounded(n, usize::MAX)
    }

    /// The oldest events, at most `n` of them and about `max_bytes` of JSON (always at least one).
    pub fn peek_bounded(&self, n: usize, max_bytes: usize) -> Vec<Value> {
        let mut out = Vec::new();
        let mut size = 0usize;
        for e in self.events.iter().take(n) {
            let len = serde_json::to_vec(e).map(|v| v.len() + 1).unwrap_or(0);
            if !out.is_empty() && size + len > max_bytes {
                break;
            }
            size += len;
            out.push(e.clone());
        }
        out
    }

    /// Remove the first `n` events after the server accepted them.
    pub fn confirm(&mut self, n: usize) {
        for _ in 0..n.min(self.events.len()) {
            self.events.pop_front();
        }
        self.dirty = true;
    }

    pub fn save(&mut self) -> Result<(), String> {
        if !self.dirty {
            return Ok(());
        }
        let stored = Stored {
            dropped: self.dropped,
            events: self.events.clone(),
        };
        let text = serde_json::to_vec(&stored).map_err(|e| e.to_string())?;
        crate::config::write_private(&self.path, &text)?;
        self.dirty = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bounded_persistent_and_ordered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.json");
        let mut s = Spool::open(path.clone(), 3);
        for i in 0..5 {
            s.push(json!({"n": i}));
        }
        assert_eq!(s.len(), 3);
        assert_eq!(s.dropped, 2);
        assert_eq!(s.peek(1)[0]["n"], 2, "oldest events were dropped");
        s.confirm(1);
        s.save().unwrap();
        let s2 = Spool::open(path, 3);
        assert_eq!(s2.len(), 2);
        assert_eq!(s2.dropped, 2);
        assert_eq!(s2.peek(5)[0]["n"], 3);
    }

    #[test]
    fn batches_are_bounded_by_size() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Spool::open(dir.path().join("s.json"), 100);
        for _ in 0..10 {
            s.push(json!({"m": "x".repeat(100)}));
        }
        assert_eq!(s.peek_bounded(100, 350).len(), 3);
        assert_eq!(
            s.peek_bounded(100, 1).len(),
            1,
            "one oversized event still goes alone"
        );
    }
}
