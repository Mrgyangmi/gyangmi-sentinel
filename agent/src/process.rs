//! Report processes that started since the previous snapshot (metadata only, never memory).

use serde_json::{Value, json};
use std::collections::HashSet;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, ThreadKind, UpdateKind, Users};

pub struct ProcessWatcher {
    system: Option<System>,
    users: Option<Users>,
    seen: HashSet<(u32, u64)>,
    baseline_done: bool,
}

impl ProcessWatcher {
    pub fn new() -> Self {
        ProcessWatcher {
            system: System::new().ok(),
            users: Users::new_with_refreshed_list().ok(),
            seen: HashSet::new(),
            baseline_done: false,
        }
    }

    /// Return one event `fields` object per new process. The first call only records a baseline.
    pub fn poll(&mut self) -> Vec<Value> {
        let Some(sys) = self.system.as_mut() else {
            return vec![];
        };
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_user(UpdateKind::OnlyIfNotSet)
                .without_tasks(),
        );
        let mut current = HashSet::with_capacity(sys.processes().len());
        let mut out = Vec::new();
        let mut unknown_user = false;
        for (pid, p) in sys.processes() {
            if p.thread_kind() == Some(ThreadKind::Kernel) {
                continue;
            }
            let key = (pid.as_u32(), p.start_time());
            current.insert(key);
            if !self.baseline_done || self.seen.contains(&key) {
                continue;
            }
            let cmd: Vec<String> = p
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
            let mut f = json!({
                "kind": "process",
                "pid": pid.as_u32(),
                "name": p.name().to_string_lossy(),
            });
            if let Some(ppid) = p.parent() {
                f["ppid"] = json!(ppid.as_u32());
            }
            if let Some(exe) = p.exe() {
                f["executable"] = json!(exe.to_string_lossy());
            }
            if !cmd.is_empty() {
                let line = cmd.join(" ");
                f["command_line"] = json!(line.chars().take(4096).collect::<String>());
            }
            f["start_time"] = json!(crate::timefmt::rfc3339(p.start_time() as i64, None));
            if let Some(uid) = p.user_id() {
                match self.users.as_ref().and_then(|u| u.get_user_by_id(uid)) {
                    Some(user) => f["user"] = json!(user.name()),
                    None => unknown_user = true,
                }
            }
            out.push(f);
        }
        if unknown_user {
            // A user created since start-up: reload the list for the next poll.
            if let Some(users) = self.users.as_mut() {
                users.refresh();
            }
        }
        self.seen = current;
        self.baseline_done = true;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_then_reports_a_new_child_process() {
        let mut w = ProcessWatcher::new();
        if w.system.is_none() {
            return; // platform without process listing
        }
        assert!(w.poll().is_empty(), "first poll is a baseline");
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let events = w.poll();
        child.kill().ok();
        child.wait().ok();
        let mine: Vec<_> = events.iter().filter(|e| e["pid"] == child.id()).collect();
        assert_eq!(mine.len(), 1, "the new process is reported once");
        assert_eq!(mine[0]["kind"], "process");
        assert_eq!(mine[0]["name"], "sleep");
        assert!(
            w.poll().iter().all(|e| e["pid"] != child.id()),
            "not reported twice"
        );
    }
}
