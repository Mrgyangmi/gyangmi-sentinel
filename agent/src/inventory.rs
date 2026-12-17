//! Host inventory and resource metrics (read-only).

use serde_json::{Value, json};
use std::net::IpAddr;
use sysinfo::{Disks, Networks, System};

/// Operating system family as Rust names it ("linux", "macos", "windows", ...), which matches the
/// values the server expects.
pub fn os_family() -> &'static str {
    std::env::consts::OS
}

pub fn hostname() -> String {
    System::host_name().unwrap_or_else(|_| "unknown-host".into())
}

/// Keep hostnames within what the server accepts: letters, digits, dot, dash, underscore.
pub fn clean_hostname(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .take(255)
        .collect();
    if cleaned.is_empty() {
        "unknown-host".into()
    } else {
        cleaned
    }
}

fn usable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified(),
        IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

pub fn ip_addresses() -> Vec<String> {
    let networks = match Networks::new_with_refreshed_list() {
        Ok(n) => n,
        Err(_) => return vec![],
    };
    let mut ips: Vec<String> = networks
        .values()
        .flat_map(|data| data.ip_networks().iter().map(|n| n.addr))
        .filter(usable)
        .map(|ip| ip.to_string())
        .collect();
    ips.sort();
    ips.dedup();
    ips.truncate(32);
    ips
}

pub fn inventory() -> Value {
    let boot = System::boot_time()
        .ok()
        .filter(|secs| *secs > 0)
        .map(|secs| crate::timefmt::rfc3339(secs as i64, None));
    json!({
        "os_family": os_family(),
        "os_name": System::name().ok(),
        "os_version": System::os_version().ok(),
        "kernel_version": System::kernel_version().ok(),
        "architecture": System::cpu_arch(),
        "agent_version": env!("CARGO_PKG_VERSION"),
        "ip_addresses": ip_addresses(),
        "boot_time": boot,
    })
}

/// Keeps a `System` between calls so CPU usage is measured over the interval.
pub struct Metrics {
    system: Option<System>,
}

impl Metrics {
    pub fn new() -> Self {
        let system = System::new().ok().map(|mut s| {
            s.refresh_cpu_usage();
            s
        });
        Metrics { system }
    }

    pub fn collect(&mut self) -> Value {
        let mut out = serde_json::Map::new();
        if let Some(sys) = self.system.as_mut() {
            sys.refresh_cpu_usage();
            sys.refresh_memory();
            sys.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::All,
                true,
                sysinfo::ProcessRefreshKind::nothing().without_tasks(),
            );
            out.insert(
                "cpu_percent".into(),
                json!((sys.global_cpu_usage() as f64 * 10.0).round() / 10.0),
            );
            out.insert("memory_total_bytes".into(), json!(sys.total_memory()));
            out.insert("memory_used_bytes".into(), json!(sys.used_memory()));
            out.insert("process_count".into(), json!(sys.processes().len()));
        }
        if let Ok(disks) = Disks::new_with_refreshed_list() {
            // The disk holding "/" (or the first disk), not a sum over overlay mounts.
            let root = disks
                .iter()
                .find(|d| d.mount_point() == std::path::Path::new("/"))
                .or_else(|| disks.iter().next());
            if let Some(d) = root {
                out.insert("disk_total_bytes".into(), json!(d.total_space()));
                out.insert(
                    "disk_used_bytes".into(),
                    json!(d.total_space().saturating_sub(d.available_space())),
                );
            }
        }
        if let Ok(up) = System::uptime() {
            out.insert("uptime_seconds".into(), json!(up));
        }
        if let Ok(load) = System::load_average() {
            out.insert("load_1m".into(), json!(load.one));
        }
        Value::Object(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames_are_cleaned() {
        assert_eq!(clean_hostname("lab web/01"), "lab-web-01");
        assert_eq!(clean_hostname(""), "unknown-host");
    }

    #[test]
    fn inventory_has_required_fields() {
        let inv = inventory();
        assert_eq!(inv["agent_version"], env!("CARGO_PKG_VERSION"));
        assert!(inv["os_family"].is_string());
        let ips = inv["ip_addresses"].as_array().unwrap();
        assert!(ips.iter().all(|ip| ip != "127.0.0.1"));
    }

    #[test]
    fn metrics_are_non_negative_numbers() {
        let m = Metrics::new().collect();
        if let Some(v) = m.get("memory_total_bytes") {
            assert!(v.as_u64().unwrap() > 0);
        }
    }
}
