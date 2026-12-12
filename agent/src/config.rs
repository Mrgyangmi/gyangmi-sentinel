//! Agent configuration: where the server is and the agent's own key.
//!
//! The file holds a secret (the agent key), so it is written with 0600 permissions on Unix and
//! replaced atomically.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Config {
    pub server_url: String,
    pub endpoint_id: String,
    pub agent_key: String,
    pub hostname: String,
    #[serde(default)]
    pub allow_http: bool,
}

pub const CONFIG_FILE: &str = "agent.json";

/// Default state directory: `$GYANGMI_AGENT_DIR`, else `~/.gyangmi-agent`, else
/// `/var/lib/gyangmi-agent`.
pub fn default_state_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("GYANGMI_AGENT_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    match std::env::var("HOME") {
        Ok(home) if !home.is_empty() => PathBuf::from(home).join(".gyangmi-agent"),
        _ => PathBuf::from("/var/lib/gyangmi-agent"),
    }
}

pub fn load(dir: &Path) -> Result<Config, String> {
    let path = dir.join(CONFIG_FILE);
    let text = fs::read_to_string(&path).map_err(|e| {
        format!(
            "cannot read {} ({e}). Enroll first: gyangmi-agent enroll --server URL --token TOKEN",
            path.display()
        )
    })?;
    serde_json::from_str(&text).map_err(|e| format!("invalid {}: {e}", path.display()))
}

pub fn save(dir: &Path, config: &Config) -> Result<(), String> {
    let text = serde_json::to_string_pretty(config).map_err(|e| e.to_string())?;
    write_private(&dir.join(CONFIG_FILE), text.as_bytes())
}

/// Create the directory (0700) and write a file only the owner can read (0600), atomically.
pub fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("path has no parent directory")?;
    create_private_dir(dir)?;
    let tmp = path.with_extension("tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    file.write_all(data).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

fn create_private_dir(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))
}

/// Accept https always; plain http only when explicitly allowed (lab use on one machine).
pub fn check_server_url(url: &str, allow_http: bool) -> Result<String, String> {
    let url = url.trim().trim_end_matches('/').to_string();
    if url.starts_with("https://") {
        return Ok(url);
    }
    if url.starts_with("http://") {
        if allow_http {
            return Ok(url);
        }
        return Err(
            "the server URL uses plain http; the agent key would travel unencrypted. Use https, \
             or pass --allow-http for a lab on a trusted network"
                .into(),
        );
    }
    Err("the server URL must start with https:// (or http:// with --allow-http)".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_load_round_trip_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let cfg = Config {
            server_url: "https://sentinel.example.com".into(),
            endpoint_id: "e1".into(),
            agent_key: "gsa_secret".into(),
            hostname: "lab".into(),
            allow_http: false,
        };
        save(&state, &cfg).unwrap();
        assert_eq!(load(&state).unwrap(), cfg);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(state.join(CONFIG_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let dmode = fs::metadata(&state).unwrap().permissions().mode();
            assert_eq!(dmode & 0o777, 0o700);
        }
    }

    #[test]
    fn server_url_rules() {
        assert_eq!(
            check_server_url("https://x.example/", false).unwrap(),
            "https://x.example"
        );
        assert!(check_server_url("http://localhost:8000", false).is_err());
        assert!(check_server_url("http://localhost:8000", true).is_ok());
        assert!(check_server_url("ftp://x", true).is_err());
    }
}
