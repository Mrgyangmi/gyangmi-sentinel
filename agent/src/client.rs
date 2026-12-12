//! HTTP client for the Gyangmi Sentinel agent API.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::time::Duration;

#[derive(Debug)]
pub enum ApiError {
    /// The server could not be reached (DNS, TCP, TLS, timeout). Retry later.
    Network(String),
    /// The key or token was refused (wrong, expired, revoked).
    Unauthorized,
    /// Too many requests; retry after this many seconds.
    RateLimited(u64),
    /// Any other HTTP error status.
    Http(u16, String),
    /// The answer could not be decoded.
    Decode(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Network(e) => write!(f, "server unreachable: {e}"),
            ApiError::Unauthorized => write!(f, "the server refused the key or token (401)"),
            ApiError::RateLimited(s) => write!(f, "rate limited, retry after {s} s"),
            ApiError::Http(code, body) => write!(f, "server answered {code}: {body}"),
            ApiError::Decode(e) => write!(f, "unexpected answer: {e}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct LogFile {
    pub path: String,
    pub log_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Policy {
    pub version: i64,
    pub heartbeat_seconds: u64,
    pub log_files: Vec<LogFile>,
    pub fim_paths: Vec<String>,
    pub fim_interval_seconds: u64,
    pub process_interval_seconds: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            version: 0,
            heartbeat_seconds: 30,
            log_files: vec![],
            fim_paths: vec![],
            fim_interval_seconds: 300,
            process_interval_seconds: 60,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct EnrollResponse {
    pub endpoint_id: String,
    pub agent_key: String,
    pub policy: Policy,
}

#[derive(Debug, Deserialize)]
pub struct HeartbeatResponse {
    pub policy: Policy,
}

#[derive(Debug, Deserialize)]
pub struct IngestFailure {
    #[allow(dead_code)]
    pub position: i64,
    pub reason: String,
}

#[derive(Debug, Deserialize)]
pub struct IngestResponse {
    pub accepted: u64,
    pub duplicates: u64,
    pub failed: u64,
    #[serde(default)]
    pub failures: Vec<IngestFailure>,
}

pub struct Client {
    agent: ureq::Agent,
    base: String,
    key: Option<String>,
}

impl Client {
    pub fn new(base: &str, key: Option<String>) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .user_agent(concat!("gyangmi-agent/", env!("CARGO_PKG_VERSION")))
            .build();
        Client {
            agent: config.into(),
            base: base.trim_end_matches('/').to_string(),
            key,
        }
    }

    fn post<T: Serialize, R: DeserializeOwned>(&self, path: &str, body: &T) -> Result<R, ApiError> {
        let url = format!("{}/api/v1{}", self.base, path);
        let mut req = self.agent.post(&url).header("Accept", "application/json");
        if let Some(key) = &self.key {
            req = req.header("X-Sentinel-Agent-Key", key.as_str());
        }
        let mut resp = req
            .send_json(body)
            .map_err(|e| ApiError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return resp
                .body_mut()
                .read_json::<R>()
                .map_err(|e| ApiError::Decode(e.to_string()));
        }
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        Err(match status {
            401 | 403 => ApiError::Unauthorized,
            429 => ApiError::RateLimited(retry_after.unwrap_or(60)),
            _ => ApiError::Http(status, text.chars().take(300).collect()),
        })
    }

    pub fn enroll(
        &self,
        token: &str,
        hostname: &str,
        inventory: &Value,
    ) -> Result<EnrollResponse, ApiError> {
        let body =
            serde_json::json!({"token": token, "hostname": hostname, "inventory": inventory});
        self.post("/agents/enroll", &body)
    }

    pub fn heartbeat(
        &self,
        inventory: &Value,
        metrics: &Value,
        dropped: u64,
    ) -> Result<HeartbeatResponse, ApiError> {
        let body = serde_json::json!({"inventory": inventory, "metrics": metrics, "dropped_events": dropped});
        self.post("/agents/heartbeat", &body)
    }

    pub fn send_events(&self, events: &[Value]) -> Result<IngestResponse, ApiError> {
        self.post("/agents/events", &serde_json::json!({ "events": events }))
    }
}
