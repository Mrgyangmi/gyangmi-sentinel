//! Gyangmi Sentinel endpoint agent.
//!
//! Install it only on machines you own or are authorized to monitor. It reads the log files and
//! watches the paths named in the policy from your Sentinel server, and reports process starts.
//! It never executes commands sent by the server.

mod agent;
mod client;
mod config;
mod fim;
mod inventory;
mod process;
mod spool;
mod tail;
mod timefmt;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Parser)]
#[command(
    name = "gyangmi-agent",
    version,
    about = "Gyangmi Sentinel endpoint agent"
)]
struct Cli {
    /// Directory for the agent key, policy, and state (default: $GYANGMI_AGENT_DIR,
    /// ~/.gyangmi-agent, or /var/lib/gyangmi-agent).
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Enroll this machine with a one-time token created in Endpoint Inventory.
    Enroll {
        /// Server URL, for example https://sentinel.example.com
        #[arg(long)]
        server: String,
        /// One-time enrollment token (or set GYANGMI_ENROLL_TOKEN).
        #[arg(long, env = "GYANGMI_ENROLL_TOKEN", hide_env_values = true)]
        token: String,
        /// Name to enroll under (default: this machine's hostname).
        #[arg(long)]
        hostname: Option<String>,
        /// Allow a plain-http server URL (lab on a trusted network only).
        #[arg(long)]
        allow_http: bool,
        /// Replace an existing enrollment in the state directory.
        #[arg(long)]
        force: bool,
    },
    /// Run the agent until stopped (Ctrl+C or SIGTERM).
    Run {
        /// Collect and send once, then exit.
        #[arg(long)]
        once: bool,
        /// Read log files from the beginning the first time (default: only new lines).
        #[arg(long)]
        from_start: bool,
    },
    /// Show enrollment details and queued events (never prints the key).
    Status,
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    let dir = cli.state_dir.unwrap_or_else(config::default_state_dir);
    match cli.command {
        Command::Enroll {
            server,
            token,
            hostname,
            allow_http,
            force,
        } => enroll(&dir, &server, &token, hostname, allow_http, force),
        Command::Run { once, from_start } => run(&dir, once, from_start),
        Command::Status => status(&dir),
    }
}

fn enroll(
    dir: &std::path::Path,
    server: &str,
    token: &str,
    hostname: Option<String>,
    allow_http: bool,
    force: bool,
) -> ExitCode {
    if dir.join(config::CONFIG_FILE).exists() && !force {
        eprintln!(
            "This machine is already enrolled ({}). Use --force to enroll again.",
            dir.join(config::CONFIG_FILE).display()
        );
        return ExitCode::from(1);
    }
    let server = match config::check_server_url(server, allow_http) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let hostname = inventory::clean_hostname(&hostname.unwrap_or_else(inventory::hostname));
    let client = client::Client::new(&server, None);
    match client.enroll(token.trim(), &hostname, &inventory::inventory()) {
        Ok(resp) => {
            let cfg = config::Config {
                server_url: server,
                endpoint_id: resp.endpoint_id.clone(),
                agent_key: resp.agent_key,
                hostname: hostname.clone(),
                allow_http,
            };
            if let Err(e) =
                config::save(dir, &cfg).and_then(|_| agent::save_policy(dir, &resp.policy))
            {
                eprintln!("Enrolled, but could not save the configuration: {e}");
                return ExitCode::from(1);
            }
            // A new enrollment starts with fresh state and an empty queue.
            for f in [agent::STATE_FILE, agent::SPOOL_FILE] {
                let _ = std::fs::remove_file(dir.join(f));
            }
            println!("Enrolled {hostname} as endpoint {}.", resp.endpoint_id);
            println!(
                "Configuration saved in {} (owner-only permissions).",
                dir.display()
            );
            println!("Start the agent with: gyangmi-agent run");
            ExitCode::SUCCESS
        }
        Err(client::ApiError::Unauthorized) => {
            eprintln!(
                "The server refused the token: it is wrong, expired, revoked, or already used."
            );
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("Enrollment failed: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(dir: &std::path::Path, once: bool, from_start: bool) -> ExitCode {
    let cfg = match config::load(dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = config::check_server_url(&cfg.server_url, cfg.allow_http) {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        if let Err(e) = ctrlc::set_handler(move || stop.store(true, Ordering::SeqCst)) {
            log::warn!("cannot install the stop handler: {e}");
        }
    }
    log::info!(
        "agent {} starting for {} ({})",
        env!("CARGO_PKG_VERSION"),
        cfg.hostname,
        cfg.server_url
    );
    let opts = agent::Options { once, from_start };
    let mut a = agent::Agent::new(dir, &cfg, &opts);
    match a.run(&opts, stop) {
        agent::Stop::Done => {
            log::info!("stopped; {} event(s) still queued", a.queued());
            ExitCode::SUCCESS
        }
        agent::Stop::Revoked => {
            log::error!(
                "the server refused this agent's key (endpoint revoked or deleted). \
                 Enroll again with a new token: gyangmi-agent enroll --force ..."
            );
            ExitCode::from(2)
        }
    }
}

fn status(dir: &std::path::Path) -> ExitCode {
    let cfg = match config::load(dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let policy = agent::load_policy(dir);
    let queue = spool::Spool::open(dir.join(agent::SPOOL_FILE), spool::DEFAULT_MAX_EVENTS);
    println!("Server:          {}", cfg.server_url);
    println!("Endpoint ID:     {}", cfg.endpoint_id);
    println!("Hostname:        {}", cfg.hostname);
    println!("Policy version:  {}", policy.version);
    println!("Log files:       {}", policy.log_files.len());
    println!("Watched paths:   {}", policy.fim_paths.len());
    println!("Queued events:   {}", queue.len());
    println!("Dropped events:  {}", queue.dropped);
    ExitCode::SUCCESS
}
