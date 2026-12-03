//! `glpi-hive` async AI server binary.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use fred::prelude::*;
use tokio::sync::watch;
use tracing::info;
use tracing_subscriber::EnvFilter;

use glpi_hive::config::Config;
use glpi_hive::queue::{JobDispatcher, QueueConsumer};

#[derive(Debug, Parser)]
#[command(
    name = "glpi-hive",
    version,
    about = "Async AI server, ACL-filtered RAG worker, and tool-calling gateway for GLPI 11 and 12"
)]
struct Cli {
    /// Optional path to a TOML configuration file.
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Validate configuration and security invariants, then exit.
    #[arg(long)]
    check: bool,
}

fn init_tracing(level: &str, json: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = Config::load(cli.config.as_deref())
        .context("failed to load or validate glpi-hive configuration")?;

    init_tracing(&cfg.logging.level, cfg.logging.json);

    if cli.check {
        info!(
            queue_key = %cfg.valkey.queue_key,
            profiles = cfg.llm.profiles.len(),
            realtime_enabled = cfg.realtime.enabled,
            "configuration OK"
        );
        return Ok(());
    }

    let mut valkey_cfg =
        fred::types::config::Config::from_url(&cfg.valkey.url).context("invalid valkey.url")?;
    if let Some(username) = cfg.valkey.username.clone() {
        valkey_cfg.username = Some(username);
    }
    if let Some(password) = cfg.valkey.password.clone() {
        valkey_cfg.password = Some(password);
    }

    let client = Builder::from_config(valkey_cfg)
        .build()
        .context("failed to build Valkey client")?;
    client.init().await.context("failed to connect to Valkey")?;

    let dispatcher = Arc::new(JobDispatcher::new());
    let consumer = QueueConsumer::new(client.clone(), cfg.valkey.clone(), dispatcher);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = shutdown_tx.send(true);
        }
    });

    let run_res = consumer.run(shutdown_rx).await;
    signal_task.abort();
    let _ = client.quit().await;

    run_res.context("queue consumer exited with error")
}
