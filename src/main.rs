// Not used by the server until piece 4 (dev enroll); tested on their own for now.
#[allow(dead_code)]
mod crypto;
mod db;
#[allow(dead_code)]
mod pending;

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use axum::Router;
use axum::routing::get;
use clap::Parser;
use tracing_subscriber::EnvFilter;

/// tessera: passkey login service.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Address to listen on. Keep it on localhost; Caddy sits in front.
    #[arg(long, env = "TESSERA_LISTEN", default_value = "127.0.0.1:7000")]
    listen: SocketAddr,

    /// SQLite database file. Created on first run.
    #[arg(long, env = "TESSERA_DB", default_value = "tessera.db")]
    db: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "tessera=info".into()))
        .init();
    let cli = Cli::parse();
    let _db = db::open(&cli.db)
        .await
        .with_context(|| format!("opening database {}", cli.db.display()))?;

    let app = Router::new().route("/healthz", get(|| async { "ok" }));

    let listener = tokio::net::TcpListener::bind(cli.listen)
        .await
        .with_context(|| format!("binding {}", cli.listen))?;
    tracing::info!("listening on http://{}", cli.listen);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
