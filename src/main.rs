mod admin;
mod config;
mod crypto;
mod db;
mod error;
mod pending;
mod session;
mod web;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::Parser;
use sqlx::SqlitePool;
use tracing_subscriber::EnvFilter;
use webauthn_rs::prelude::{Url, WebauthnBuilder};

use config::{Cli, Command, Config};

/// How long a `tessera enroll` link works.
const ENROLL_CODE_SECS: i64 = 10 * 60;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| "tessera=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let db = db::open(&cli.config.db)
        .await
        .with_context(|| format!("opening database {}", cli.config.db.display()))?;

    match cli.command {
        Command::Serve => serve(cli.config, db).await,
        Command::Enroll => enroll(&cli.config, &db).await,
    }
}

async fn serve(cfg: Config, db: SqlitePool) -> anyhow::Result<()> {
    let webauthn = WebauthnBuilder::new(&cfg.rp_id, &cfg.origin)
        .context("TESSERA_ORIGIN must be on TESSERA_RP_ID or one of its subdomains")?
        .rp_name("tessera")
        .append_allowed_origin(&cfg.admin_origin)
        .build()?;

    if cfg.enroll_enabled() {
        tracing::warn!("dev mode: /enroll is on; run `tessera enroll` to get a link");
    } else if cfg.is_dev() {
        tracing::warn!("dev RP ID but not listening on loopback: /enroll is off");
    }

    let state = Arc::new(web::AppState {
        cfg: cfg.clone(),
        db,
        webauthn,
        logins: pending::Pending::new(),
        enrollments: pending::Pending::new(),
    });
    if cfg.admin_login.is_none() && !cfg.is_dev() {
        tracing::warn!("TESSERA_ADMIN_LOGIN is not set: the admin site will refuse everyone");
    }

    tokio::try_join!(
        run("login", cfg.listen, &cfg.origin, web::router(state.clone())),
        run(
            "admin",
            cfg.admin_listen,
            &cfg.admin_origin,
            admin::router(state)
        ),
    )?;
    Ok(())
}

async fn run(name: &str, addr: SocketAddr, origin: &Url, app: axum::Router) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding {name} site to {addr}"))?;
    tracing::info!("{name} site on http://{addr} (origin {origin})");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

/// Local dev bootstrap: a one-time link that adds a passkey.
async fn enroll(cfg: &Config, db: &SqlitePool) -> anyhow::Result<()> {
    if !cfg.is_dev() {
        bail!(
            "`tessera enroll` is for local dev only (TESSERA_RP_ID must be localhost). \
             In production, add passkeys from the admin page."
        );
    }
    let code = crypto::random_token();
    db::insert_enroll_code(
        db,
        &crypto::hash_token(&code),
        crypto::now() + ENROLL_CODE_SECS,
    )
    .await?;

    let mut link = cfg.origin.join("enroll")?;
    link.set_fragment(Some(&code));
    println!("Open this link within 10 minutes to add a passkey (works once):\n\n  {link}\n");
    Ok(())
}
