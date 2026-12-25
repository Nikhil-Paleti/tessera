mod admin;
mod config;
mod crypto;
mod db;
mod error;
mod oauth;
mod pending;
mod ratelimit;
mod session;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
mod tokens;
mod web;

use std::net::SocketAddr;

use anyhow::Context;
use clap::Parser;
use sqlx::SqlitePool;
use tracing_subscriber::EnvFilter;
use webauthn_rs::prelude::Url;

use config::{Cli, Command, Config, PasskeyAction};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| "tessera=info".into()),
        )
        .init();

    let mut cli = Cli::parse();
    cli.config.prepare()?;
    // Only the server may create the database: a recovery command run with the wrong
    // TESSERA_DB must fail, not show an empty new one.
    let serving = matches!(cli.command, Command::Serve);
    let db = db::open(&cli.config.db, serving)
        .await
        .with_context(|| format!("opening database {}", cli.config.db.display()))?;
    if !serving {
        eprintln!("database: {}", cli.config.db.display());
    }

    match cli.command {
        Command::Serve => serve(cli.config, db).await,
        Command::Setup { name } => {
            let link = web::enroll::make_link(&cli.config, &db, &name).await?;
            println!("Open this link on the device that will hold the passkey, or scan the");
            println!("QR code with your phone. It works once, within 15 minutes:");
            println!();
            println!("{link}");
            println!();
            print!("{}", qr(link.as_str())?);
            Ok(())
        }
        Command::Passkeys { action } => passkeys(&db, action).await,
    }
}

/// `text` as a QR code drawn with block characters, two rows of modules per line.
/// Light modules are drawn and dark ones left blank, so it reads as dark on light in
/// the usual dark terminal; phone cameras also read it the other way round.
fn qr(text: &str) -> anyhow::Result<String> {
    use qrcode::render::unicode::Dense1x2;
    let code = qrcode::QrCode::new(text.as_bytes())
        .map_err(|e| anyhow::anyhow!("making the QR code: {e:?}"))?;
    Ok(code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .quiet_zone(true)
        .build()
        + "\n")
}

async fn passkeys(db: &SqlitePool, action: PasskeyAction) -> anyhow::Result<()> {
    match action {
        PasskeyAction::List => {
            let rows: Vec<(i64, String)> =
                sqlx::query_as("SELECT id, name FROM passkey ORDER BY id")
                    .fetch_all(db)
                    .await?;
            for (id, name) in rows {
                println!("{id}\t{name}");
            }
        }
        PasskeyAction::Remove { id } => {
            let name: Option<String> =
                sqlx::query_scalar("DELETE FROM passkey WHERE id = ? RETURNING name")
                    .bind(id)
                    .fetch_optional(db)
                    .await?;
            let name = name.with_context(|| format!("no passkey {id}"))?;
            let detail = format!("{name} (from the server shell)");
            db::audit(db, "passkey_removed", Some(&detail), None).await;
            println!("removed {name}");
        }
    }
    Ok(())
}

async fn serve(cfg: Config, db: SqlitePool) -> anyhow::Result<()> {
    cfg.check()?;
    if cfg.admin_via_tailscale() {
        tokio::spawn(admin::report_tailscale(cfg.clone()));
    } else if cfg.is_dev() {
        tracing::info!(
            "dev mode: sign in at {}login, admin site at {}; both ask for a passkey, \
             add your first one with `tessera --dev setup --name <device>`",
            cfg.origin,
            cfg.admin_origin
        );
    } else {
        tracing::info!(
            "admin site: any device, after a passkey sign-in (TESSERA_ADMIN_TAILSCALE=off)"
        );
        if cfg.admin_login.is_some() {
            tracing::warn!("TESSERA_ADMIN_LOGIN is ignored while TESSERA_ADMIN_TAILSCALE=off");
        }
    }
    let state = web::AppState::new(cfg.clone(), db)?;
    if cfg.cookie_domain.is_some() {
        tracing::warn!(
            "TESSERA_COOKIE_DOMAIN is no longer used (each app gets its own cookie): remove it"
        );
    }
    if cfg.apps.is_empty() {
        tracing::warn!(
            "TESSERA_APPS is empty: signing in opens no app (agent tokens and MCP still work)"
        );
    }
    tokio::spawn(sweep(state.db.clone()));

    tokio::try_join!(
        run("login", cfg.listen, &cfg.origin, web::router(state.clone())),
        run(
            "verify",
            cfg.verify_listen,
            &cfg.origin,
            web::verify_router(state.clone())
        ),
        run(
            "admin",
            cfg.admin_listen,
            &cfg.admin_origin,
            admin::router(state)
        ),
    )?;
    Ok(())
}

/// Every hour, remove sessions, codes and OAuth approvals that have run out. They
/// already stop working on their own; this keeps the tables small.
async fn sweep(db: SqlitePool) {
    let mut every = tokio::time::interval(std::time::Duration::from_secs(3600));
    loop {
        every.tick().await;
        match tokio::try_join!(
            session::sweep(&db),
            oauth::sweep(&db),
            web::enroll::sweep(&db),
            web::handoff::sweep(&db)
        ) {
            Ok((0, 0, _, _)) => {}
            Ok((sessions, oauth, _, _)) => {
                tracing::info!("swept {sessions} sessions and {oauth} OAuth rows that ran out");
            }
            Err(e) => tracing::warn!("sweep failed: {e}"),
        }
    }
}

/// Ctrl-C, or SIGTERM from `systemctl stop`.
async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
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
    .with_graceful_shutdown(shutdown())
    .await?;
    Ok(())
}

#[cfg(test)]
mod qr_tests {
    #[test]
    fn link_becomes_a_block_drawing() {
        let drawn = super::qr("https://auth.example.com/enroll#abc").unwrap();
        let lines: Vec<&str> = drawn.lines().collect();
        // A version-3 code is 29 modules, plus a 4-module quiet zone on each side.
        assert!(lines.len() >= 15, "{drawn}");
        assert!(
            lines
                .iter()
                .all(|l| l.chars().count() == lines[0].chars().count())
        );
        assert!(
            drawn
                .chars()
                .all(|c| matches!(c, ' ' | '█' | '▀' | '▄' | '\n'))
        );
    }
}
