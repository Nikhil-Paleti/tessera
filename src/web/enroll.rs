//! The one-time link that adds a passkey: `tessera enroll --name Laptop` on the server
//! prints `https://auth.example.com/enroll#<token>`. Shell access to the server is the
//! proof of ownership, so a new install needs no Tailscale for its first passkey, and
//! losing every device needs no other recovery path.
//!
//! The token sits after `#`, so it never reaches a proxy log or a `Referer`. Only its
//! hash is stored, for 15 minutes. The first visit claims it in one write, before the
//! passkey prompt, so the link works once even if that prompt is cancelled.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use webauthn_rs::prelude::RegisterPublicKeyCredential;

use super::{SharedState, client_ip, same_origin};
use crate::config::Config;
use crate::crypto::{hash_token, now, random_token};
use crate::error::AppError;
use crate::{admin, db, pending};

/// How long a link works.
pub const VALID_SECS: i64 = 15 * 60;

/// Make a link, cancelling any older one, and return its address.
pub async fn make_link(cfg: &Config, db: &SqlitePool, name: &str) -> anyhow::Result<String> {
    let name = name.trim();
    anyhow::ensure!(
        !name.is_empty() && name.chars().count() <= 64 && !name.chars().any(char::is_control),
        "--name must be 1 to 64 characters"
    );
    let token = random_token();
    let t = now();
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM enroll_link")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO enroll_link (token_hash, name, created_at, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(hash_token(&token))
    .bind(name)
    .bind(t)
    .bind(t + VALID_SECS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let detail = format!("{name} (from the server shell)");
    db::audit(db, "enroll_link_made", Some(&detail), None).await;
    let mut link = cfg.origin.join("enroll").expect("valid origin");
    link.set_fragment(Some(&token));
    Ok(link.into())
}

/// Remove links that ran out or were used.
pub async fn sweep(db: &SqlitePool) -> Result<u64, sqlx::Error> {
    let done =
        sqlx::query("DELETE FROM enroll_link WHERE expires_at <= ? OR claimed_at IS NOT NULL")
            .bind(now())
            .execute(db)
            .await?;
    Ok(done.rows_affected())
}

pub async fn page() -> Response {
    // The page reads the token from its own address: no-referrer keeps the address
    // out of any request it makes.
    (
        [(header::REFERRER_POLICY, "no-referrer")],
        Html(include_str!("../../static/enroll.html")),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct StartRequest {
    token: String,
}

/// Claim the link and start the passkey prompt.
pub async fn start(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<StartRequest>,
) -> Result<Json<Value>, AppError> {
    if !same_origin(&st.cfg.origin, &headers) {
        return Err(AppError::Forbidden("cross-site request"));
    }
    let ip = client_ip(&st.cfg, &headers, peer);
    let t = now();
    // One write: of two visitors, exactly one gets the name back.
    let name: Option<String> = sqlx::query_scalar(
        "UPDATE enroll_link SET claimed_at = ?, claimed_ip = ?
         WHERE token_hash = ? AND claimed_at IS NULL AND expires_at > ?
         RETURNING name",
    )
    .bind(t)
    .bind(&ip)
    .bind(hash_token(&req.token))
    .bind(t)
    .fetch_optional(&st.db)
    .await?;
    let Some(name) = name else {
        db::audit(&st.db, "enroll_link_refused", None, Some(&ip)).await;
        return Err(AppError::Unauthorized(
            "this link was already used, has run out, or was replaced: run `tessera enroll` again",
        ));
    };
    db::audit(&st.db, "enroll_link_claimed", Some(&name), Some(&ip)).await;
    let (options, enrolling) = admin::begin_passkey(&st, &st.webauthn, &name).await?;
    let client = format!("enroll {}", pending::client_key(&ip));
    let id = st.enrollments.insert(&client, enrolling);
    Ok(Json(json!({ "id": id, "options": options })))
}

#[derive(Deserialize)]
pub struct FinishRequest {
    id: String,
    credential: RegisterPublicKeyCredential,
}

/// Store the new passkey.
pub async fn finish(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FinishRequest>,
) -> Result<StatusCode, AppError> {
    if !same_origin(&st.cfg.origin, &headers) {
        return Err(AppError::Forbidden("cross-site request"));
    }
    let ip = client_ip(&st.cfg, &headers, peer);
    let pending = st.enrollments.take(&req.id).ok_or(AppError::Unauthorized(
        "timed out: run `tessera enroll` again for a new link",
    ))?;
    admin::store_passkey(
        &st,
        &st.webauthn,
        pending,
        &req.credential,
        "enroll link",
        &ip,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
