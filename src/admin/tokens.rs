//! Make and revoke agent tokens.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};

use super::identity::Admin;
use crate::crypto::now;
use crate::db;
use crate::error::AppError;
use crate::tokens;
use crate::web::{SharedState, client_ip};

/// The longest an agent token may last.
pub const MAX_DAYS: u16 = 365;

#[derive(Deserialize)]
pub struct CreateRequest {
    name: String,
    app: String,
    scope: String,
    /// Days until it stops working, 1 to [`MAX_DAYS`]. Every token expires: a leaked
    /// one that never did would work until someone noticed.
    expires_in_days: u16,
}

/// Create a token and return its secret. This is the only time it is shown.
pub async fn create(
    State(st): State<SharedState>,
    Extension(Admin(by)): Extension<Admin>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateRequest>,
) -> Result<Json<Value>, AppError> {
    super::confirm::require(&st, &headers).await?;
    let name = req.name.trim();

    // The name goes into a response header, which can't hold control characters.
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "name must be 1 to 64 characters, without control characters",
        ));
    }
    let Some(app) = tokens::app_origin(&st.cfg, &req.app) else {
        return Err(AppError::BadRequest(if st.cfg.is_dev() {
            "app must be an address like http://notes.tessera.localhost:8080 or https://notes.example.com"
        } else {
            "app must be an https address like https://notes.example.com, or just notes.example.com"
        }));
    };
    if !matches!(req.scope.as_str(), "read" | "read-write") {
        return Err(AppError::BadRequest("scope must be read or read-write"));
    }
    if !(1..=MAX_DAYS).contains(&req.expires_in_days) {
        return Err(AppError::BadRequest("expires_in_days must be 1 to 365"));
    }
    let t = now();
    let expires_at = t + i64::from(req.expires_in_days) * 24 * 3600;

    let (secret, hash) = tokens::new_secret();
    sqlx::query(
        "INSERT INTO token (name, app, scope, secret_hash, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(name)
    .bind(&app)
    .bind(&req.scope)
    .bind(hash)
    .bind(t)
    .bind(expires_at)
    .execute(&st.db)
    .await?;

    let detail = format!("{name} for {app}, {} (by {by})", req.scope);
    db::audit(
        &st.db,
        "token_created",
        Some(&detail),
        Some(&client_ip(&st.cfg, &headers, peer)),
    )
    .await;
    Ok(Json(json!({ "token": secret })))
}

/// Revoke a token. It stops working on the next request.
pub async fn revoke(
    State(st): State<SharedState>,
    Extension(Admin(by)): Extension<Admin>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<StatusCode, AppError> {
    let name: Option<String> = sqlx::query_scalar("DELETE FROM token WHERE id = ? RETURNING name")
        .bind(id)
        .fetch_optional(&st.db)
        .await?;
    let name = name.ok_or(AppError::BadRequest("no such token"))?;
    let detail = format!("{name} (by {by})");
    db::audit(
        &st.db,
        "token_revoked",
        Some(&detail),
        Some(&client_ip(&st.cfg, &headers, peer)),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
