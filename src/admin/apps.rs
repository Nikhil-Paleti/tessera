//! Choose which web apps may ask to connect: each is a name and its exact return address.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::Deserialize;

use super::identity::Admin;
use crate::db;
use crate::error::AppError;
use crate::oauth::allowed;
use crate::web::{SharedState, client_ip};

#[derive(Deserialize)]
pub struct AddRequest {
    name: String,
    uri: String,
}

#[derive(Deserialize)]
pub struct RemoveRequest {
    uri: String,
}

/// Let an app ask to connect. Needs a fresh passkey: whoever holds the address gets the
/// codes sent to it.
pub async fn add(
    State(st): State<SharedState>,
    Extension(Admin(by)): Extension<Admin>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AddRequest>,
) -> Result<StatusCode, AppError> {
    super::confirm::require(&st, &headers).await?;
    let (name, uri) = (req.name.trim(), req.uri.trim());
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "name must be 1 to 64 characters, without control characters",
        ));
    }
    allowed::add(&st.db, &st.cfg, name, uri).await?;
    let detail = format!("{name}, {uri} (by {by})");
    db::audit(
        &st.db,
        "app_allowed",
        Some(&detail),
        Some(&client_ip(&st.cfg, &headers, peer)),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Stop an app from making new connections, from its next request on. The connections it
/// has stay until they are ended.
pub async fn remove(
    State(st): State<SharedState>,
    Extension(Admin(by)): Extension<Admin>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RemoveRequest>,
) -> Result<StatusCode, AppError> {
    let name = allowed::remove(&st.db, &st.cfg, &req.uri).await?;
    let name = name.ok_or(AppError::BadRequest("no such app"))?;
    let detail = format!("{name}, {} (by {by})", req.uri);
    db::audit(
        &st.db,
        "app_removed",
        Some(&detail),
        Some(&client_ip(&st.cfg, &headers, peer)),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
