//! Being on the owner's tailnet isn't enough to change who can get in: adding or
//! removing a passkey, making a token and allowing a web app also need a passkey, used
//! within the last five minutes. Malware or a borrowed phone on the tailnet can't press a finger.
//!
//! There is no exception for a database with no passkeys: the first one comes from a
//! `tessera setup` link, made on the server.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use webauthn_rs::prelude::PublicKeyCredential;

use super::cookie::PasskeyCookie;
use crate::db;
use crate::error::AppError;
use crate::web::{SharedState, client_ip};

/// The cookie of a browser that may change who can get in.
pub fn cookie() -> PasskeyCookie {
    PasskeyCookie::new("tessera_admin_ok", Duration::from_mins(5))
}

/// `Ok` if this request may change access: a passkey confirmation from the last five
/// minutes, made with a passkey that still exists.
pub async fn require(st: &SharedState, headers: &HeaderMap) -> Result<(), AppError> {
    if passkey_count(st).await? == 0 {
        return Err(AppError::BadRequest(
            "no passkeys yet: run `tessera setup --name <device>` on the server",
        ));
    }
    let confirmed = st.confirmed.passkey(&st.cfg, &st.db, headers).await?;
    confirmed
        .map(|_| ())
        .ok_or(AppError::Forbidden("confirm_required"))
}

async fn passkey_count(st: &SharedState) -> Result<i64, AppError> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM passkey")
        .fetch_one(&st.db)
        .await?)
}

/// Step 1: a challenge for any registered passkey.
pub async fn start(State(st): State<SharedState>) -> Result<Json<serde_json::Value>, AppError> {
    let passkeys: Vec<_> = db::list_passkeys(&st.db)
        .await?
        .into_iter()
        .map(|p| p.passkey)
        .collect();
    let (options, state) = st
        .admin_webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(|e| AppError::Internal(format!("start confirmation: {e}")))?;
    // Only the admin gets here, so one shared quota is fine.
    let id = st.admin_checks.insert("admin", state);
    Ok(Json(json!({ "id": id, "options": options })))
}

#[derive(Deserialize)]
pub struct FinishRequest {
    id: String,
    credential: PublicKeyCredential,
}

/// Step 2: check the signature, then allow changes for five minutes.
pub async fn finish(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FinishRequest>,
) -> Result<Response, AppError> {
    let ip = client_ip(&st.cfg, &headers, peer);
    let state = st
        .admin_checks
        .take(&req.id)
        .ok_or(AppError::Unauthorized("timed out, try again"))?;
    let Ok(result) = st
        .admin_webauthn
        .finish_passkey_authentication(&req.credential, &state)
    else {
        db::audit(&st.db, "confirm_failed", None, Some(&ip)).await;
        return Err(AppError::Unauthorized("passkey not accepted"));
    };
    let Some(mut stored) = db::list_passkeys(&st.db)
        .await?
        .into_iter()
        .find(|p| p.passkey.cred_id() == result.cred_id())
    else {
        return Err(AppError::Unauthorized("passkey not accepted"));
    };
    let changed = stored.passkey.update_credential(&result) == Some(true);
    db::record_passkey_use(&st.db, stored.id, changed.then_some(&stored.passkey)).await?;
    db::audit(&st.db, "admin_confirmed", Some(&stored.name), Some(&ip)).await;
    Ok((
        [(
            header::SET_COOKIE,
            st.confirmed.give(&st.cfg, stored.cred_id()),
        )],
        Json(json!({ "ok": true })),
    )
        .into_response())
}
