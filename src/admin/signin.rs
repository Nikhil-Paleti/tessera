//! Signing in to the admin site with a passkey, for installs that don't keep it on
//! the tailnet (`TESSERA_ADMIN_TAILSCALE=off`). A sign-in lasts ten minutes from the
//! moment it was made, whatever happens in between, and lives only in this process:
//! restarting tessera signs everyone out of the admin site.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, header};
use axum::response::{AppendHeaders, IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::PublicKeyCredential;

use super::cookie::PasskeyCookie;
use crate::db;
use crate::error::AppError;
use crate::web::{SharedState, client_ip, login};

/// The cookie of a browser that is signed in.
pub fn cookie() -> PasskeyCookie {
    PasskeyCookie::new("tessera_admin", Duration::from_mins(10))
}

/// Step 1: a challenge, like the login site's: it names no passkeys, and each visitor has
/// their own few places, so a stranger's requests can't push the owner's out.
pub async fn start(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    let ip = client_ip(&st.cfg, &headers, peer);
    login::begin(&st.admin_webauthn, &st.admin_logins, &ip)
}

#[derive(Deserialize)]
pub struct FinishRequest {
    id: String,
    credential: PublicKeyCredential,
}

/// Step 2: check the signature, then sign this browser in for ten minutes. A passkey
/// was just used, so changes are allowed straight away, for the usual five minutes.
pub async fn finish(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FinishRequest>,
) -> Result<Response, AppError> {
    let ip = client_ip(&st.cfg, &headers, peer);
    let stored = login::check(
        &st,
        &st.admin_webauthn,
        &st.admin_logins,
        &req.id,
        &req.credential,
        "admin_sign_in_failed",
        &ip,
    )
    .await?;
    db::audit(&st.db, "admin_signed_in", Some(&stored.name), Some(&ip)).await;
    Ok((
        AppendHeaders([
            (
                header::SET_COOKIE,
                st.signed_in.give(&st.cfg, stored.cred_id()),
            ),
            (
                header::SET_COOKIE,
                st.confirmed.give(&st.cfg, stored.cred_id()),
            ),
        ]),
        Json(json!({ "ok": true })),
    )
        .into_response())
}

/// Sign this browser out of the admin site. Works with an expired sign-in too, so the
/// cookies always go.
pub async fn sign_out(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let name = st.signed_in.passkey(&st.cfg, &st.db, &headers).await?;
    if let Some(name) = name {
        let ip = client_ip(&st.cfg, &headers, peer);
        db::audit(&st.db, "admin_signed_out", Some(&name), Some(&ip)).await;
    }
    Ok((
        AppendHeaders([
            (header::SET_COOKIE, st.signed_in.end(&st.cfg, &headers)),
            (header::SET_COOKIE, st.confirmed.end(&st.cfg, &headers)),
        ]),
        Json(json!({ "ok": true })),
    )
        .into_response())
}
