use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::HeaderMap;
use axum::http::header;
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::{DiscoverableAuthentication, PublicKeyCredential, Webauthn};

use super::{SharedState, client_ip, return_to, user_agent};
use crate::crypto::hash_token;
use crate::db;
use crate::error::AppError;
use crate::pending::{Pending, client_key};
use crate::session;

#[derive(Deserialize)]
pub struct PageQuery {
    next: Option<String>,
    /// Set by pages that need a passkey used just now (the OAuth consent page):
    /// show the login page even to someone already signed in.
    again: Option<String>,
}

/// Login page. Already signed in: go straight to `next`, unless `again` asks for the
/// passkey once more.
pub async fn page(
    State(st): State<SharedState>,
    Query(q): Query<PageQuery>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(s) = session::current(&st.db, &st.cfg, &headers).await?
        && q.again.is_none()
    {
        let next = return_to(&st, &s.id_hash, q.next.as_deref()).await?;
        return Ok(Redirect::to(&next).into_response());
    }
    Ok(Html(include_str!("../../static/login.html")).into_response())
}

/// Step 1: a challenge for whichever passkey the browser finds for this site.
pub async fn start(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    let ip = client_ip(&st.cfg, &headers, peer);
    begin(&st.webauthn, &st.logins, &ip)
}

/// A sign-in challenge from `webauthn`, kept in `pending` for the visitor at `ip`. The
/// admin site's sign-in uses it too.
///
/// Discoverable: the reply lists no credential IDs and is the same whether or not any
/// passkey is registered, so it tells a stranger nothing about this install.
pub fn begin(
    webauthn: &Webauthn,
    pending: &Pending<DiscoverableAuthentication>,
    ip: &str,
) -> Result<Json<Value>, AppError> {
    let (mut options, state) = webauthn
        .start_discoverable_authentication()
        .map_err(|e| AppError::Internal(format!("start authentication: {e}")))?;
    // webauthn-rs asks for autofill ("conditional") mediation; tessera's pages ask
    // from a button, which wants the browser's normal passkey prompt.
    options.mediation = None;
    let id = pending.insert(&client_key(ip), state);
    Ok(Json(json!({ "id": id, "options": options })))
}

/// The registered passkey that signed the challenge kept as `id`. A bad answer is
/// audited as `failed`.
pub async fn check(
    st: &SharedState,
    webauthn: &Webauthn,
    pending: &Pending<DiscoverableAuthentication>,
    id: &str,
    credential: &PublicKeyCredential,
    failed: &str,
    ip: &str,
) -> Result<db::StoredPasskey, AppError> {
    let state = pending
        .take(id)
        .ok_or(AppError::Unauthorized("login timed out, try again"))?;

    // The browser says which passkey it used and the user handle stored with it.
    let Ok((handle, cred_id)) = webauthn.identify_discoverable_authentication(credential) else {
        db::audit(
            &st.db,
            failed,
            Some("passkey sent no user handle (not discoverable)"),
            Some(ip),
        )
        .await;
        return Err(AppError::Unauthorized(
            "this passkey can't sign in on its own: remove it on the admin site and add it again",
        ));
    };
    let stored = if handle == db::user_handle(&st.db).await? {
        db::list_passkeys(&st.db)
            .await?
            .into_iter()
            .find(|p| p.passkey.cred_id().as_slice() == cred_id)
    } else {
        None
    };
    let Some(mut stored) = stored else {
        let why = Some("passkey not registered here");
        db::audit(&st.db, failed, why, Some(ip)).await;
        return Err(AppError::Unauthorized("passkey not accepted"));
    };

    let result =
        match webauthn.finish_discoverable_authentication_v2(credential, state, &stored.passkey) {
            Ok(r) => r,
            Err(e) => {
                db::audit(&st.db, failed, Some(&e.to_string()), Some(ip)).await;
                return Err(AppError::Unauthorized("passkey not accepted"));
            }
        };
    let changed = stored.passkey.update_credential(&result) == Some(true);
    db::record_passkey_use(&st.db, stored.id, changed.then_some(&stored.passkey)).await?;
    Ok(stored)
}

#[derive(Deserialize)]
pub struct FinishRequest {
    id: String,
    credential: PublicKeyCredential,
    next: Option<String>,
}

/// Step 2: verify the signed challenge, then start a session.
pub async fn finish(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FinishRequest>,
) -> Result<Response, AppError> {
    let ip = client_ip(&st.cfg, &headers, peer);
    let stored = check(
        &st,
        &st.webauthn,
        &st.logins,
        &req.id,
        &req.credential,
        "login_failed",
        &ip,
    )
    .await?;

    let old = session::current(&st.db, &st.cfg, &headers).await?;
    let token = session::create(&st.db, stored.id, user_agent(&headers), old.as_ref()).await?;
    db::audit(&st.db, "login", Some(&stored.name), Some(&ip)).await;
    let redirect = return_to(&st, &hash_token(&token), req.next.as_deref()).await?;

    Ok((
        [(header::SET_COOKIE, session::set_cookie(&st.cfg, &token))],
        Json(json!({ "redirect": redirect })),
    )
        .into_response())
}
