use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::HeaderMap;
use axum::http::header;
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::json;
use webauthn_rs::prelude::PublicKeyCredential;

use super::{SharedState, client_ip, safe_next, user_agent};
use crate::db;
use crate::error::AppError;
use crate::{pending, session};

#[derive(Deserialize)]
pub struct PageQuery {
    next: Option<String>,
}

/// Login page. Already signed in: go straight to `next`.
pub async fn page(
    State(st): State<SharedState>,
    Query(q): Query<PageQuery>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if session::current(&st.db, &headers).await?.is_some() {
        return Ok(Redirect::to(&safe_next(&st.cfg, q.next.as_deref())).into_response());
    }
    Ok(Html(include_str!("../../static/login.html")).into_response())
}

/// Step 1: a challenge for any of the registered passkeys.
pub async fn start(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let passkeys: Vec<_> = db::list_passkeys(&st.db)
        .await?
        .into_iter()
        .map(|p| p.passkey)
        .collect();
    if passkeys.is_empty() {
        return Err(AppError::BadRequest("no passkeys registered yet"));
    }
    let (options, state) = st
        .webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(|e| AppError::Internal(format!("start authentication: {e}")))?;
    let client = pending::client_key(&client_ip(&st.cfg, &headers, peer));
    let id = st.logins.insert(&client, state);
    Ok(Json(json!({ "id": id, "options": options })).into_response())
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
    let state = st
        .logins
        .take(&req.id)
        .ok_or(AppError::Unauthorized("login timed out, try again"))?;

    let result = match st
        .webauthn
        .finish_passkey_authentication(&req.credential, &state)
    {
        Ok(r) => r,
        Err(e) => {
            db::audit(&st.db, "login_failed", Some(&e.to_string()), Some(&ip)).await;
            return Err(AppError::Unauthorized("passkey not accepted"));
        }
    };

    let Some(mut stored) = db::list_passkeys(&st.db)
        .await?
        .into_iter()
        .find(|p| p.passkey.cred_id() == result.cred_id())
    else {
        db::audit(
            &st.db,
            "login_failed",
            Some("passkey was removed"),
            Some(&ip),
        )
        .await;
        return Err(AppError::Unauthorized("passkey not accepted"));
    };
    let changed = stored.passkey.update_credential(&result) == Some(true);
    db::record_passkey_use(&st.db, stored.id, changed.then_some(&stored.passkey)).await?;

    let token = session::create(&st.db, stored.id, user_agent(&headers)).await?;
    db::audit(&st.db, "login", Some(&stored.name), Some(&ip)).await;

    Ok((
        [(header::SET_COOKIE, session::set_cookie(&st.cfg, &token))],
        Json(json!({ "redirect": safe_next(&st.cfg, req.next.as_deref()) })),
    )
        .into_response())
}
