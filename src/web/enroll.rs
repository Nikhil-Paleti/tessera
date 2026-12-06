//! Local-dev-only passkey enrollment, unlocked by a one-time code from `tessera enroll`.
//! Only routed when the RP ID is `localhost` and tessera listens on loopback.
//! In production, passkeys are added from the Tailscale-only admin page (PR 3).

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use webauthn_rs::prelude::{PasskeyRegistration, RegisterPublicKeyCredential};

use super::{SharedState, USER_ID, client_ip};
use crate::crypto::hash_token;
use crate::db;
use crate::error::AppError;

pub struct Enrolling {
    registration: PasskeyRegistration,
    code_hash: String,
    name: String,
}

pub async fn page() -> Html<&'static str> {
    Html(include_str!("../../static/enroll.html"))
}

#[derive(Deserialize)]
pub struct StartRequest {
    code: String,
    name: String,
}

pub async fn start(
    State(st): State<SharedState>,
    Json(req): Json<StartRequest>,
) -> Result<Response, AppError> {
    let code_hash = hash_token(&req.code);
    if !db::enroll_code_valid(&st.db, &code_hash).await? {
        return Err(AppError::Unauthorized(
            "link expired or already used; run `tessera enroll` again",
        ));
    }
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(AppError::BadRequest("name must be 1 to 64 characters"));
    }

    // Don't let the same authenticator register twice.
    let existing = db::list_passkeys(&st.db)
        .await?
        .into_iter()
        .map(|p| p.passkey.cred_id().clone())
        .collect();
    let (options, registration) = st
        .webauthn
        .start_passkey_registration(
            USER_ID,
            &st.cfg.user_name,
            &st.cfg.user_name,
            Some(existing),
        )
        .map_err(|e| AppError::Internal(format!("start registration: {e}")))?;

    let id = st.enrollments.insert(Enrolling {
        registration,
        code_hash,
        name: name.to_owned(),
    })?;
    Ok(Json(json!({ "id": id, "options": options })).into_response())
}

#[derive(Deserialize)]
pub struct FinishRequest {
    id: String,
    credential: RegisterPublicKeyCredential,
}

pub async fn finish(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FinishRequest>,
) -> Result<Response, AppError> {
    let ip = client_ip(&headers, peer);
    let pending = st
        .enrollments
        .take(&req.id)
        .ok_or(AppError::Unauthorized("enrollment timed out, try again"))?;

    let passkey = match st
        .webauthn
        .finish_passkey_registration(&req.credential, &pending.registration)
    {
        Ok(p) => p,
        Err(e) => {
            db::audit(&st.db, "enroll_failed", Some(&e.to_string()), Some(&ip)).await;
            return Err(AppError::BadRequest("passkey could not be verified"));
        }
    };

    // Use up the code only now, so a cancelled prompt can be retried with the same link.
    if !db::consume_enroll_code(&st.db, &pending.code_hash).await? {
        return Err(AppError::Unauthorized(
            "link expired or already used; run `tessera enroll` again",
        ));
    }
    db::insert_passkey(&st.db, &pending.name, &passkey).await?;
    db::audit(&st.db, "passkey_added", Some(&pending.name), Some(&ip)).await;
    Ok(Json(json!({ "ok": true })).into_response())
}
