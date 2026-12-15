//! Add and remove passkeys. The admin site is the only place passkeys are created.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::{PasskeyRegistration, RegisterPublicKeyCredential, Uuid};

use super::confirm;
use super::identity::Admin;
use crate::db;
use crate::error::AppError;
use crate::web::{SharedState, client_ip};

/// tessera has exactly one user, so every passkey belongs to this fixed WebAuthn user id.
const USER_ID: Uuid = Uuid::from_u128(0x7e55_e2a0_51ec_4f00_9a00_0000_0000_0001);

pub struct Enrolling {
    registration: PasskeyRegistration,
    name: String,
}

#[derive(Deserialize)]
pub struct StartRequest {
    name: String,
}

pub async fn start(
    State(st): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<StartRequest>,
) -> Result<Json<Value>, AppError> {
    confirm::require(&st, &headers).await?;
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
        .admin_webauthn
        .start_passkey_registration(
            USER_ID,
            &st.cfg.user_name,
            &st.cfg.user_name,
            Some(existing),
        )
        .map_err(|e| AppError::Internal(format!("start registration: {e}")))?;
    // Only the admin gets here, so one shared quota is fine.
    let id = st.enrollments.insert(
        "admin",
        Enrolling {
            registration,
            name: name.to_owned(),
        },
    );
    Ok(Json(json!({ "id": id, "options": options })))
}

#[derive(Deserialize)]
pub struct FinishRequest {
    id: String,
    credential: RegisterPublicKeyCredential,
}

pub async fn finish(
    State(st): State<SharedState>,
    Extension(Admin(by)): Extension<Admin>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FinishRequest>,
) -> Result<StatusCode, AppError> {
    // Again: a first-passkey enrolment started with none must not finish once one exists.
    confirm::require(&st, &headers).await?;
    let ip = client_ip(&st.cfg, &headers, peer);
    let pending = st
        .enrollments
        .take(&req.id)
        .ok_or(AppError::Unauthorized("timed out, try again"))?;
    let passkey = st
        .admin_webauthn
        .finish_passkey_registration(&req.credential, &pending.registration)
        .map_err(|e| {
            tracing::warn!("passkey registration failed: {e}");
            AppError::BadRequest("passkey could not be verified")
        })?;
    db::insert_passkey(&st.db, &pending.name, &passkey).await?;
    let detail = format!("{} (by {by})", pending.name);
    db::audit(&st.db, "passkey_added", Some(&detail), Some(&ip)).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Remove a passkey. Its sessions end with it (`ON DELETE CASCADE`).
pub async fn remove(
    State(st): State<SharedState>,
    Extension(Admin(by)): Extension<Admin>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<StatusCode, AppError> {
    confirm::require(&st, &headers).await?;
    // Never the last one: with none left, anyone on the tailnet could add the first.
    // That stays a job for `tessera passkeys remove` on the server.
    let name: Option<String> = sqlx::query_scalar(
        "DELETE FROM passkey WHERE id = ? AND (SELECT COUNT(*) FROM passkey) > 1 RETURNING name",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await?;
    let name = name.ok_or(AppError::BadRequest(
        "no such passkey, or it is your last one",
    ))?;
    // A confirmation made with the removed passkey mustn't outlive it.
    st.confirmations.clear();
    let detail = format!("{name} (by {by})");
    db::audit(
        &st.db,
        "passkey_removed",
        Some(&detail),
        Some(&client_ip(&st.cfg, &headers, peer)),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
