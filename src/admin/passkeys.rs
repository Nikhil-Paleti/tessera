//! Add and remove passkeys. Passkeys are created here, with a passkey confirmation,
//! or through a one-time `tessera enroll` link made on the server.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::{PasskeyRegistration, RegisterPublicKeyCredential, Webauthn};

use super::confirm;
use super::identity::Admin;
use crate::db;
use crate::error::AppError;
use crate::web::{SharedState, client_ip};

/// A passkey registration under way: the WebAuthn state and the passkey's name.
pub struct Enrolling {
    registration: PasskeyRegistration,
    name: String,
}

/// Start registering a passkey named `name` on `webauthn` (the admin site's or the
/// login site's). Returns the options for `navigator.credentials.create()`.
pub async fn begin(
    st: &SharedState,
    webauthn: &Webauthn,
    name: &str,
) -> Result<(Value, Enrolling), AppError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "name must be 1 to 64 characters, without control characters",
        ));
    }
    // Don't let the same authenticator register twice.
    let existing = db::list_passkeys(&st.db)
        .await?
        .into_iter()
        .map(|p| p.passkey.cred_id().clone())
        .collect();
    let (options, registration) = webauthn
        .start_passkey_registration(
            db::user_handle(&st.db).await?,
            &st.cfg.user_name,
            &st.cfg.user_name,
            Some(existing),
        )
        .map_err(|e| AppError::Internal(format!("start registration: {e}")))?;
    let mut options = serde_json::to_value(options)?;
    // Sign-in is discoverable (no credential list), so the authenticator must store
    // the passkey itself. Phone and laptop passkeys always do; a hardware security key
    // does only when asked. webauthn-rs leaves this as "discouraged".
    let selection = &mut options["publicKey"]["authenticatorSelection"];
    selection["residentKey"] = "required".into();
    selection["requireResidentKey"] = true.into();
    Ok((
        options,
        Enrolling {
            registration,
            name: name.to_owned(),
        },
    ))
}

/// Check the new credential against `pending`, store it and log who added it.
pub async fn store(
    st: &SharedState,
    webauthn: &Webauthn,
    pending: Enrolling,
    credential: &RegisterPublicKeyCredential,
    by: &str,
    ip: &str,
) -> Result<(), AppError> {
    let passkey = webauthn
        .finish_passkey_registration(credential, &pending.registration)
        .map_err(|e| {
            tracing::warn!("passkey registration failed: {e}");
            AppError::BadRequest("passkey could not be verified")
        })?;
    db::insert_passkey(&st.db, &pending.name, &passkey).await?;
    let detail = format!("{} (by {by})", pending.name);
    db::audit(&st.db, "passkey_added", Some(&detail), Some(ip)).await;
    Ok(())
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
    let (options, pending) = begin(&st, &st.admin_webauthn, &req.name).await?;
    // Only the admin gets here, so one shared quota is fine.
    let id = st.enrollments.insert("admin", pending);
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
    // Again: the confirmation may have run out since the start.
    confirm::require(&st, &headers).await?;
    let ip = client_ip(&st.cfg, &headers, peer);
    let pending = st
        .enrollments
        .take(&req.id)
        .ok_or(AppError::Unauthorized("timed out, try again"))?;
    store(&st, &st.admin_webauthn, pending, &req.credential, &by, &ip).await?;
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
    // Never the last one: that would lock the admin site. Removing the last passkey
    // stays a job for `tessera passkeys remove` on the server.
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
