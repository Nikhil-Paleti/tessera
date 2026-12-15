//! Being on the owner's tailnet isn't enough to change who can get in: adding or
//! removing a passkey and making a token also need a passkey, used within the last
//! five minutes. Malware or a borrowed phone on the tailnet can't press a finger.
//!
//! The one exception is a database with no passkeys at all, so the first can be added.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use webauthn_rs::prelude::PublicKeyCredential;

use crate::crypto::{hash_token, random_token};
use crate::db;
use crate::error::AppError;
use crate::web::{SharedState, client_ip};

/// `__Host-` (https only) means no sibling subdomain can set or shadow it.
const COOKIE: &str = "__Host-tessera_admin_ok";
const DEV_COOKIE: &str = "tessera_admin_ok";
const VALID: Duration = Duration::from_mins(5);

/// Confirmations given in the last five minutes, by hash of their cookie value.
pub struct Confirmations(Mutex<HashMap<String, Instant>>);

impl Confirmations {
    pub fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    fn grant(&self) -> String {
        let token = random_token();
        let mut ok = self.0.lock().expect("confirm lock poisoned");
        ok.retain(|_, at| at.elapsed() < VALID);
        ok.insert(hash_token(&token), Instant::now());
        token
    }

    /// Forget every confirmation, e.g. when a passkey is removed.
    pub fn clear(&self) {
        self.0.lock().expect("confirm lock poisoned").clear();
    }

    fn holds(&self, token: &str) -> bool {
        let ok = self.0.lock().expect("confirm lock poisoned");
        ok.get(&hash_token(token))
            .is_some_and(|at| at.elapsed() < VALID)
    }
}

/// `Ok` if this request may change access: a fresh confirmation, or no passkeys yet.
pub async fn require(st: &SharedState, headers: &HeaderMap) -> Result<(), AppError> {
    if confirmed(st, headers) || passkey_count(st).await? == 0 {
        return Ok(());
    }
    Err(AppError::Forbidden("confirm_required"))
}

/// Like [`require`], but with no passkeys the answer is no: tokens made before the
/// first passkey would outlive it.
pub async fn require_passkey(st: &SharedState, headers: &HeaderMap) -> Result<(), AppError> {
    if passkey_count(st).await? == 0 {
        return Err(AppError::BadRequest("add a passkey first"));
    }
    if confirmed(st, headers) {
        return Ok(());
    }
    Err(AppError::Forbidden("confirm_required"))
}

fn confirmed(st: &SharedState, headers: &HeaderMap) -> bool {
    cookies(headers, cookie_name(st)).any(|t| st.confirmations.holds(t))
}

async fn passkey_count(st: &SharedState) -> Result<i64, AppError> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM passkey")
        .fetch_one(&st.db)
        .await?)
}

fn cookie_name(st: &SharedState) -> &'static str {
    if st.cfg.admin_origin.scheme() == "https" {
        COOKIE
    } else {
        DEV_COOKIE
    }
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

    let secure = if st.cfg.admin_origin.scheme() == "https" {
        "; Secure"
    } else {
        ""
    };
    let set = format!(
        "{}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict{secure}",
        cookie_name(&st),
        st.confirmations.grant(),
        VALID.as_secs()
    );
    Ok(([(header::SET_COOKIE, set)], Json(json!({ "ok": true }))).into_response())
}

/// Every value sent for cookie `name`.
fn cookies<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(move |(n, _)| *n == name)
        .map(|(_, value)| value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmations_are_remembered_by_token() {
        let c = Confirmations::new();
        let token = c.grant();
        assert!(c.holds(&token));
        assert!(!c.holds("forged"));
        c.clear();
        assert!(!c.holds(&token));
    }
}
