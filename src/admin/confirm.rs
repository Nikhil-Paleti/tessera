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

const COOKIE: &str = "tessera_admin_ok";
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

    fn holds(&self, token: &str) -> bool {
        let ok = self.0.lock().expect("confirm lock poisoned");
        ok.get(&hash_token(token))
            .is_some_and(|at| at.elapsed() < VALID)
    }
}

/// `Ok` if this request may change access: a fresh confirmation, or no passkeys yet.
pub async fn require(st: &SharedState, headers: &HeaderMap) -> Result<(), AppError> {
    let confirmed = cookie(headers).is_some_and(|t| st.confirmations.holds(t));
    if confirmed {
        return Ok(());
    }
    let passkeys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkey")
        .fetch_one(&st.db)
        .await?;
    if passkeys == 0 {
        return Ok(());
    }
    Err(AppError::Forbidden("confirm_required"))
}

/// Step 1: a challenge for any registered passkey.
pub async fn start(State(st): State<SharedState>) -> Result<Json<serde_json::Value>, AppError> {
    let passkeys: Vec<_> = db::list_passkeys(&st.db)
        .await?
        .into_iter()
        .map(|p| p.passkey)
        .collect();
    let (options, state) = st
        .webauthn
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
    let ip = client_ip(&headers, peer);
    let state = st
        .admin_checks
        .take(&req.id)
        .ok_or(AppError::Unauthorized("timed out, try again"))?;
    let Ok(result) = st
        .webauthn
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
        "{COOKIE}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict{secure}",
        st.confirmations.grant(),
        VALID.as_secs()
    );
    Ok(([(header::SET_COOKIE, set)], Json(json!({ "ok": true }))).into_response())
}

fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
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
    }
}
