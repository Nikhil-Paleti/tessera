//! Being on the owner's tailnet isn't enough to change who can get in: adding or
//! removing a passkey, making a token and allowing a web app also need a passkey, used
//! within the last five minutes. Malware or a borrowed phone on the tailnet can't press a finger.
//!
//! There is no exception for a database with no passkeys: the first one comes from a
//! `tessera setup` link, made on the server.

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

/// Confirmations given in the last five minutes, by hash of their cookie value, with
/// the passkey that gave each one.
pub struct Confirmations(Mutex<HashMap<String, (Instant, i64)>>);

impl Confirmations {
    pub fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    fn grant(&self, passkey_id: i64) -> String {
        let token = random_token();
        let mut ok = self.0.lock().expect("confirm lock poisoned");
        ok.retain(|_, (at, _)| at.elapsed() < VALID);
        ok.insert(hash_token(&token), (Instant::now(), passkey_id));
        token
    }

    /// Forget one confirmation, e.g. on sign-out.
    fn end(&self, token: &str) {
        self.0
            .lock()
            .expect("confirm lock poisoned")
            .remove(&hash_token(token));
    }

    /// Forget every confirmation, e.g. when a passkey is removed.
    pub fn clear(&self) {
        self.0.lock().expect("confirm lock poisoned").clear();
    }

    /// The passkey behind this confirmation, if it is still fresh.
    fn holds(&self, token: &str) -> Option<i64> {
        let ok = self.0.lock().expect("confirm lock poisoned");
        ok.get(&hash_token(token))
            .filter(|(at, _)| at.elapsed() < VALID)
            .map(|(_, passkey_id)| *passkey_id)
    }
}

/// `Ok` if this request may change access: a passkey confirmation from the last five
/// minutes, made with a passkey that still exists.
pub async fn require(st: &SharedState, headers: &HeaderMap) -> Result<(), AppError> {
    if passkey_count(st).await? == 0 {
        return Err(AppError::BadRequest(
            "no passkeys yet: run `tessera setup --name <device>` on the server",
        ));
    }
    if confirmed(st, headers).await? {
        return Ok(());
    }
    Err(AppError::Forbidden("confirm_required"))
}

/// A fresh confirmation whose passkey still exists. The check against the database
/// matters when the passkey is removed from the server's shell, which can't reach
/// this process's memory.
async fn confirmed(st: &SharedState, headers: &HeaderMap) -> Result<bool, AppError> {
    let ids: Vec<i64> = cookies(headers, cookie_name(st))
        .filter_map(|t| st.confirmations.holds(t))
        .collect();
    for id in ids {
        let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM passkey WHERE id = ?")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
        if exists.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn passkey_count(st: &SharedState) -> Result<i64, AppError> {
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
    pub(super) id: String,
    pub(super) credential: PublicKeyCredential,
}

/// Step 2: check the signature, then allow changes for five minutes.
pub async fn finish(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FinishRequest>,
) -> Result<Response, AppError> {
    let ip = client_ip(&st.cfg, &headers, peer);
    let (id, name) = check_passkey(&st, &ip, req, "confirm_failed").await?;
    db::audit(&st.db, "admin_confirmed", Some(&name), Some(&ip)).await;
    Ok((
        [(header::SET_COOKIE, grant_cookie(&st, id))],
        Json(json!({ "ok": true })),
    )
        .into_response())
}

/// The passkey answering an admin challenge from [`start`]: its id and name, once
/// the signature checks out. A bad answer is audited as `failed`.
pub(super) async fn check_passkey(
    st: &SharedState,
    ip: &str,
    req: FinishRequest,
    failed: &str,
) -> Result<(i64, String), AppError> {
    let state = st
        .admin_checks
        .take(&req.id)
        .ok_or(AppError::Unauthorized("timed out, try again"))?;
    let Ok(result) = st
        .admin_webauthn
        .finish_passkey_authentication(&req.credential, &state)
    else {
        db::audit(&st.db, failed, None, Some(ip)).await;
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
    Ok((stored.id, stored.name))
}

/// A `Set-Cookie` value allowing changes for five minutes, for `passkey_id`.
pub(super) fn grant_cookie(st: &SharedState, passkey_id: i64) -> String {
    format!(
        "{}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict{}",
        cookie_name(st),
        st.confirmations.grant(passkey_id),
        VALID.as_secs(),
        secure(st)
    )
}

/// A `Set-Cookie` value that ends this browser's confirmation, server side too.
pub(super) fn end_cookie(st: &SharedState, headers: &HeaderMap) -> String {
    for t in cookies(headers, cookie_name(st)) {
        st.confirmations.end(t);
    }
    format!(
        "{}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{}",
        cookie_name(st),
        secure(st)
    )
}

pub(super) fn secure(st: &SharedState) -> &'static str {
    if st.cfg.admin_origin.scheme() == "https" {
        "; Secure"
    } else {
        ""
    }
}

/// Every value sent for cookie `name`.
pub(super) fn cookies<'a>(headers: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> {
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
        let token = c.grant(7);
        assert_eq!(c.holds(&token), Some(7));
        assert_eq!(c.holds("forged"), None);
        c.clear();
        assert_eq!(c.holds(&token), None);
    }
}
