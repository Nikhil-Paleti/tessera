//! Signing in to the admin site with a passkey, for installs that don't keep it on
//! the tailnet (`TESSERA_ADMIN_TAILSCALE=off`). A sign-in lasts ten minutes from the
//! moment it was made, whatever happens in between, and lives only in this process:
//! restarting tessera signs everyone out of the admin site.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, header};
use axum::response::{AppendHeaders, IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::PublicKeyCredential;

use super::confirm;
use crate::crypto::{hash_token, random_token};
use crate::db;
use crate::error::AppError;
use crate::web::{SharedState, client_ip, login};

/// `__Host-` (https only) means no sibling subdomain can set or shadow it.
pub const COOKIE: &str = "__Host-tessera_admin";
pub const DEV_COOKIE: &str = "tessera_admin";
pub const VALID: Duration = Duration::from_mins(10);

/// Admin sign-ins from the last ten minutes, by hash of their cookie value, with the
/// credential ID of the passkey that made each one.
pub struct AdminSessions(Mutex<HashMap<String, (Instant, String)>>);

impl AdminSessions {
    pub fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    /// A new sign-in by the passkey `cred_id`; returns the cookie value.
    pub fn grant(&self, cred_id: String) -> String {
        let token = random_token();
        let mut all = self.0.lock().expect("admin session lock poisoned");
        all.retain(|_, (at, _)| at.elapsed() < VALID);
        all.insert(hash_token(&token), (Instant::now(), cred_id));
        token
    }

    /// End one sign-in, e.g. on sign-out.
    pub fn end(&self, token: &str) {
        self.0
            .lock()
            .expect("admin session lock poisoned")
            .remove(&hash_token(token));
    }

    /// End every sign-in: signing out of the login site, or "sign out everywhere".
    pub fn clear(&self) {
        self.0.lock().expect("admin session lock poisoned").clear();
    }

    /// The passkey behind this sign-in, if it is under ten minutes old.
    fn holds(&self, token: &str) -> Option<String> {
        let all = self.0.lock().expect("admin session lock poisoned");
        all.get(&hash_token(token))
            .filter(|(at, _)| at.elapsed() < VALID)
            .map(|(_, cred_id)| cred_id.clone())
    }
}

pub fn cookie_name(st: &SharedState) -> &'static str {
    if st.cfg.admin_origin.scheme() == "https" {
        COOKIE
    } else {
        DEV_COOKIE
    }
}

/// The name of the passkey this browser signed in to the admin site with, if the
/// sign-in is fresh and the passkey still exists. Removing a passkey from the server's
/// shell can't reach this process's memory, so the database is asked every time.
pub async fn signed_in(st: &SharedState, headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let cred_ids: Vec<String> = super::confirm::cookies(headers, cookie_name(st))
        .filter_map(|t| st.admin_sessions.holds(t))
        .collect();
    for cred_id in cred_ids {
        let name = db::passkey_name(&st.db, &cred_id).await?;
        if name.is_some() {
            return Ok(name);
        }
    }
    Ok(None)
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
    let session = format!(
        "{}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict{}",
        cookie_name(&st),
        st.admin_sessions.grant(stored.cred_id()),
        VALID.as_secs(),
        confirm::secure(&st)
    );
    Ok((
        AppendHeaders([
            (header::SET_COOKIE, session),
            (
                header::SET_COOKIE,
                confirm::grant_cookie(&st, stored.cred_id()),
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
    let name = signed_in(&st, &headers).await?;
    for t in confirm::cookies(&headers, cookie_name(&st)) {
        st.admin_sessions.end(t);
    }
    if let Some(name) = name {
        let ip = client_ip(&st.cfg, &headers, peer);
        db::audit(&st.db, "admin_signed_out", Some(&name), Some(&ip)).await;
    }
    let gone = format!(
        "{}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{}",
        cookie_name(&st),
        confirm::secure(&st)
    );
    Ok((
        AppendHeaders([
            (header::SET_COOKIE, gone),
            (header::SET_COOKIE, confirm::end_cookie(&st, &headers)),
        ]),
        Json(json!({ "ok": true })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_ins_are_remembered_by_token_until_ended() {
        let s = AdminSessions::new();
        let token = s.grant("a".into());
        assert_eq!(s.holds(&token), Some("a".into()));
        assert_eq!(s.holds("forged"), None);
        s.end(&token);
        assert_eq!(s.holds(&token), None);
        let other = s.grant("b".into());
        s.clear();
        assert_eq!(s.holds(&other), None);
    }
}
