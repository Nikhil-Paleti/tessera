//! Carrying a signed-in browser from the login site to an app.
//!
//! An app's cookie can only be set by the app's own origin. When `/verify` sees a
//! browser with no cookie for the app, it sends it to the login site; once signed
//! in there, the login site makes a one-time code and sends the browser to
//! `https://<app>/.tessera/callback?code=…`. Caddy asks `/verify` about that request
//! too, and `/verify` answers it itself: it spends the code, sets the app's cookie
//! and redirects to the page the browser first asked for. The app never sees it.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use webauthn_rs::prelude::Url;

use super::SharedState;
use crate::crypto::{hash_token, now, random_token};
use crate::error::AppError;
use crate::session;

/// The path on every app that `/verify` keeps for itself.
pub const CALLBACK: &str = "/.tessera/callback";
/// A code is used straight away by a redirect; a minute is plenty.
const CODE_SECS: i64 = 60;

/// Where to send the browser so that the app at `page` gets a cookie for session
/// `session_hash` and then shows `page`.
pub async fn start(st: &SharedState, session_hash: &str, page: &Url) -> Result<Url, AppError> {
    let origin = page.origin().ascii_serialization();
    let mut path = page.path().to_owned();
    // `//host` or `/\host` would send the browser to another site.
    if path.starts_with("//") || path.starts_with("/\\") {
        path = "/".to_owned();
    }
    if let Some(query) = page.query() {
        path.push('?');
        path.push_str(query);
    }
    let code = random_token();
    sqlx::query(
        "INSERT INTO app_handoff (code_hash, session_hash, origin, path, expires_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(hash_token(&code))
    .bind(session_hash)
    .bind(&origin)
    .bind(&path)
    .bind(now() + CODE_SECS)
    .execute(&st.db)
    .await?;
    let mut url = Url::parse(&origin)
        .and_then(|u| u.join(CALLBACK))
        .map_err(|e| AppError::Internal(format!("callback URL: {e}")))?;
    url.query_pairs_mut().append_pair("code", &code);
    Ok(url)
}

/// `/verify`'s answer to `<app>/.tessera/callback?code=…`: spend the code, set the
/// app's cookie, and go on to the page first asked for.
pub async fn finish(st: &SharedState, callback: &Url) -> Result<Response, AppError> {
    let refused = AppError::Forbidden(
        "this sign-in link has expired or was already used: open the app again",
    );
    let Some(code) = callback
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
    else {
        return Err(refused);
    };
    // Spent the moment it is read, whatever happens next.
    let row: Option<(String, String, String, i64)> = sqlx::query_as(
        "DELETE FROM app_handoff WHERE code_hash = ?
         RETURNING session_hash, origin, path, expires_at",
    )
    .bind(hash_token(&code))
    .fetch_optional(&st.db)
    .await?;
    let Some((session_hash, origin, path, expires_at)) = row else {
        return Err(refused);
    };
    if origin != callback.origin().ascii_serialization() || now() >= expires_at {
        return Err(refused);
    }
    if session::lookup(&st.db, session_hash.clone())
        .await?
        .is_none()
    {
        return Err(refused);
    }
    let token = session::open_app(&st.db, &session_hash, &origin).await?;
    let location = HeaderValue::from_str(&path)
        .map_err(|_| AppError::Internal("stored path is not a header value".into()))?;
    let cookie = HeaderValue::from_str(&session::set_app_cookie(&st.cfg, &token))
        .map_err(|_| AppError::Internal("cookie is not a header value".into()))?;
    Ok((
        StatusCode::SEE_OTHER,
        [(header::LOCATION, location), (header::SET_COOKIE, cookie)],
    )
        .into_response())
}

/// Remove codes that ran out unused.
pub async fn sweep(db: &sqlx::SqlitePool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM app_handoff WHERE expires_at <= ?")
        .bind(now())
        .execute(db)
        .await?
        .rows_affected())
}
