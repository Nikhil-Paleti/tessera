//! Browser sessions: a random cookie value, stored hashed.
//! 30-day sliding expiry with a hard 90-day cap.
//!
//! The login site holds the session in its own host-only cookie. Each app gets a
//! host-only cookie of its own (an app session), tied to that session and to the
//! app's origin, so a cookie that leaks from one app opens nothing else.

use axum::http::HeaderMap;
use axum::http::header::COOKIE;
use sqlx::SqlitePool;

use crate::config::Config;
use crate::crypto::{hash_token, now, random_token};
use crate::error::AppError;

/// Over https, `__Host-` makes the browser refuse any cookie of that name that names a
/// `Domain`, so a sibling host can neither read nor plant one. Plain http (dev)
/// can't use the prefix.
fn cookie_name(cfg: &Config) -> &'static str {
    if cfg.secure_cookies() {
        "__Host-tessera_session"
    } else {
        "tessera_session"
    }
}

fn app_cookie_name(cfg: &Config) -> &'static str {
    if cfg.secure_cookies() {
        "__Host-tessera_app"
    } else {
        "tessera_app"
    }
}
const IDLE_SECS: i64 = 30 * 24 * 3600;
const MAX_SECS: i64 = 90 * 24 * 3600;
/// Don't write to the DB on every request; slide the expiry at most hourly.
const TOUCH_EVERY_SECS: i64 = 3600;

pub struct Session {
    pub id_hash: String,
    pub passkey_name: String,
    /// When the passkey sign-in behind this session happened.
    pub created_at: i64,
}

impl Session {
    /// Was the passkey used for this session within the last `secs` seconds?
    pub fn signed_in_within(&self, secs: i64) -> bool {
        now() - self.created_at < secs
    }
}

/// Create a session and return the raw cookie value (never stored).
///
/// `old` is the session this browser already had. The new cookie takes its place, so
/// signing out could never reach it again: it ends here, and the apps it opened move to
/// the new session and end with that one.
pub async fn create(
    db: &SqlitePool,
    passkey_id: i64,
    user_agent: Option<&str>,
    old: Option<&Session>,
) -> Result<String, AppError> {
    let token = random_token();
    let hash = hash_token(&token);
    let t = now();
    let mut tx = db.begin().await?;
    sqlx::query(
        "INSERT INTO session (id_hash, passkey_id, created_at, last_seen_at, expires_at, user_agent)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&hash)
    .bind(passkey_id)
    .bind(t)
    .bind(t)
    .bind(t + IDLE_SECS)
    .bind(user_agent)
    .execute(&mut *tx)
    .await?;
    if let Some(old) = old {
        sqlx::query("UPDATE app_session SET session_hash = ? WHERE session_hash = ?")
            .bind(&hash)
            .bind(&old.id_hash)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM session WHERE id_hash = ?")
            .bind(&old.id_hash)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(token)
}

/// The login site's session for this request, if its cookie is present and valid.
/// The first valid cookie wins, should the browser send more than one.
pub async fn current(
    db: &SqlitePool,
    cfg: &Config,
    headers: &HeaderMap,
) -> Result<Option<Session>, AppError> {
    for token in cookie_values(headers, cookie_name(cfg)) {
        if let Some(session) = lookup(db, hash_token(&token)).await? {
            return Ok(Some(session));
        }
    }
    Ok(None)
}

/// The session behind this request's app cookie, if it was made for `origin` (the
/// app being asked about) and the session it belongs to is still valid. The cookie has
/// the hard cap too: its session may be newer than it is (see [`create`]).
pub async fn current_app(
    db: &SqlitePool,
    cfg: &Config,
    headers: &HeaderMap,
    origin: &str,
) -> Result<Option<Session>, AppError> {
    for token in cookie_values(headers, app_cookie_name(cfg)) {
        let session_hash: Option<String> = sqlx::query_scalar(
            "SELECT session_hash FROM app_session
             WHERE id_hash = ? AND origin = ? AND created_at > ?",
        )
        .bind(hash_token(&token))
        .bind(origin)
        .bind(now() - MAX_SECS)
        .fetch_optional(db)
        .await?;
        if let Some(hash) = session_hash
            && let Some(session) = lookup(db, hash).await?
        {
            return Ok(Some(session));
        }
    }
    Ok(None)
}

/// Give the app at `origin` a cookie of its own for session `session_hash`. Returns the
/// raw cookie value (never stored).
pub async fn open_app(
    db: &SqlitePool,
    session_hash: &str,
    origin: &str,
) -> Result<String, AppError> {
    let token = random_token();
    sqlx::query(
        "INSERT INTO app_session (id_hash, session_hash, origin, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(hash_token(&token))
    .bind(session_hash)
    .bind(origin)
    .bind(now())
    .execute(db)
    .await?;
    Ok(token)
}

/// The session stored as `id_hash`, if it is still valid. Slides its expiry.
pub async fn lookup(db: &SqlitePool, id_hash: String) -> Result<Option<Session>, AppError> {
    let row: Option<(i64, i64, i64, String)> = sqlx::query_as(
        "SELECT s.created_at, s.last_seen_at, s.expires_at, p.name
         FROM session s JOIN passkey p ON p.id = s.passkey_id
         WHERE s.id_hash = ?",
    )
    .bind(&id_hash)
    .fetch_optional(db)
    .await?;
    let Some((created_at, last_seen_at, expires_at, passkey_name)) = row else {
        return Ok(None);
    };

    let t = now();
    if t >= expires_at || t >= created_at + MAX_SECS {
        delete(db, &id_hash).await?;
        return Ok(None);
    }
    if t - last_seen_at >= TOUCH_EVERY_SECS {
        sqlx::query("UPDATE session SET last_seen_at = ?, expires_at = ? WHERE id_hash = ?")
            .bind(t)
            .bind((t + IDLE_SECS).min(created_at + MAX_SECS))
            .bind(&id_hash)
            .execute(db)
            .await?;
    }
    Ok(Some(Session {
        id_hash,
        passkey_name,
        created_at,
    }))
}

pub async fn delete(db: &SqlitePool, id_hash: &str) -> Result<(), AppError> {
    sqlx::query("DELETE FROM session WHERE id_hash = ?")
        .bind(id_hash)
        .execute(db)
        .await?;
    Ok(())
}

/// `Set-Cookie` value for a new session. The browser keeps it up to the hard cap;
/// the server decides whether it is still valid.
pub fn set_cookie(cfg: &Config, token: &str) -> String {
    cookie(cookie_name(cfg), cfg, token, MAX_SECS)
}

pub fn clear_cookie(cfg: &Config) -> String {
    cookie(cookie_name(cfg), cfg, "", 0)
}

/// `Set-Cookie` value for an app's own cookie, sent from the app's origin.
pub fn set_app_cookie(cfg: &Config, token: &str) -> String {
    cookie(app_cookie_name(cfg), cfg, token, MAX_SECS)
}

/// Host-only (no `Domain`): the browser sends it back to the host that set it alone.
fn cookie(name: &str, cfg: &Config, value: &str, max_age: i64) -> String {
    let mut c = format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax");
    if cfg.secure_cookies() {
        c.push_str("; Secure");
    }
    c
}

/// Every value of cookie `name` sent, at most four.
pub fn cookie_values(headers: &HeaderMap, name: &str) -> Vec<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(n, value)| *n == name && !value.is_empty())
        .map(|(_, value)| value.to_owned())
        .take(4)
        .collect()
}

/// Remove sessions past their expiry. They already fail on use; this keeps the table
/// small and the admin list true.
pub async fn sweep(db: &SqlitePool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM session WHERE expires_at <= ?")
        .bind(now())
        .execute(db)
        .await?
        .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn finds_cookie_among_others() {
        let mut h = HeaderMap::new();
        h.append(
            COOKIE,
            HeaderValue::from_static("a=1; tessera_session=abc; b=2"),
        );
        assert_eq!(cookie_values(&h, "tessera_session"), ["abc"]);
    }

    #[test]
    fn ignores_similar_names_and_empty_values() {
        let mut h = HeaderMap::new();
        h.append(
            COOKIE,
            HeaderValue::from_static("xtessera_session=abc; tessera_session="),
        );
        assert_eq!(cookie_values(&h, "tessera_session"), Vec::<String>::new());
    }
}
