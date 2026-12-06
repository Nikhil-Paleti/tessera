//! Browser sessions: a random cookie value, stored hashed.
//! 30-day sliding expiry with a hard 90-day cap.

use axum::http::HeaderMap;
use axum::http::header::COOKIE;
use sqlx::SqlitePool;

use crate::config::Config;
use crate::crypto::{hash_token, now, random_token};
use crate::error::AppError;

pub const COOKIE_NAME: &str = "tessera_session";
const IDLE_SECS: i64 = 30 * 24 * 3600;
const MAX_SECS: i64 = 90 * 24 * 3600;
/// Don't write to the DB on every request; slide the expiry at most hourly.
const TOUCH_EVERY_SECS: i64 = 3600;

pub struct Session {
    pub id_hash: String,
    pub passkey_name: String,
    pub expires_at: i64,
}

/// Create a session and return the raw cookie value (never stored).
pub async fn create(
    db: &SqlitePool,
    passkey_id: i64,
    user_agent: Option<&str>,
) -> Result<String, AppError> {
    let token = random_token();
    let t = now();
    sqlx::query(
        "INSERT INTO session (id_hash, passkey_id, created_at, last_seen_at, expires_at, user_agent)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(hash_token(&token))
    .bind(passkey_id)
    .bind(t)
    .bind(t)
    .bind(t + IDLE_SECS)
    .bind(user_agent)
    .execute(db)
    .await?;
    Ok(token)
}

/// The session for this request, if the cookie is present and still valid.
pub async fn current(db: &SqlitePool, headers: &HeaderMap) -> Result<Option<Session>, AppError> {
    let Some(token) = cookie_value(headers) else {
        return Ok(None);
    };
    let id_hash = hash_token(&token);
    let row: Option<(i64, i64, i64, String)> = sqlx::query_as(
        "SELECT s.created_at, s.last_seen_at, s.expires_at, p.name
         FROM session s JOIN passkey p ON p.id = s.passkey_id
         WHERE s.id_hash = ?",
    )
    .bind(&id_hash)
    .fetch_optional(db)
    .await?;
    let Some((created_at, last_seen_at, mut expires_at, passkey_name)) = row else {
        return Ok(None);
    };

    let t = now();
    if t >= expires_at || t >= created_at + MAX_SECS {
        delete(db, &id_hash).await?;
        return Ok(None);
    }
    if t - last_seen_at >= TOUCH_EVERY_SECS {
        expires_at = (t + IDLE_SECS).min(created_at + MAX_SECS);
        sqlx::query("UPDATE session SET last_seen_at = ?, expires_at = ? WHERE id_hash = ?")
            .bind(t)
            .bind(expires_at)
            .bind(&id_hash)
            .execute(db)
            .await?;
    }
    Ok(Some(Session {
        id_hash,
        passkey_name,
        expires_at,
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
    cookie(cfg, token, MAX_SECS)
}

pub fn clear_cookie(cfg: &Config) -> String {
    cookie(cfg, "", 0)
}

fn cookie(cfg: &Config, value: &str, max_age: i64) -> String {
    let mut c = format!("{COOKIE_NAME}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax");
    if cfg.secure_cookies() {
        c.push_str("; Secure");
    }
    if let Some(domain) = &cfg.cookie_domain {
        c.push_str("; Domain=");
        c.push_str(domain);
    }
    c
}

/// The stored id of the session this request's cookie names, if any. Not checked against the DB.
pub fn cookie_id(headers: &HeaderMap) -> Option<String> {
    cookie_value(headers).map(|v| hash_token(&v))
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, value)| *name == COOKIE_NAME && !value.is_empty())
        .map(|(_, value)| value.to_owned())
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
        assert_eq!(cookie_value(&h).as_deref(), Some("abc"));
    }

    #[test]
    fn ignores_similar_names_and_empty_values() {
        let mut h = HeaderMap::new();
        h.append(
            COOKIE,
            HeaderValue::from_static("xtessera_session=abc; tessera_session="),
        );
        assert_eq!(cookie_value(&h), None);
    }
}
