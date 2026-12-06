//! Agent tokens: `tsr_` + 32 random bytes. Sent directly on every request and
//! checked against the database each time, so revoking takes effect at once.

use axum::http::Method;
use sqlx::SqlitePool;

use crate::crypto::{hash_token, now, random_token};
use crate::error::AppError;

const PREFIX: &str = "tsr_";
/// Don't write `last_used_at` on every request.
const TOUCH_EVERY_SECS: i64 = 60;

/// A new token's secret, shown once. The database keeps only its hash.
pub fn new_secret() -> (String, String) {
    let secret = format!("{PREFIX}{}", random_token());
    let hash = hash_token(&secret);
    (secret, hash)
}

/// `read` tokens may only look; `read-write` tokens may do anything.
pub fn scope_allows(scope: &str, method: &Method) -> bool {
    match scope {
        "read-write" => true,
        "read" => matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS),
        _ => false,
    }
}

/// An app is named by its host, e.g. `slate.nikhilpaleti.com`.
pub fn valid_app(app: &str) -> bool {
    (1..=253).contains(&app.len())
        && app
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
        && !app.starts_with(['.', '-'])
}

#[derive(sqlx::FromRow)]
struct TokenRow {
    id: i64,
    name: String,
    app: String,
    scope: String,
    expires_at: Option<i64>,
    last_used_at: Option<i64>,
}

pub struct Grant {
    pub name: String,
    pub scope: String,
}

/// The token's grant, if `secret` is a live token for `app` that allows `method`.
pub async fn check(
    db: &SqlitePool,
    secret: &str,
    app: &str,
    method: &Method,
) -> Result<Option<Grant>, AppError> {
    if !secret.starts_with(PREFIX) {
        return Ok(None);
    }
    let row: Option<TokenRow> = sqlx::query_as(
        "SELECT id, name, app, scope, expires_at, last_used_at FROM token WHERE secret_hash = ?",
    )
    .bind(hash_token(secret))
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };

    let t = now();
    if row.app != app || row.expires_at.is_some_and(|e| t >= e) || !scope_allows(&row.scope, method)
    {
        return Ok(None);
    }
    if row
        .last_used_at
        .is_none_or(|last| t - last >= TOUCH_EVERY_SECS)
    {
        sqlx::query("UPDATE token SET last_used_at = ? WHERE id = ?")
            .bind(t)
            .bind(row.id)
            .execute(db)
            .await?;
    }
    Ok(Some(Grant {
        name: row.name,
        scope: row.scope,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_tokens_only_read() {
        assert!(scope_allows("read", &Method::GET));
        assert!(!scope_allows("read", &Method::POST));
        assert!(!scope_allows("read", &Method::DELETE));
        assert!(scope_allows("read-write", &Method::POST));
        assert!(!scope_allows("admin", &Method::GET));
    }

    #[test]
    fn apps_are_plain_host_names() {
        assert!(valid_app("slate.nikhilpaleti.com"));
        assert!(valid_app("localhost"));
        assert!(!valid_app(""));
        assert!(!valid_app("Slate.nikhilpaleti.com"));
        assert!(!valid_app("slate.nikhilpaleti.com:443"));
        assert!(!valid_app("https://slate.nikhilpaleti.com"));
        assert!(!valid_app(".nikhilpaleti.com"));
    }

    #[test]
    fn secrets_have_the_prefix_and_hash_matches() {
        let (secret, hash) = new_secret();
        assert!(secret.starts_with("tsr_"));
        assert_eq!(hash, hash_token(&secret));
    }
}
