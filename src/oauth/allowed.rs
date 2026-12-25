//! The web addresses OAuth may send people back to, one per app. They start as
//! `TESSERA_OAUTH_REDIRECTS`; what the owner allows or removes on the admin site is kept
//! in the database and wins over it. It is read on every check, so a change counts at once.

use serde::Deserialize;
use sqlx::SqlitePool;

use crate::config::Config;
use crate::error::AppError;

/// Choices are rows of `setting`, named this and then the address, which any older
/// version ignores.
const PREFIX: &str = "oauth_redirect:";

/// What the owner chose for one address on the admin site.
#[derive(Deserialize)]
struct Choice {
    allowed: bool,
}

/// Is exactly this address allowed? The loopback setting isn't looked at here.
pub async fn is_allowed(db: &SqlitePool, cfg: &Config, uri: &str) -> Result<bool, AppError> {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM setting WHERE name = ?")
        .bind(format!("{PREFIX}{uri}"))
        .fetch_optional(db)
        .await?;
    match value {
        Some(value) => Ok(serde_json::from_str::<Choice>(&value)?.allowed),
        None => Ok(cfg.oauth_redirects.iter().any(|allowed| allowed == uri)),
    }
}
