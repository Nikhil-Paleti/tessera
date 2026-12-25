//! The web addresses OAuth may send people back to, one per app. They start as
//! `TESSERA_OAUTH_REDIRECTS`; what the owner allows or removes on the admin site is kept
//! in the database and wins over it. It is read on every check, so a change counts at once.

use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use webauthn_rs::prelude::Url;

use crate::config::{Config, is_web_callback};
use crate::error::AppError;

/// Choices are rows of `setting`, named this and then the address, which any older
/// version ignores.
const PREFIX: &str = "oauth_redirect:";
/// The longest address a client may register, and so the longest worth allowing.
pub const MAX_LEN: usize = 512;
/// The most apps the owner can add.
const MAX_ADDED: i64 = 50;

/// What the owner chose for one address on the admin site.
#[derive(Serialize, Deserialize)]
struct Choice {
    allowed: bool,
    /// The name the owner gave it, when it was added there.
    name: Option<String>,
}

/// An app that may connect, as the admin site lists it.
#[derive(Serialize)]
pub struct AllowedApp {
    pub name: String,
    pub uri: String,
}

/// Is exactly this address allowed? The loopback setting isn't looked at here.
pub async fn is_allowed(db: &SqlitePool, cfg: &Config, uri: &str) -> Result<bool, AppError> {
    Ok(match choice(db, uri).await? {
        Some(choice) => choice.allowed,
        None => from_server(cfg, uri),
    })
}

/// Every allowed address: the server's own first, then the added ones, oldest first.
pub async fn list(db: &SqlitePool, cfg: &Config) -> Result<Vec<AllowedApp>, AppError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT substr(name, ?), value FROM setting WHERE name GLOB ? ORDER BY rowid",
    )
    .bind(i64::try_from(PREFIX.len() + 1).expect("a short prefix"))
    .bind(format!("{PREFIX}*"))
    .fetch_all(db)
    .await?;
    let mut chosen = Vec::with_capacity(rows.len());
    for (uri, value) in rows {
        chosen.push((uri, serde_json::from_str::<Choice>(&value)?));
    }
    let mut uris: Vec<&str> = Vec::new();
    let all = cfg
        .oauth_redirects
        .iter()
        .chain(chosen.iter().map(|(uri, _)| uri));
    for uri in all {
        if !uris.contains(&uri.as_str()) {
            uris.push(uri);
        }
    }
    Ok(uris
        .into_iter()
        .filter_map(|uri| {
            let choice = chosen.iter().find(|(u, _)| u == uri).map(|(_, c)| c);
            if choice.is_some_and(|c| !c.allowed) {
                return None;
            }
            let name = choice.and_then(|c| c.name.clone());
            Some(AllowedApp {
                name: name.unwrap_or_else(|| usual_name(uri)),
                uri: uri.to_owned(),
            })
        })
        .collect())
}

/// Allow `uri`, under the name the owner gave it.
pub async fn add(db: &SqlitePool, cfg: &Config, name: &str, uri: &str) -> Result<(), AppError> {
    // Visible ASCII only: what the admin page shows is then the whole address.
    if uri.len() > MAX_LEN || !uri.bytes().all(|b| b.is_ascii_graphic()) || !is_web_callback(uri) {
        return Err(AppError::BadRequest(
            "The return address must be a full https address, with no # in it.",
        ));
    }
    if is_allowed(db, cfg, uri).await? {
        return Err(AppError::BadRequest(
            "That return address is already allowed.",
        ));
    }
    let choice = Choice {
        allowed: true,
        name: Some(name.to_owned()),
    };
    // Counted and added in one statement, so two at once can't pass the cap.
    let added = sqlx::query(
        "INSERT INTO setting (name, value) SELECT ?, ?
         WHERE (SELECT COUNT(*) FROM setting WHERE name GLOB ? AND value ->> '$.allowed') < ?
         ON CONFLICT (name) DO UPDATE SET value = excluded.value",
    )
    .bind(format!("{PREFIX}{uri}"))
    .bind(serde_json::to_string(&choice)?)
    .bind(format!("{PREFIX}*"))
    .bind(MAX_ADDED)
    .execute(db)
    .await?
    .rows_affected();
    if added == 0 {
        return Err(AppError::BadRequest(
            "That's as many apps as tessera keeps. Remove one first.",
        ));
    }
    Ok(())
}

/// Stop allowing `uri`. Returns the name it had, or `None` if it wasn't allowed.
pub async fn remove(db: &SqlitePool, cfg: &Config, uri: &str) -> Result<Option<String>, AppError> {
    let Some(app) = list(db, cfg).await?.into_iter().find(|a| a.uri == uri) else {
        return Ok(None);
    };
    // Remembered as removed, not forgotten: the server's setting may list it too, now or
    // after a restart.
    let choice = Choice {
        allowed: false,
        name: None,
    };
    sqlx::query("INSERT OR REPLACE INTO setting (name, value) VALUES (?, ?)")
        .bind(format!("{PREFIX}{uri}"))
        .bind(serde_json::to_string(&choice)?)
        .execute(db)
        .await?;
    Ok(Some(app.name))
}

async fn choice(db: &SqlitePool, uri: &str) -> Result<Option<Choice>, AppError> {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM setting WHERE name = ?")
        .bind(format!("{PREFIX}{uri}"))
        .fetch_optional(db)
        .await?;
    Ok(value.map(|v| serde_json::from_str(&v)).transpose()?)
}

fn from_server(cfg: &Config, uri: &str) -> bool {
    cfg.oauth_redirects.iter().any(|allowed| allowed == uri)
}

/// What to call an address from the server's setting, which has no name of its own.
/// Only a label: what is allowed never depends on it.
fn usual_name(uri: &str) -> String {
    let known = match uri {
        "https://claude.ai/api/mcp/auth_callback" => "Claude",
        "https://claude.com/api/mcp/auth_callback" => "Claude (claude.com)",
        "https://antigravity.google/oauth-callback" => "Antigravity",
        "https://antigravity.google.com/oauth/callback" => "Antigravity Remote Agents",
        _ if uri.starts_with(
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-",
        ) =>
        {
            "Gemini"
        }
        _ => {
            return Url::parse(uri)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_else(|| uri.to_owned());
        }
    };
    known.to_owned()
}
