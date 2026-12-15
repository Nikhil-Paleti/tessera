//! Dynamic client registration (RFC 7591). Open, as MCP clients expect, but
//! bounded: redirects only to allowed URIs or loopback, a few registrations per IP
//! an hour, and a capped table where unused clients make way for new ones.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::Url;

use crate::config::Config;
use crate::crypto::{now, random_token};
use crate::error::AppError;
use crate::web::{SharedState, client_ip};

const MAX_CLIENTS: i64 = 100;
const MAX_REDIRECTS: usize = 5;
const PER_IP_PER_HOUR: i64 = 10;
/// A client with no connection this long after registering is presumed abandoned.
const UNUSED_SECS: i64 = 600;

#[derive(Deserialize)]
pub struct Registration {
    redirect_uris: Vec<String>,
    client_name: Option<String>,
}

pub async fn register(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    req: Result<Json<Registration>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), RegisterError> {
    let Ok(Json(req)) = req else {
        return Err(RegisterError::rejected(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "expected JSON with redirect_uris",
        ));
    };
    if req.redirect_uris.is_empty()
        || req.redirect_uris.len() > MAX_REDIRECTS
        || !req.redirect_uris.iter().all(|u| valid_redirect(&st.cfg, u))
    {
        return Err(RegisterError::rejected(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must be loopback or an allowed callback",
        ));
    }
    // Grouped like sign-in ceremonies: one IPv6 /64 is one client.
    let ip = crate::pending::client_key(&client_ip(&st.cfg, &headers, peer));
    let t = now();
    let recent: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM oauth_client WHERE ip = ? AND created_at > ?")
            .bind(&ip)
            .bind(t - 3600)
            .fetch_one(&st.db)
            .await?;
    if recent >= PER_IP_PER_HOUR {
        return Err(RegisterError::rejected(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "too many registrations from this address, try again in an hour",
        ));
    }
    make_room(&st, t).await?;

    let name = clean_name(req.client_name.as_deref());
    let client_id = random_token();
    sqlx::query(
        "INSERT INTO oauth_client (client_id, name, redirect_uris, created_at, ip) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&client_id)
    .bind(&name)
    .bind(serde_json::to_string(&req.redirect_uris).map_err(AppError::from)?)
    .bind(t)
    .bind(&ip)
    .execute(&st.db)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": req.redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        })),
    ))
}

/// Keep the table under its cap: drop abandoned clients, and if it is still full,
/// the oldest client that has no connection. Only refuse if every client is in use.
async fn make_room(st: &SharedState, t: i64) -> Result<(), RegisterError> {
    sqlx::query(
        "DELETE FROM oauth_client WHERE created_at < ?
         AND client_id NOT IN (SELECT client_id FROM oauth_grant)",
    )
    .bind(t - UNUSED_SECS)
    .execute(&st.db)
    .await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM oauth_client")
        .fetch_one(&st.db)
        .await?;
    if count < MAX_CLIENTS {
        return Ok(());
    }
    let freed = sqlx::query(
        "DELETE FROM oauth_client WHERE client_id =
         (SELECT client_id FROM oauth_client
          WHERE client_id NOT IN (SELECT client_id FROM oauth_grant)
          ORDER BY created_at LIMIT 1)",
    )
    .execute(&st.db)
    .await?
    .rows_affected();
    if freed == 0 {
        return Err(RegisterError::rejected(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "too many apps are connected",
        ));
    }
    Ok(())
}

/// Errors in the shape RFC 7591 §3.2.2 asks for.
pub enum RegisterError {
    Rejected(StatusCode, Value),
    Internal(AppError),
}

impl RegisterError {
    fn rejected(status: StatusCode, error: &str, description: &str) -> Self {
        RegisterError::Rejected(
            status,
            json!({ "error": error, "error_description": description }),
        )
    }
}

impl From<AppError> for RegisterError {
    fn from(e: AppError) -> Self {
        RegisterError::Internal(e)
    }
}

impl From<sqlx::Error> for RegisterError {
    fn from(e: sqlx::Error) -> Self {
        RegisterError::Internal(e.into())
    }
}

impl IntoResponse for RegisterError {
    fn into_response(self) -> Response {
        match self {
            RegisterError::Rejected(status, body) => (status, Json(body)).into_response(),
            RegisterError::Internal(e) => e.into_response(),
        }
    }
}

/// Loopback (for local tools), or one of the allowed callbacks exactly.
pub fn valid_redirect(cfg: &Config, uri: &str) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    uri.len() <= 512
        && url.fragment().is_none()
        && ((cfg.oauth_loopback && is_loopback(&url))
            || cfg.oauth_redirects.iter().any(|allowed| allowed == uri))
}

/// `http://` to this computer: `localhost`, `127.0.0.1` or `[::1]`, any port.
pub fn is_loopback(url: &Url) -> bool {
    url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// Does `used` match the registered redirect? Exactly, except that a loopback
/// redirect may use any port (RFC 8252 §7.3): local tools pick a free one each run.
pub fn redirect_matches(registered: &str, used: &str) -> bool {
    if registered == used {
        return true;
    }
    let (Ok(mut reg), Ok(mut used)) = (Url::parse(registered), Url::parse(used)) else {
        return false;
    };
    if !is_loopback(&reg) || !is_loopback(&used) {
        return false;
    }
    let _ = reg.set_port(None);
    let _ = used.set_port(None);
    reg == used
}

/// The name shown on the consent page and the admin site: no control or
/// direction-changing characters, at most 64 characters, never empty.
fn clean_name(name: Option<&str>) -> String {
    let name: String = name
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format(*c))
        .take(64)
        .collect();
    let name = name.trim();
    if name.is_empty() {
        "Unnamed app".to_owned()
    } else {
        name.to_owned()
    }
}

/// Zero-width and bidirectional formatting characters.
fn is_invisible_format(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_must_be_allowed_or_loopback() {
        let cfg = Config::for_tests();
        assert!(valid_redirect(
            &cfg,
            "https://claude.ai/api/mcp/auth_callback"
        ));
        assert!(valid_redirect(&cfg, "http://localhost:6274/callback"));
        assert!(valid_redirect(&cfg, "http://127.0.0.1:33418/"));
        assert!(!valid_redirect(
            &cfg,
            "https://claude.ai.evil.example/api/mcp/auth_callback"
        ));
        assert!(!valid_redirect(&cfg, "https://claude.ai/other"));
        assert!(!valid_redirect(
            &cfg,
            "http://claude.ai/api/mcp/auth_callback"
        ));
        assert!(!valid_redirect(&cfg, "https://localhost/cb"));
        assert!(!valid_redirect(&cfg, "javascript:alert(1)"));
        assert!(!valid_redirect(&cfg, "not a url"));
    }

    #[test]
    fn loopback_redirects_may_change_port() {
        assert!(redirect_matches(
            "http://127.0.0.1:5000/cb",
            "http://127.0.0.1:61234/cb"
        ));
        assert!(redirect_matches(
            "http://localhost/cb",
            "http://localhost:8080/cb"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1:5000/cb",
            "http://127.0.0.1:5000/other"
        ));
        assert!(!redirect_matches(
            "http://localhost:5000/cb",
            "http://127.0.0.1:5000/cb"
        ));
        assert!(!redirect_matches(
            "https://claude.ai/api/mcp/auth_callback",
            "https://claude.ai:8443/api/mcp/auth_callback"
        ));
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name(Some("  Claude  ")), "Claude");
        assert_eq!(clean_name(Some("Cl\u{202E}aude\n")), "Claude");
        assert_eq!(clean_name(Some("   ")), "Unnamed app");
        assert_eq!(clean_name(None), "Unnamed app");
        assert_eq!(clean_name(Some(&"x".repeat(100))).len(), 64);
    }
}
