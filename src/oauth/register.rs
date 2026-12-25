//! Dynamic client registration (RFC 7591). Open, as MCP clients expect, but
//! bounded: only allowed URIs and loopback are registered and any other is left out,
//! a few registrations per IP (and per IPv6 /48) an hour, and a capped table where
//! unused clients make way for new ones. A client that registered in the last few
//! minutes is never pushed out, so a flood can't break a connection you're in the
//! middle of approving.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use webauthn_rs::prelude::Url;

use super::allowed;
use crate::crypto::{now, random_token};
use crate::error::AppError;
use crate::web::{AppState, SharedState, client_ip};

const MAX_CLIENTS: i64 = 100;
/// Addresses one app may send. Gemini sends six.
const MAX_REDIRECTS: usize = 10;
const PER_IP_PER_HOUR: i64 = 10;
const PER_NETWORK_PER_HOUR: i64 = 30;
/// A client with no connection this long after registering no longer counts against its
/// address: many people's MCP clients may share one (claude.ai's servers, say), and a
/// stranger's junk registrations from there must not lock yours out for an hour.
const UNUSED_SECS: i64 = 600;
/// A client with no connection this long after registering is abandoned. Until then it
/// can still connect, however slow its owner is to press Allow.
const ABANDONED_SECS: i64 = 24 * 3600;
/// Long enough to sign in and press Allow: a client this new is never made to make room.
const NEW_SECS: i64 = 180;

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
    let sent = req.redirect_uris.len();
    if sent > MAX_REDIRECTS {
        st.refused.too_many(sent, MAX_REDIRECTS);
    }
    // An app may register addresses it won't use here: Gemini sends six, five of them
    // Google's own test relays and twins. Register only the allowed ones and say so in
    // the answer (RFC 7591 §3.2.1), so nobody has to allow the others.
    let mut allowed = Vec::new();
    for uri in req.redirect_uris.into_iter().take(MAX_REDIRECTS) {
        if valid_redirect(&st, &uri).await? {
            allowed.push(uri);
        } else {
            st.refused.address(&uri);
        }
    }
    if sent > MAX_REDIRECTS || allowed.is_empty() {
        return Err(RegisterError::rejected(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must hold a loopback or allowed callback, and at most 10 in all",
        ));
    }
    // Grouped like sign-in ceremonies: one IPv6 /64 is one client.
    let raw_ip = client_ip(&st.cfg, &headers, peer);
    let ip = crate::pending::client_key(&raw_ip);
    let t = now();
    drop_abandoned(st.as_ref(), t).await?;
    let recent = registered(&st.db, &ip, t).await?;
    // Client keys of one /48 all start with its first three groups and a colon.
    let network = crate::pending::network_key(&raw_ip)
        .and_then(|n| n.strip_suffix(":/48").map(|p| format!("{p}%")));
    let in_network: i64 = match &network {
        Some(prefix) => registered(&st.db, prefix, t).await?,
        None => 0,
    };
    if recent >= PER_IP_PER_HOUR || in_network >= PER_NETWORK_PER_HOUR {
        return Err(RegisterError::rejected(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "too many registrations from this address, try again later",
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
    .bind(serde_json::to_string(&allowed).map_err(AppError::from)?)
    .bind(t)
    .bind(&ip)
    .execute(&st.db)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": allowed,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        })),
    ))
}

/// How many clients of the last hour count against addresses like `ip` (a LIKE pattern).
async fn registered(db: &SqlitePool, ip: &str, t: i64) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM oauth_client WHERE ip LIKE ? AND created_at > ?
         AND (created_at >= ? OR client_id IN (SELECT client_id FROM oauth_grant))",
    )
    .bind(ip)
    .bind(t - 3600)
    .bind(t - UNUSED_SECS)
    .fetch_one(db)
    .await
}

/// Clients with no connection [`ABANDONED_SECS`] after registering.
async fn drop_abandoned(st: &AppState, t: i64) -> Result<(), AppError> {
    sqlx::query(
        "DELETE FROM oauth_client WHERE created_at < ?
         AND client_id NOT IN (SELECT client_id FROM oauth_grant)",
    )
    .bind(t - ABANDONED_SECS)
    .execute(&st.db)
    .await?;
    Ok(())
}

/// Keep the table under its cap: if it is full, the oldest client that has no
/// connection, no code waiting and isn't brand new makes way. Otherwise refuse.
async fn make_room(st: &SharedState, t: i64) -> Result<(), RegisterError> {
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
            AND client_id NOT IN (SELECT client_id FROM oauth_code)
            AND created_at < ?
          ORDER BY created_at LIMIT 1)",
    )
    .bind(t - NEW_SECS)
    .execute(&st.db)
    .await?
    .rows_affected();
    if freed == 0 {
        return Err(RegisterError::rejected(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "too many apps are connected or connecting, try again in a few minutes",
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
pub async fn valid_redirect(st: &AppState, uri: &str) -> Result<bool, AppError> {
    let Ok(url) = Url::parse(uri) else {
        return Ok(false);
    };
    if uri.len() > allowed::MAX_LEN || url.fragment().is_some() {
        return Ok(false);
    }
    if st.cfg.oauth_loopback && is_loopback(&url) {
        return Ok(true);
    }
    allowed::is_allowed(&st.db, &st.cfg, uri).await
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

    #[tokio::test]
    async fn redirects_must_be_allowed_or_loopback() {
        let app = crate::testing::TestApp::new().await;
        for (uri, expect) in [
            ("https://claude.ai/api/mcp/auth_callback", true),
            ("http://localhost:6274/callback", true),
            ("http://127.0.0.1:33418/", true),
            (
                "https://claude.ai.evil.example/api/mcp/auth_callback",
                false,
            ),
            ("https://claude.ai/other", false),
            ("http://claude.ai/api/mcp/auth_callback", false),
            ("https://localhost/cb", false),
            ("javascript:alert(1)", false),
            ("not a url", false),
        ] {
            let valid = valid_redirect(&app.state, uri).await.unwrap();
            assert_eq!(valid, expect, "{uri}");
        }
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
