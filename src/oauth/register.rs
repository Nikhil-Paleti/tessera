//! Dynamic client registration (RFC 7591). Open, as MCP clients expect, but
//! bounded: a capped number of clients, a few redirect URIs each, and only
//! `https` or loopback redirects.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::Url;

use crate::crypto::{now, random_token};
use crate::error::AppError;
use crate::web::SharedState;

const MAX_CLIENTS: i64 = 100;
const MAX_REDIRECTS: usize = 5;

#[derive(Deserialize)]
pub struct Registration {
    redirect_uris: Vec<String>,
    client_name: Option<String>,
}

pub async fn register(
    State(st): State<SharedState>,
    Json(req): Json<Registration>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    if req.redirect_uris.is_empty()
        || req.redirect_uris.len() > MAX_REDIRECTS
        || !req.redirect_uris.iter().all(|u| valid_redirect(u))
    {
        return Err(AppError::BadRequest(
            "redirect_uris must be https or loopback URLs",
        ));
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM oauth_client")
        .fetch_one(&st.db)
        .await?;
    if count >= MAX_CLIENTS {
        return Err(AppError::Busy);
    }

    let name: String = req
        .client_name
        .as_deref()
        .map_or("Unnamed app", str::trim)
        .chars()
        .take(64)
        .collect();
    let client_id = random_token();
    sqlx::query(
        "INSERT INTO oauth_client (client_id, name, redirect_uris, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&client_id)
    .bind(&name)
    .bind(serde_json::to_string(&req.redirect_uris)?)
    .bind(now())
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

fn valid_redirect(uri: &str) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    uri.len() <= 512
        && url.fragment().is_none()
        && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_must_be_https_or_loopback() {
        assert!(valid_redirect("https://claude.ai/api/mcp/auth_callback"));
        assert!(valid_redirect("http://localhost:6274/callback"));
        assert!(valid_redirect("http://127.0.0.1:33418/"));
        assert!(!valid_redirect("http://claude.ai/callback"));
        assert!(!valid_redirect("javascript:alert(1)"));
        assert!(!valid_redirect("https://claude.ai/cb#frag"));
        assert!(!valid_redirect("not a url"));
    }
}
