//! OAuth 2.1 authorization server for MCP clients, as the MCP spec asks:
//! server metadata (RFC 8414), protected-resource metadata (RFC 9728),
//! dynamic client registration (RFC 7591), PKCE S256 only, and tokens bound
//! to one MCP server (RFC 8707 `resource`).

mod register;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, header};
use serde_json::{Value, json};
use webauthn_rs::prelude::Url;

use crate::config::Config;
use crate::error::AppError;
use crate::web::SharedState;

pub use register::register;

/// `GET /.well-known/oauth-authorization-server` on the tessera host.
pub async fn server_metadata(State(st): State<SharedState>) -> Json<Value> {
    let issuer = issuer(&st.cfg);
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    }))
}

/// `GET /.well-known/oauth-protected-resource` on an MCP host. Caddy routes this
/// path on each MCP host to tessera, so the MCP server itself stays auth-free.
pub async fn resource_metadata(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let resource = resource_origin(&st.cfg, &format!("{}://{host}", st.cfg.origin.scheme()))
        .ok_or(AppError::BadRequest("not one of our hosts"))?;
    Ok(Json(json!({
        "resource": resource,
        "authorization_servers": [issuer(&st.cfg)],
        "bearer_methods_supported": ["header"],
    })))
}

/// The issuer is the login site's origin, without a trailing slash.
fn issuer(cfg: &Config) -> String {
    cfg.origin.origin().ascii_serialization()
}

/// Normalise a `resource` (an MCP server URL) to its origin, if it is one of ours.
pub fn resource_origin(cfg: &Config, resource: &str) -> Option<String> {
    let url = Url::parse(resource).ok()?;
    cfg.allows_return_to(&url)
        .then(|| url.origin().ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            listen: "127.0.0.1:7000".parse().unwrap(),
            db: "tessera.db".into(),
            rp_id: "nikhilpaleti.com".into(),
            origin: "https://tessera.nikhilpaleti.com".parse().unwrap(),
            cookie_domain: Some("nikhilpaleti.com".into()),
            admin_listen: "127.0.0.1:7002".parse().unwrap(),
            admin_origin: "https://admin.nikhilpaleti.com".parse().unwrap(),
            admin_login: None,
            user_name: "owner".into(),
        }
    }

    #[test]
    fn resources_are_our_origins() {
        let cfg = config();
        assert_eq!(
            resource_origin(&cfg, "https://mcp.nikhilpaleti.com/mcp").as_deref(),
            Some("https://mcp.nikhilpaleti.com")
        );
        assert_eq!(resource_origin(&cfg, "https://mcp.evil.example/mcp"), None);
        assert_eq!(resource_origin(&cfg, "http://mcp.nikhilpaleti.com"), None);
        assert_eq!(resource_origin(&cfg, "not a url"), None);
        assert_eq!(issuer(&cfg), "https://tessera.nikhilpaleti.com");
    }
}
