//! OAuth 2.1 authorization server for MCP clients, as the MCP spec asks:
//! server metadata (RFC 8414), protected-resource metadata (RFC 9728),
//! dynamic client registration (RFC 7591), PKCE S256 only, and tokens bound
//! to one MCP server (RFC 8707 `resource`).

pub mod allowed;
mod authorize;
mod refused;
mod register;
mod token;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Uri, header};
use serde_json::{Value, json};
use webauthn_rs::prelude::Url;

use crate::config::Config;
use crate::error::AppError;
use crate::web::SharedState;

pub use authorize::{decide as authorize_decide, page as authorize_page};
pub use refused::Refused;
pub use register::register;
pub use token::{check_access, sweep, token};

/// The scopes a client may ask for. `write` includes `read`.
const SCOPES: [&str; 2] = ["read", "write"];

/// What a connection may do, from the `scope` a client asked for: `read` alone means
/// read-only; anything else, including no scope at all (Claude asks for none), means
/// read-write. Values other than `read` and `write` are ignored (RFC 6749 §3.3 lets
/// the server grant a different scope, and the token response says which).
pub fn granted_scope(requested: Option<&str>) -> &'static str {
    let asked: Vec<&str> = requested.unwrap_or("").split_ascii_whitespace().collect();
    if asked.contains(&"read") && !asked.contains(&"write") {
        "read"
    } else {
        "read-write"
    }
}

/// The scope as OAuth writes it, for the token response.
fn oauth_scope(scope: &str) -> &'static str {
    if scope == "read" {
        "read"
    } else {
        "read write"
    }
}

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
        "authorization_response_iss_parameter_supported": true,
        "scopes_supported": SCOPES,
    }))
}

/// `GET /.well-known/oauth-protected-resource[/path]` on an MCP host. Caddy routes
/// this path on each MCP host to tessera, so the MCP server itself stays auth-free.
/// With a path (`…/oauth-protected-resource/mcp`), the resource is that path on the
/// host, as RFC 9728 §3.3 requires; tokens are still bound to the host's origin.
pub async fn resource_metadata(
    State(st): State<SharedState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<Value>, AppError> {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let origin = resource_origin(&st.cfg, &format!("{}://{host}", st.cfg.origin.scheme()))
        .ok_or(AppError::BadRequest("not one of our hosts"))?;
    let path = uri
        .path()
        .strip_prefix("/.well-known/oauth-protected-resource")
        .unwrap_or("");
    let resource = format!("{origin}{path}");
    Ok(Json(json!({
        "resource": resource,
        "authorization_servers": [issuer(&st.cfg)],
        "bearer_methods_supported": ["header"],
        "scopes_supported": SCOPES,
    })))
}

/// The issuer is the login site's origin, without a trailing slash.
fn issuer(cfg: &Config) -> String {
    cfg.origin.origin().ascii_serialization()
}

/// The resource a client means when it doesn't say: the only MCP server, if there is one.
pub fn default_resource(cfg: &Config) -> Option<String> {
    match cfg.mcp_resources.as_slice() {
        [only] => Some(only.origin().ascii_serialization()),
        _ => None,
    }
}

/// Normalise a `resource` (an MCP server URL) to its origin, if it is one of the
/// MCP servers in `TESSERA_MCP_RESOURCES`.
pub fn resource_origin(cfg: &Config, resource: &str) -> Option<String> {
    let origin = Url::parse(resource).ok()?.origin();
    cfg.mcp_resources
        .iter()
        .any(|mcp| mcp.origin() == origin)
        .then(|| origin.ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resources_are_our_origins() {
        let cfg = Config::for_tests();
        assert_eq!(
            resource_origin(&cfg, "https://mcp.example.com/mcp").as_deref(),
            Some("https://mcp.example.com")
        );
        assert_eq!(resource_origin(&cfg, "https://mcp.evil.example/mcp"), None);
        assert_eq!(resource_origin(&cfg, "https://app.example.com"), None);
        assert_eq!(resource_origin(&cfg, "http://mcp.example.com"), None);
        assert_eq!(resource_origin(&cfg, "not a url"), None);
        assert_eq!(issuer(&cfg), "https://auth.example.com");
    }

    #[test]
    fn read_alone_is_read_only() {
        assert_eq!(granted_scope(Some("read")), "read");
        assert_eq!(granted_scope(Some("  read offline_access ")), "read");
        assert_eq!(granted_scope(Some("read write")), "read-write");
        assert_eq!(granted_scope(Some("write")), "read-write");
        assert_eq!(granted_scope(Some("")), "read-write");
        assert_eq!(granted_scope(None), "read-write");
        assert_eq!(granted_scope(Some("readwrite")), "read-write");
        assert_eq!(oauth_scope("read"), "read");
        assert_eq!(oauth_scope("read-write"), "read write");
    }
}
