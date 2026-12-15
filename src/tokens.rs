//! Agent tokens: `tsr_` + 32 random bytes. Sent directly on every request and
//! checked against the database each time, so revoking takes effect at once.

use axum::http::{HeaderMap, Method};
use sqlx::SqlitePool;
use webauthn_rs::prelude::Url;

use crate::config::Config;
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
fn scope_allows(scope: &str, method: &Method) -> bool {
    match scope {
        "read-write" => true,
        "read" => matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS),
        _ => false,
    }
}

/// The app a new token is for, as tessera stores it: the app's origin, scheme, host
/// and port (`https://app.example.com`, `http://slate.tessera.localhost:7443`). A bare
/// host name means https on the default port. `None` if it isn't one, or is plain
/// http where `cfg` doesn't allow it.
pub fn app_origin(cfg: &Config, input: &str) -> Option<String> {
    let input = input.trim();
    let url = if input.contains("://") {
        Url::parse(input).ok()?
    } else {
        (!input.contains(['/', '?', '#', '@', ':'])).then_some(())?;
        Url::parse(&format!("https://{input}")).ok()?
    };
    let bare = url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.host_str().is_some_and(|h| !h.is_empty())
        && !input.trim_end_matches('/').ends_with('.');
    (bare && cfg.serves(&url)).then(|| url.origin().ascii_serialization())
}

/// The origin a stored token is for. Tokens made before tokens named a port hold a
/// bare host name: those are for `https://` on the default port, where every app
/// behind Caddy was.
fn stored_origin(app: &str) -> String {
    if app.contains("://") {
        app.to_owned()
    } else {
        format!("https://{app}")
    }
}

/// The origin Caddy is asking about, from `X-Forwarded-Proto` and `X-Forwarded-Host`
/// (port included when the browser sent one). Empty if either is missing or odd.
pub fn request_origin(headers: &HeaderMap) -> String {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let (Some(proto), Some(host)) = (get("x-forwarded-proto"), get("x-forwarded-host")) else {
        return String::new();
    };
    if !matches!(proto, "http" | "https") || host.contains(['/', '?', '#', '@', '\\']) {
        return String::new();
    }
    match Url::parse(&format!("{proto}://{host}")) {
        Ok(url) if url.path() == "/" && url.host_str().is_some() => {
            url.origin().ascii_serialization()
        }
        _ => String::new(),
    }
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

/// The token's grant, if `secret` is a live token for the app at `origin` (from
/// [`request_origin`]) that allows `method`.
pub async fn check(
    db: &SqlitePool,
    secret: &str,
    origin: &str,
    method: &Method,
) -> Result<Option<Grant>, AppError> {
    if !secret.starts_with(PREFIX) || origin.is_empty() {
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
    if stored_origin(&row.app) != origin
        || row.expires_at.is_some_and(|e| t >= e)
        || !scope_allows(&row.scope, method)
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
    fn apps_are_origins() {
        let cfg = Config::for_tests();
        let app = |s: &str| app_origin(&cfg, s);
        // A bare host name means https on the default port, as before.
        assert_eq!(
            app("app.example.com").as_deref(),
            Some("https://app.example.com")
        );
        assert_eq!(
            app(" App.Example.com ").as_deref(),
            Some("https://app.example.com")
        );
        assert_eq!(
            app("https://app.example.com/").as_deref(),
            Some("https://app.example.com")
        );
        assert_eq!(
            app("https://app.example.com:443").as_deref(),
            Some("https://app.example.com")
        );
        assert_eq!(
            app("https://app.example.com:8443").as_deref(),
            Some("https://app.example.com:8443")
        );
        for bad in [
            "",
            "app.example.com:443",
            "app.example.com/x",
            "https://app.example.com/x",
            "https://app.example.com?x",
            "https://me@app.example.com",
            "ftp://app.example.com",
            "app.example.com.",
            // Plain http only where --dev allows it.
            "http://app.example.com",
            "http://slate.tessera.localhost:7443",
        ] {
            assert_eq!(app(bad), None, "{bad}");
        }
        let mut dev = Config::for_tests_at("http://tessera.localhost:7000");
        dev.dev = true;
        assert_eq!(
            app_origin(&dev, "http://Slate.tessera.localhost:7443").as_deref(),
            Some("http://slate.tessera.localhost:7443")
        );
        assert_eq!(app_origin(&dev, "http://localhost:7443"), None);
    }

    #[test]
    fn old_tokens_are_for_https_on_the_default_port() {
        assert_eq!(stored_origin("app.example.com"), "https://app.example.com");
        assert_eq!(
            stored_origin("http://a.localhost:1"),
            "http://a.localhost:1"
        );
    }

    #[test]
    fn reads_the_request_origin() {
        let origin = |proto: &str, host: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-proto", proto.parse().unwrap());
            h.insert("x-forwarded-host", host.parse().unwrap());
            request_origin(&h)
        };
        assert_eq!(
            origin("https", "App.example.com"),
            "https://app.example.com"
        );
        assert_eq!(
            origin("https", "app.example.com:443"),
            "https://app.example.com"
        );
        assert_eq!(
            origin("https", "app.example.com:8443"),
            "https://app.example.com:8443"
        );
        assert_eq!(
            origin("http", "slate.tessera.localhost:7443"),
            "http://slate.tessera.localhost:7443"
        );
        assert_eq!(
            origin("https", "[2001:DB8::1]:8443"),
            "https://[2001:db8::1]:8443"
        );
        assert_eq!(origin("ftp", "app.example.com"), "");
        assert_eq!(origin("https", "app.example.com/x"), "");
        assert_eq!(origin("https", "me@app.example.com"), "");
        assert_eq!(origin("https", ""), "");
        assert_eq!(request_origin(&HeaderMap::new()), "");
    }

    #[test]
    fn secrets_have_the_prefix_and_hash_matches() {
        let (secret, hash) = new_secret();
        assert!(secret.starts_with("tsr_"));
        assert_eq!(hash, hash_token(&secret));
    }
}
