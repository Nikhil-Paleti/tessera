//! Target for Caddy `forward_auth`. Caddy sends a copy of each app request here
//! (method GET, original headers, plus `X-Forwarded-Proto/Host/Uri`).
//! 2xx: Caddy lets the request through and copies `X-Tessera-*` onto it.
//! Anything else is sent back to the client as is.
//!
//! A request carrying `Authorization: Bearer …` is judged on that token alone:
//! agent tokens anywhere, OAuth tokens only on MCP servers (`/verify/mcp`).
//! Otherwise the app's own cookie decides, on the apps in `TESSERA_APPS` only; a
//! browser without one goes through the login site to get it ([`handoff`]). All
//! four headers are always set, so a client can never smuggle its own `X-Tessera-*`
//! values through to the app. Caddy strips the client's copies first; tessera also
//! refuses any request that still carries one under another spelling
//! (`X-Tessera_Scope`, `X_Tessera-User`), because PHP, CGI and WSGI read `-` and
//! `_` as the same character and would see it as the real header.

use std::fmt::Write as _;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use webauthn_rs::prelude::Url;

use super::{SharedState, handoff};
use crate::config::Config;
use crate::error::AppError;
use crate::{oauth, session, tokens};

pub async fn verify(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if smuggled(&headers) {
        return Err(AppError::Forbidden(
            "request carries its own X-Tessera headers",
        ));
    }
    if let Some(secret) = bearer(&headers) {
        return match agent_grant(&st, &headers, secret).await? {
            Some(allowed) => Ok(allowed),
            None => Err(AppError::Unauthorized("invalid token")),
        };
    }
    // Sessions open only the apps in TESSERA_APPS.
    let Some(page) = original_url(&headers).filter(|page| st.cfg.is_app(page)) else {
        return Err(AppError::Forbidden(
            "this site isn't one of tessera's apps (TESSERA_APPS)",
        ));
    };
    if page.path() == handoff::CALLBACK {
        if app_method(&headers) != Method::GET {
            return Err(AppError::Forbidden("sign-in links are opened, not posted"));
        }
        return handoff::finish(&st, &page).await;
    }
    let origin = page.origin().ascii_serialization();
    if session::current_app(&st.db, &st.cfg, &headers, &origin)
        .await?
        .is_some()
    {
        if !from_own_pages(&headers) {
            return Err(AppError::Forbidden("cross-site request"));
        }
        return Ok(allow(&st.cfg.user_name, "session", "-", "read-write"));
    }
    if wants_html(&headers) {
        Ok(Redirect::to(login_url(&st.cfg, &headers).as_str()).into_response())
    } else {
        Err(AppError::Unauthorized("sign in required"))
    }
}

/// For MCP servers: bearer tokens only (no cookies), and a 401 that tells the
/// client where to find our OAuth metadata, as the MCP spec requires.
pub async fn verify_mcp(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if smuggled(&headers) {
        return Err(AppError::Forbidden(
            "request carries its own X-Tessera headers",
        ));
    }
    let presented = bearer(&headers);
    if let Some(secret) = presented {
        if let Some(origin) = app_origin(&st.cfg, &headers)
            && let Some(access) = oauth::check_access(&st.db, secret, &origin).await?
        {
            // MCP sends every call as a POST, so tessera can't tell reads from
            // writes here: the MCP server must honour `X-Tessera-Scope: read`.
            return Ok(allow(
                &st.cfg.user_name,
                "oauth",
                &access.client,
                &access.scope,
            ));
        }
        if let Some(allowed) = agent_grant(&st, &headers, secret).await? {
            return Ok(allowed);
        }
    }
    let mut challenge = match app_origin(&st.cfg, &headers) {
        Some(origin) => format!(
            r#"Bearer resource_metadata="{origin}/.well-known/oauth-protected-resource{}""#,
            metadata_suffix(&headers)
        ),
        None => "Bearer".to_owned(),
    };
    // RFC 6750 §3.1: say why when a token was sent but isn't good.
    if presented.is_some() {
        challenge.push_str(if challenge == "Bearer" { " " } else { ", " });
        challenge.push_str(r#"error="invalid_token""#);
    }
    Ok((
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, challenge)],
        axum::Json(serde_json::json!({ "error": "sign in required" })),
    )
        .into_response())
}

/// An agent token, bound to its host.
async fn agent_grant(
    st: &SharedState,
    headers: &HeaderMap,
    secret: &str,
) -> Result<Option<Response>, AppError> {
    let grant = tokens::check(&st.db, secret, &app_host(headers), &app_method(headers)).await?;
    Ok(grant.map(|g| allow(&st.cfg.user_name, "token", &g.name, &g.scope)))
}

/// The path the client asked for (`/mcp`), so the metadata it is sent to names that
/// exact resource (RFC 9728 §3.3). Empty for `/` or anything unusual.
fn metadata_suffix(headers: &HeaderMap) -> String {
    let path = headers
        .get("x-forwarded-uri")
        .and_then(|v| v.to_str().ok())
        .and_then(|uri| uri.split(['?', '#']).next())
        .unwrap_or("");
    let plain = path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/-._~".contains(c));
    if plain && path.starts_with('/') && path != "/" && !path.contains("..") {
        path.trim_end_matches('/').to_owned()
    } else {
        String::new()
    }
}

/// The app's origin, e.g. `https://mcp.example.com`, if it is one of our MCP servers.
fn app_origin(cfg: &Config, headers: &HeaderMap) -> Option<String> {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let url = format!(
        "{}://{}",
        get("x-forwarded-proto")?,
        get("x-forwarded-host")?
    );
    oauth::resource_origin(cfg, &url)
}

/// 200 with all four headers, or 500: never a 200 that is missing one, which Caddy
/// would let through without the app's identity headers.
fn allow(user: &str, via: &str, token: &str, scope: &str) -> Response {
    let mut res = StatusCode::OK.into_response();
    for (name, value) in [
        ("x-tessera-user", user),
        ("x-tessera-via", via),
        ("x-tessera-token", token),
        ("x-tessera-scope", scope),
    ] {
        match HeaderValue::from_str(&header_text(value)) {
            Ok(v) => res.headers_mut().insert(name, v),
            Err(_) => return AppError::Internal(format!("bad {name} value")).into_response(),
        };
    }
    res
}

/// Header values must be visible ASCII: anything else (e.g. "Cláude") is
/// percent-encoded as UTF-8, and so is `%` itself.
fn header_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if (0x20..0x7f).contains(&b) && b != b'%' {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// A session may change things (any method but GET, HEAD, OPTIONS, and never a
/// WebSocket upgrade) only from the app's own pages. Every subdomain is the same
/// site, so `SameSite=Lax` alone lets one app's page post to another.
///
/// Reads from elsewhere are allowed only as a top-level page load (a link or a typed
/// address). Another site may not frame, embed or fetch the app with your session:
/// a page on a sibling subdomain gets the Lax cookie too, and a click inside a frame
/// would count as the app's own.
fn from_own_pages(headers: &HeaderMap) -> bool {
    let method = app_method(headers);
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return match get("sec-fetch-site") {
            None | Some("same-origin" | "none") => true,
            Some(_) => {
                get("sec-fetch-mode") == Some("navigate")
                    && get("sec-fetch-dest") == Some("document")
            }
        };
    }
    if let Some(site) = get("sec-fetch-site") {
        return matches!(site, "same-origin" | "none");
    }
    // Older browsers and non-browser clients: judge by Origin if there is one.
    let own = get("x-forwarded-proto")
        .zip(get("x-forwarded-host"))
        .map(|(proto, host)| format!("{proto}://{host}"));
    get("origin").is_none_or(|origin| Some(origin) == own.as_deref())
}

/// Does the client's request carry a header the app could read as one of ours?
/// Caddy only strips exact spellings, and many app stacks treat `-` and `_` alike,
/// so any name that becomes `x-tessera-…` with `_` read as `-` counts.
fn smuggled(headers: &HeaderMap) -> bool {
    headers.keys().any(|name| {
        let name = name.as_str();
        name.len() >= 10
            && name.as_bytes()[..10]
                .iter()
                .map(|&b| {
                    if b == b'_' {
                        b'-'
                    } else {
                        b.to_ascii_lowercase()
                    }
                })
                .eq(*b"x-tessera-")
    })
}

/// The token from `Authorization: Bearer …` (the scheme is case-insensitive).
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let (scheme, token) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// The app's host name, without a port.
fn app_host(headers: &HeaderMap) -> String {
    let host = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // `[2001:db8::1]:443` keeps its brackets; only a port after the last `]` goes.
    let without_port = match host.strip_prefix('[') {
        Some(rest) => rest
            .split_once(']')
            .map_or(host, |(ip, _)| &host[..ip.len() + 2]),
        None => host.rsplit_once(':').map_or(host, |(h, _)| h),
    };
    without_port.to_ascii_lowercase()
}

/// The app request's method. Unknown counts as a write, so `read` tokens fail safe.
/// So does a WebSocket upgrade: it is a GET, but the socket can carry writes.
fn app_method(headers: &HeaderMap) -> Method {
    if headers.contains_key(header::UPGRADE) {
        return Method::POST;
    }
    headers
        .get("x-forwarded-method")
        .and_then(|v| Method::from_bytes(v.as_bytes()).ok())
        .unwrap_or(Method::POST)
}

/// Browsers get a redirect to the login page; API clients get a plain 401.
fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"))
}

/// The login page, with `next` set to the page the browser asked for (if it's one of ours).
fn login_url(cfg: &Config, headers: &HeaderMap) -> Url {
    let mut url = cfg
        .origin
        .join("login")
        .expect("origin is a valid base URL");
    if let Some(back) = original_url(headers).filter(|u| cfg.allows_return_to(u)) {
        url.query_pairs_mut().append_pair("next", back.as_str());
    }
    url
}

fn original_url(headers: &HeaderMap) -> Option<Url> {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let proto = get("x-forwarded-proto")?;
    let host = get("x-forwarded-host")?;
    let uri = get("x-forwarded-uri").unwrap_or("/");
    Url::parse(&format!("{proto}://{host}{uri}")).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_values_are_ascii() {
        assert_eq!(header_text("Claude"), "Claude");
        assert_eq!(header_text("Cláude ✓ 100%"), "Cl%C3%A1ude %E2%9C%93 100%25");
        assert_eq!(
            allow("Nïkhil", "oauth", "Cláude", "read").status(),
            StatusCode::OK
        );
    }

    #[test]
    fn sessions_write_only_from_the_same_origin() {
        let h = |pairs: &[(&'static str, &'static str)]| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-proto", HeaderValue::from_static("https"));
            h.insert(
                "x-forwarded-host",
                HeaderValue::from_static("app.example.com"),
            );
            for (k, v) in pairs {
                h.insert(*k, HeaderValue::from_static(v));
            }
            h
        };
        let post = ("x-forwarded-method", "POST");
        assert!(from_own_pages(&h(&[("x-forwarded-method", "GET")])));
        assert!(from_own_pages(&h(&[
            post,
            ("sec-fetch-site", "same-origin")
        ])));
        assert!(!from_own_pages(&h(&[
            post,
            ("sec-fetch-site", "same-site")
        ])));
        assert!(!from_own_pages(&h(&[
            post,
            ("origin", "https://evil.example.com")
        ])));
        assert!(from_own_pages(&h(&[
            post,
            ("origin", "https://app.example.com")
        ])));
        assert!(from_own_pages(&h(&[post])));
        assert!(!from_own_pages(&h(&[
            ("x-forwarded-method", "GET"),
            ("upgrade", "websocket"),
            ("sec-fetch-site", "same-site")
        ])));
    }

    #[test]
    fn other_sites_may_only_link_to_an_app() {
        let get = |site: &'static str, mode: &'static str, dest: &'static str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-method", HeaderValue::from_static("GET"));
            h.insert("sec-fetch-site", HeaderValue::from_static(site));
            h.insert("sec-fetch-mode", HeaderValue::from_static(mode));
            h.insert("sec-fetch-dest", HeaderValue::from_static(dest));
            from_own_pages(&h)
        };
        // A link or a typed address, from anywhere.
        assert!(get("cross-site", "navigate", "document"));
        assert!(get("same-site", "navigate", "document"));
        assert!(get("none", "navigate", "document"));
        // The app's own pages may frame and fetch it.
        assert!(get("same-origin", "navigate", "iframe"));
        assert!(get("same-origin", "cors", "empty"));
        // Another app's page may not frame, embed or fetch it.
        assert!(!get("same-site", "navigate", "iframe"));
        assert!(!get("same-site", "no-cors", "image"));
        assert!(!get("same-site", "cors", "empty"));
        assert!(!get("cross-site", "navigate", "iframe"));
        // Browsers without Fetch Metadata, and other clients, are as before.
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-method", HeaderValue::from_static("GET"));
        assert!(from_own_pages(&h));
    }

    #[test]
    fn any_spelling_of_our_headers_is_smuggled() {
        for name in [
            "x-tessera-scope",
            "x-tessera_scope",
            "x_tessera-user",
            "x_tessera_via",
            "x-tessera-admin-key",
        ] {
            let mut h = HeaderMap::new();
            h.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static("x"),
            );
            assert!(smuggled(&h), "{name}");
        }
        let mut h = HeaderMap::new();
        h.insert("x-tesserax", HeaderValue::from_static("x"));
        h.insert("x-forwarded-host", HeaderValue::from_static("x"));
        assert!(!smuggled(&h));
    }

    #[test]
    fn metadata_suffix_is_the_plain_path() {
        let h = |uri: &'static str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-uri", HeaderValue::from_static(uri));
            h
        };
        assert_eq!(metadata_suffix(&h("/mcp?x=1")), "/mcp");
        assert_eq!(metadata_suffix(&h("/")), "");
        assert_eq!(metadata_suffix(&h("/a\"b")), "");
        assert_eq!(metadata_suffix(&h("/../x")), "");
    }

    #[test]
    fn upgrades_count_as_writes() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-method", HeaderValue::from_static("GET"));
        assert_eq!(app_method(&h), Method::GET);
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        assert_eq!(app_method(&h), Method::POST);
    }

    #[test]
    fn bearer_scheme_is_case_insensitive() {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer tsr_x"),
        );
        assert_eq!(bearer(&h), Some("tsr_x"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic tsr_x"),
        );
        assert_eq!(bearer(&h), None);
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| {
                (
                    header::HeaderName::from_static(k),
                    HeaderValue::from_static(v),
                )
            })
            .collect()
    }

    #[test]
    fn login_url_carries_the_original_page() {
        let h = headers(&[
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-uri", "/notes?id=7"),
        ]);
        assert_eq!(
            login_url(&Config::for_tests(), &h).as_str(),
            "https://auth.example.com/login?next=https%3A%2F%2Fapp.example.com%2Fnotes%3Fid%3D7"
        );
    }

    #[test]
    fn login_url_drops_foreign_pages() {
        let h = headers(&[
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "evil.example"),
        ]);
        assert_eq!(
            login_url(&Config::for_tests(), &h).as_str(),
            "https://auth.example.com/login"
        );
    }

    #[test]
    fn reads_app_host_method_and_bearer() {
        let h = headers(&[
            ("x-forwarded-host", "App.example.com:443"),
            ("x-forwarded-method", "DELETE"),
            ("authorization", "Bearer tsr_abc"),
        ]);
        assert_eq!(app_host(&h), "app.example.com");
        for (host, want) in [
            ("[2001:DB8::1]:8443", "[2001:db8::1]"),
            ("[2001:db8::1]", "[2001:db8::1]"),
            ("app.example.com", "app.example.com"),
        ] {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-host", HeaderValue::from_static(host));
            assert_eq!(app_host(&h), want, "{host}");
        }
        assert_eq!(app_method(&h), Method::DELETE);
        assert_eq!(bearer(&h), Some("tsr_abc"));
        assert_eq!(app_method(&HeaderMap::new()), Method::POST);
        assert_eq!(bearer(&headers(&[("authorization", "Basic xyz")])), None);
    }

    #[test]
    fn only_browsers_get_redirected() {
        assert!(wants_html(&headers(&[(
            "accept",
            "text/html,application/xhtml+xml"
        )])));
        assert!(!wants_html(&headers(&[("accept", "application/json")])));
        assert!(!wants_html(&HeaderMap::new()));
    }
}
