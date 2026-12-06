//! Target for Caddy `forward_auth`. Caddy sends a copy of each app request here
//! (method GET, original headers, plus `X-Forwarded-Proto/Host/Uri`).
//! 2xx: Caddy lets the request through and copies `X-Tessera-*` onto it.
//! Anything else is sent back to the client as is.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use webauthn_rs::prelude::Url;

use super::SharedState;
use crate::config::Config;
use crate::error::AppError;
use crate::session;

pub async fn verify(
    State(st): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if session::current(&st.db, &headers).await?.is_some() {
        let who = [
            ("x-tessera-user", st.cfg.user_name.clone()),
            ("x-tessera-via", "session".to_owned()),
        ];
        return Ok((StatusCode::OK, who).into_response());
    }
    if wants_html(&headers) {
        Ok(Redirect::to(login_url(&st.cfg, &headers).as_str()).into_response())
    } else {
        Err(AppError::Unauthorized("sign in required"))
    }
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
    use axum::http::HeaderValue;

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
    fn login_url_carries_the_original_page() {
        let h = headers(&[
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "slate.nikhilpaleti.com"),
            ("x-forwarded-uri", "/notes?id=7"),
        ]);
        assert_eq!(
            login_url(&config(), &h).as_str(),
            "https://tessera.nikhilpaleti.com/login?next=https%3A%2F%2Fslate.nikhilpaleti.com%2Fnotes%3Fid%3D7"
        );
    }

    #[test]
    fn login_url_drops_foreign_pages() {
        let h = headers(&[
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "evil.example"),
        ]);
        assert_eq!(
            login_url(&config(), &h).as_str(),
            "https://tessera.nikhilpaleti.com/login"
        );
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
