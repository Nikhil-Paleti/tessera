pub mod enroll;
pub mod handoff;
pub mod login;
mod mica;
pub mod problem;
mod verify;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use sqlx::SqlitePool;
use tower_http::set_header::SetResponseHeaderLayer;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, PasskeyAuthentication, Url, Webauthn, WebauthnBuilder,
};

use crate::config::Config;
use crate::db;
use crate::error::AppError;
use crate::oauth;
use crate::pending::Pending;
use crate::session;

pub struct AppState {
    pub cfg: Config,
    pub db: SqlitePool,
    /// Passkey ceremonies on the login site.
    pub webauthn: Webauthn,
    /// Passkey ceremonies on the admin site (adding passkeys, confirming changes).
    pub admin_webauthn: Webauthn,
    pub logins: Pending<DiscoverableAuthentication>,
    pub enrollments: Pending<crate::admin::Enrolling>,
    /// Sign-ins to the admin site, when it isn't kept on the tailnet.
    pub admin_logins: Pending<DiscoverableAuthentication>,
    pub admin_checks: Pending<PasskeyAuthentication>,
    /// Browsers that may change who can get in, for a few minutes.
    pub confirmed: crate::admin::PasskeyCookie,
    /// Passkey sign-ins to the admin site, when it isn't kept on the tailnet.
    pub signed_in: crate::admin::PasskeyCookie,
    /// Requests per client to the routes in [`router`] that anyone may call.
    pub limits: crate::ratelimit::RateLimit,
    /// Return addresses refused at OAuth registration, for the log.
    pub refused: oauth::Refused,
}

pub type SharedState = Arc<AppState>;

impl AppState {
    /// Everything the two sites share, built from checked settings and an open database.
    pub fn new(cfg: Config, db: SqlitePool) -> anyhow::Result<SharedState> {
        use anyhow::Context;
        // One per site, so a passkey prompt made on one can't be used on the other.
        let webauthn = WebauthnBuilder::new(&cfg.rp_id, &cfg.origin)
            .context("TESSERA_ORIGIN must be on TESSERA_RP_ID or one of its subdomains")?
            .rp_name("tessera")
            .build()?;
        let admin_webauthn = WebauthnBuilder::new(&cfg.rp_id, &cfg.admin_origin)
            .context("TESSERA_ADMIN_ORIGIN must be on TESSERA_RP_ID or one of its subdomains")?
            .rp_name("tessera")
            .build()?;
        Ok(Arc::new(Self {
            cfg,
            db,
            webauthn,
            admin_webauthn,
            logins: Pending::new(),
            enrollments: Pending::new(),
            admin_logins: Pending::new(),
            admin_checks: Pending::new(),
            confirmed: crate::admin::confirm_cookie(),
            signed_in: crate::admin::sign_in_cookie(),
            limits: crate::ratelimit::RateLimit::new(crate::ratelimit::PER_MINUTE),
            refused: oauth::Refused::new(),
        }))
    }
}

pub fn router(state: SharedState) -> Router {
    // Callable without signing in, and each costs a write or a passkey check.
    let limited = Router::new()
        .route("/login/start", post(login::start))
        .route("/login/finish", post(login::finish))
        .route("/oauth/register", post(oauth::register))
        .route(
            "/oauth/authorize",
            get(oauth::authorize_page).post(oauth::authorize_decide),
        )
        .route("/oauth/token", post(oauth::token))
        .route("/enroll/start", post(enroll::start))
        .route("/enroll/finish", post(enroll::finish))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::limit,
        ));
    let app = Router::new()
        .route("/", get(index))
        .route("/login", get(login::page))
        .route("/enroll", get(enroll::page))
        .route("/logout", get(logout_page).post(logout))
        .route(problem::EXPIRED_LINK, get(problem::expired_link))
        .route("/healthz", get(healthz))
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::server_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*path}",
            get(oauth::resource_metadata),
        )
        .merge(limited)
        .merge(static_routes())
        .layer(axum::middleware::from_fn(problem::explain));

    let hsts = state.cfg.secure_cookies();
    harden(app.with_state(state), hsts)
}

/// Caddy's `forward_auth` target, on its own loopback listener so that no public
/// site can reach it: through the login site, anyone could ask it to judge a cookie
/// or token for any host they name.
pub fn verify_router(state: SharedState) -> Router {
    let app = Router::new()
        .route("/verify", get(verify::verify))
        .route("/verify/mcp", get(verify::verify_mcp))
        .route("/healthz", get(healthz));
    let hsts = state.cfg.secure_cookies();
    harden(app.with_state(state), hsts)
}

/// Files shared by the login and admin sites.
pub fn static_routes() -> Router<SharedState> {
    Router::new()
        .route("/static/tessera.js", get(js))
        .route("/static/admin.js", get(admin_js))
        .route("/static/tessera.css", get(css))
        .route("/static/admin.css", get(admin_css))
        .route("/static/logo.svg", get(logo))
        .route("/static/apple-touch-icon.png", get(apple_touch_icon))
        .merge(mica::routes())
}

/// Security headers on every response, and HSTS when served over https.
pub fn harden(router: Router, hsts: bool) -> Router {
    let router = if hsts {
        router.layer(header_layer(
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=63072000; includeSubDomains",
        ))
    } else {
        router
    };
    router
        .layer(header_layer(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ))
        .layer(header_layer(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(header_layer(header::X_FRAME_OPTIONS, "DENY"))
        .layer(header_layer(header::REFERRER_POLICY, "no-referrer"))
        .layer(header_layer(header::CACHE_CONTROL, "no-store"))
}

fn header_layer(name: HeaderName, value: &'static str) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(name, HeaderValue::from_static(value))
}

/// For whatever starts or updates tessera: this listener is up.
async fn healthz() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({ "ok": true }))
}

async fn index(State(st): State<SharedState>, headers: HeaderMap) -> Result<Response, AppError> {
    let Some(s) = session::current(&st.db, &st.cfg, &headers).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    Ok(Html(
        include_str!("../../static/home.html")
            .replace("{{passkey}}", &escape_html(&s.passkey_name)),
    )
    .into_response())
}

#[derive(serde::Deserialize)]
struct LogoutQuery {
    /// Where to go once signed in again, e.g. the app that sent the browser here.
    next: Option<String>,
}

impl LogoutQuery {
    /// `next` if it's somewhere sign-in may return to, other than the home page.
    fn next(&self, cfg: &Config) -> Option<String> {
        self.next
            .as_deref()
            .map(|n| safe_next(cfg, Some(n)))
            .filter(|n| n != "/")
    }
}

/// `path`, with `?next=` and the target when there is one.
fn with_next(path: &str, next: Option<&str>) -> String {
    let Some(next) = next else {
        return path.to_owned();
    };
    let mut url = Url::parse("http://x/").expect("static URL");
    url.query_pairs_mut().append_pair("next", next);
    format!("{path}?{}", url.query().unwrap_or_default())
}

/// A sign-out page an app can send the browser to with a plain link, e.g. slate's
/// `SLATE_SIGN_OUT_URL=https://auth.example.com/logout?next=https://slate.example.com/`.
/// Signing out itself stays a `POST` from this page, so no other site can sign the
/// owner out by linking here.
async fn logout_page(
    State(st): State<SharedState>,
    axum::extract::Query(q): axum::extract::Query<LogoutQuery>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let next = q.next(&st.cfg);
    let Some(s) = session::current(&st.db, &st.cfg, &headers).await? else {
        // Already signed out: the sign-in page, which returns to `next` afterwards.
        return Ok(Redirect::to(&with_next("/login", next.as_deref())).into_response());
    };
    let action = with_next("/logout", next.as_deref());
    let cancel = next.as_deref().unwrap_or("/");
    Ok(Html(render(
        include_str!("../../static/logout.html"),
        &[
            ("passkey", &escape_html(&s.passkey_name)),
            ("action", &escape_html(&action)),
            ("cancel", &escape_html(cancel)),
        ],
    ))
    .into_response())
}

async fn logout(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    axum::extract::Query(q): axum::extract::Query<LogoutQuery>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    // Another site (or a sibling subdomain) mustn't be able to sign the owner out.
    if !same_origin(&st.cfg.origin, &headers) {
        return Err(AppError::Forbidden("cross-site request"));
    }
    if let Some(s) = session::current(&st.db, &st.cfg, &headers).await? {
        session::delete(&st.db, &s.id_hash).await?;
        // One owner, one sign-out: the admin site's sign-ins end with it. Only a real
        // session can do this, so a stranger's post can't sign the owner out there.
        st.signed_in.clear();
        st.confirmed.clear();
        db::audit(
            &st.db,
            "logout",
            Some(&s.passkey_name),
            Some(&client_ip(&st.cfg, &headers, peer)),
        )
        .await;
    }
    Ok((
        [(header::SET_COOKIE, session::clear_cookie(&st.cfg))],
        Redirect::to(&with_next("/login", q.next(&st.cfg).as_deref())),
    )
        .into_response())
}

async fn js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../../static/tessera.js"),
    )
}

async fn logo() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "image/svg+xml")],
        include_str!("../../static/logo.svg"),
    )
}

/// The icon an iPhone puts on its home screen.
async fn apple_touch_icon() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "image/png")],
        include_bytes!("../../static/apple-touch-icon.png"),
    )
}

async fn admin_js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../../static/admin.js"),
    )
}

async fn admin_css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../../static/admin.css"),
    )
}

/// Shared page styles, built on mica's tokens (static/mica).
async fn css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../../static/tessera.css"),
    )
}

/// The client's IP, for the audit log, rate limits and the admin check. A request
/// from a trusted proxy (`TESSERA_TRUSTED_PROXIES`, loopback by default) is read from
/// `X-Forwarded-For`, right to left, skipping trusted proxies; the first other address
/// is the client. Anyone can write the left part of the header, so it is never read
/// past that. Any other request is its socket peer. An IPv4 address written as IPv6
/// (`::ffff:1.2.3.4`) is read as the IPv4 address it is: all of them share one /64, so
/// they would count as one client.
pub fn client_ip(cfg: &Config, headers: &HeaderMap, peer: SocketAddr) -> String {
    let peer = peer.ip().to_canonical();
    if !cfg.is_trusted_proxy(peer) {
        return peer.to_string();
    }
    let forwarded: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|ip| ip.trim().parse().map(|ip: IpAddr| ip.to_canonical()))
        .collect::<Result<_, _>>()
        // A garbled header: don't guess, use the proxy itself.
        .unwrap_or_default();
    forwarded
        .iter()
        .rev()
        .find(|ip| !cfg.is_trusted_proxy(**ip))
        .or(forwarded.first())
        .copied()
        .unwrap_or(peer)
        .to_string()
}

/// `name` as the owner typed it for a passkey, token or app, without the space around it.
/// A token's name goes into a response header, which can't hold control characters.
pub fn valid_name(name: &str) -> Result<&str, AppError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "name must be 1 to 64 characters, without control characters",
        ));
    }
    Ok(name)
}

/// Is this a browser opening a page? API clients and scripts don't ask for HTML.
pub fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"))
}

pub fn user_agent(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
}

/// Where to send the browser after login: a local path, or a URL that
/// [`Config::allows_return_to`] accepts. Anything else goes to `/`.
pub fn safe_next(cfg: &Config, next: Option<&str>) -> String {
    let Some(next) = next.filter(|n| !n.chars().any(char::is_control)) else {
        return "/".to_owned();
    };
    if next.starts_with('/') && !next.starts_with("//") && !next.starts_with("/\\") {
        return next.to_owned();
    }
    match Url::parse(next) {
        Ok(url) if cfg.allows_return_to(&url) => url.into(),
        _ => "/".to_owned(),
    }
}

/// Where to send a signed-in browser next: like [`safe_next`], except that a page on
/// one of the apps first goes through [`handoff`], so the app gets its own cookie.
pub async fn return_to(
    st: &SharedState,
    session_hash: &str,
    next: Option<&str>,
) -> Result<String, AppError> {
    let target = safe_next(&st.cfg, next);
    match Url::parse(&target) {
        Ok(page) if st.cfg.is_app(&page) => {
            Ok(handoff::start(st, session_hash, &page).await?.into())
        }
        _ => Ok(target),
    }
}

/// Did a form post come from a page on `origin`? `Origin` says so, or, when a referrer
/// policy made it `null`, `Sec-Fetch-Site`, which pages can't set.
pub fn same_origin(origin: &Url, headers: &HeaderMap) -> bool {
    let get = |name| headers.get(name).and_then(|v| v.to_str().ok());
    get(header::ORIGIN) == Some(origin.origin().ascii_serialization().as_str())
        || get(HeaderName::from_static("sec-fetch-site")) == Some("same-origin")
}

/// Fill `{{key}}` placeholders in one pass, so a value can never be mistaken for
/// another placeholder. Values are inserted as given: escape them first.
pub fn render(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key = &after[..end];
        match values.iter().find(|(k, _)| *k == key) {
            Some((_, v)) => out.push_str(v),
            None => out.push_str(&rest[start..start + 2 + end + 2]),
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_allows_local_paths() {
        let cfg = Config::for_tests_at("http://tessera.localhost:7000");
        assert_eq!(safe_next(&cfg, Some("/notes?x=1")), "/notes?x=1");
        assert_eq!(safe_next(&cfg, None), "/");
        assert_eq!(safe_next(&cfg, Some("//evil.example")), "/");
        assert_eq!(safe_next(&cfg, Some("/\\evil.example")), "/");
        assert_eq!(safe_next(&cfg, Some("/a\nb")), "/");
    }

    #[test]
    fn next_allows_listed_apps_only() {
        let cfg = Config::for_tests_at("https://auth.example.com");
        let ok = |u: &str| safe_next(&cfg, Some(u)) == u;
        assert!(ok("https://app.example.com/notes?x=1"));
        assert!(ok("https://auth.example.com/"));
        // On the cookie domain but not an app: the apex site, a sibling, another port.
        assert!(!ok("https://example.com/"));
        assert!(!ok("https://blog.example.com/"));
        assert!(!ok("https://app.example.com:8443/"));
        assert!(!ok("https://evil.example/"));
        assert!(!ok("https://evilexample.com/"));
        assert!(!ok("https://example.com.evil.example/"));
        assert!(!ok("http://app.example.com/"));
        assert!(!ok("https://me@app.example.com/"));
        assert!(!ok("javascript:alert(1)"));
    }

    #[test]
    fn next_in_dev_allows_listed_local_apps() {
        let mut cfg = Config::for_tests_at("http://tessera.localhost:7000");
        cfg.apps = vec!["http://slate.localhost:8080".parse().unwrap()];
        assert_eq!(
            safe_next(&cfg, Some("http://slate.localhost:8080/app")),
            "http://slate.localhost:8080/app"
        );
        assert_eq!(safe_next(&cfg, Some("http://slate.localhost:8081/")), "/");
        assert_eq!(safe_next(&cfg, Some("http://127.0.0.1:8080/")), "/");
        assert_eq!(safe_next(&cfg, Some("http://localhost:8080/")), "/");
    }

    #[test]
    fn escapes_html() {
        assert_eq!(
            escape_html("<b a=\"1\">&'"),
            "&lt;b a=&quot;1&quot;&gt;&amp;&#39;"
        );
    }

    #[test]
    fn form_posts_must_come_from_our_origin() {
        let origin: Url = "https://auth.example.com".parse().unwrap();
        let with = |name: &'static str, value: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(name, HeaderValue::from_static(value));
            h
        };
        assert!(same_origin(
            &origin,
            &with("origin", "https://auth.example.com")
        ));
        assert!(same_origin(&origin, &with("sec-fetch-site", "same-origin")));
        assert!(!same_origin(&origin, &with("origin", "null")));
        assert!(!same_origin(
            &origin,
            &with("origin", "https://app.example.com")
        ));
        assert!(!same_origin(&origin, &with("sec-fetch-site", "same-site")));
        assert!(!same_origin(&origin, &HeaderMap::new()));
    }

    #[test]
    fn only_browsers_get_pages() {
        let with = |accept| HeaderMap::from_iter([(header::ACCEPT, accept)]);
        let browser = HeaderValue::from_static("text/html,application/xhtml+xml");
        assert!(wants_html(&with(browser)));
        assert!(!wants_html(&with(HeaderValue::from_static(
            "application/json"
        ))));
        assert!(!wants_html(&HeaderMap::new()));
    }

    #[test]
    fn render_is_one_pass() {
        let page = render("{{a}} and {{b}} {{c}}", &[("a", "{{b}}"), ("b", "x")]);
        assert_eq!(page, "{{b}} and x {{c}}");
    }

    #[test]
    fn client_ip_trusts_forwarded_only_from_trusted_proxies() {
        let cfg = Config::for_tests();
        let ip = |xff: &str, peer: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", HeaderValue::from_str(xff).unwrap());
            client_ip(&cfg, &h, peer.parse().unwrap())
        };
        assert_eq!(ip("1.2.3.4, 5.6.7.8", "127.0.0.1:9"), "5.6.7.8");
        assert_eq!(ip("1.2.3.4, 5.6.7.8", "10.0.0.1:9"), "10.0.0.1");
        assert_eq!(ip("1.2.3.4, 127.0.0.1", "127.0.0.1:9"), "1.2.3.4");
        assert_eq!(ip("1.2.3.4, ::1", "[::1]:9"), "1.2.3.4");
        assert_eq!(ip("1.2.3.4, nonsense", "127.0.0.1:9"), "127.0.0.1");
        assert_eq!(ip("", "127.0.0.1:9"), "127.0.0.1");
        // IPv4 written as IPv6 is the same client.
        assert_eq!(ip("::ffff:1.2.3.4", "127.0.0.1:9"), "1.2.3.4");
        assert_eq!(ip("5.6.7.8", "[::ffff:127.0.0.1]:9"), "5.6.7.8");
        assert_eq!(ip("5.6.7.8", "[::ffff:10.0.0.1]:9"), "10.0.0.1");

        let mut cdn = Config::for_tests();
        cdn.trusted_proxies.push("203.0.113.0/24".parse().unwrap());
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("9.9.9.9, 1.2.3.4, 203.0.113.5"),
        );
        assert_eq!(
            client_ip(&cdn, &h, "127.0.0.1:9".parse().unwrap()),
            "1.2.3.4"
        );
    }
}
