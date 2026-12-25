//! Admin site, on its own listener. Every request must use the admin host name and,
//! if it changes anything, come from the admin page itself (`Origin` check). Who gets
//! in depends on `TESSERA_ADMIN_TAILSCALE`: with it on, only the configured Tailscale
//! login's devices; with it off, and always in local dev, any device that signed in
//! to the admin site with a passkey in the last ten minutes.

mod apps;
mod confirm;
mod identity;
mod passkeys;
mod signin;
mod tokens;

pub use confirm::Confirmations;
pub use identity::wait_for_tailscale;
pub use passkeys::{Enrolling, begin as begin_passkey, store as store_passkey};
pub use signin::AdminSessions;

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use serde::Serialize;
use webauthn_rs::prelude::Url;

use crate::crypto::now;
use crate::db;
use crate::error::AppError;
use crate::oauth::allowed::{self, AllowedApp};
use crate::web::{self, SharedState, client_ip};
use identity::Admin;

pub fn router(state: SharedState) -> Router {
    // Callable without signing in when the admin site is public, and each costs a
    // passkey check.
    let limited = Router::new()
        .route("/api/signin/start", post(signin::start))
        .route("/api/signin/finish", post(signin::finish))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            crate::ratelimit::limit,
        ));
    let app = Router::new()
        .route("/", get(page))
        .route("/api/signout", post(signin::sign_out))
        .route("/api/overview", get(overview))
        .route("/api/confirm/start", post(confirm::start))
        .route("/api/confirm/finish", post(confirm::finish))
        .route("/api/passkeys/start", post(passkeys::start))
        .route("/api/passkeys/finish", post(passkeys::finish))
        .route("/api/passkeys/{id}", delete(passkeys::remove))
        .route("/api/tokens", post(tokens::create))
        .route("/api/tokens/{id}", delete(tokens::revoke))
        .route("/api/apps", post(apps::add))
        .route("/api/apps/remove", post(apps::remove))
        .route("/api/connections/{id}", delete(end_connection))
        .route("/api/sessions", delete(end_all_sessions))
        .route("/api/sessions/{id}", delete(end_session))
        .merge(limited)
        .merge(web::static_routes())
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));
    let hsts = state.cfg.secure_cookies();
    web::harden(app.with_state(state), hsts)
}

async fn require_admin(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    let origin = &st.cfg.admin_origin;
    if !host_matches(origin, req.headers()) {
        return AppError::Forbidden("wrong host").into_response();
    }
    let changes_state = !matches!(*req.method(), Method::GET | Method::HEAD);
    if changes_state && !origin_matches(origin, req.headers()) {
        return AppError::Forbidden("cross-site request").into_response();
    }
    if st.cfg.admin_via_tailscale() {
        let Some(admin) = identity::admin_login(&st.cfg, req.headers(), peer).await else {
            return AppError::Forbidden("this Tailscale login is not allowed").into_response();
        };
        req.extensions_mut().insert(admin);
        return next.run(req).await;
    }
    // Signing in with a passkey: the page and its files show nothing of the owner's,
    // so anyone may load them, and sign in or out; the rest of /api/ needs a fresh
    // sign-in.
    let path = req.uri().path();
    if !path.starts_with("/api/") || path.starts_with("/api/signin/") || path == "/api/signout" {
        return next.run(req).await;
    }
    match signin::signed_in(&st, req.headers()).await {
        Ok(Some(passkey)) => {
            req.extensions_mut()
                .insert(Admin(format!("passkey {passkey}")));
            next.run(req).await
        }
        Ok(None) => AppError::Unauthorized("sign_in_required").into_response(),
        Err(e) => e.into_response(),
    }
}

/// `Host` must be the admin site's own name, which stops DNS-rebinding tricks.
fn host_matches(origin: &Url, headers: &HeaderMap) -> bool {
    let Some(host) = origin.host_str() else {
        return false;
    };
    let expected = match origin.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    headers.get(header::HOST).and_then(|v| v.to_str().ok()) == Some(expected.as_str())
}

fn origin_matches(origin: &Url, headers: &HeaderMap) -> bool {
    let expected = origin.origin().ascii_serialization();
    headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) == Some(expected.as_str())
}

async fn page() -> Html<&'static str> {
    Html(include_str!("../../static/admin.html"))
}

#[derive(Serialize, sqlx::FromRow)]
struct PasskeyRow {
    id: i64,
    name: String,
    created_at: i64,
    last_used_at: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
struct SessionRow {
    id: String,
    passkey: String,
    created_at: i64,
    last_seen_at: i64,
    user_agent: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
struct TokenRow {
    id: i64,
    name: String,
    app: String,
    scope: String,
    created_at: i64,
    expires_at: Option<i64>,
    last_used_at: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
struct ConnectionRow {
    id: i64,
    client: String,
    resource: String,
    scope: String,
    created_at: i64,
    last_used_at: i64,
}

#[derive(Serialize, sqlx::FromRow)]
struct AuditRow {
    at: i64,
    event: String,
    detail: Option<String>,
    ip: Option<String>,
}

#[derive(Serialize)]
struct Overview {
    me: String,
    /// How this browser got in: "tailscale", or "passkey" (it can sign out).
    via: &'static str,
    passkeys: Vec<PasskeyRow>,
    sessions: Vec<SessionRow>,
    tokens: Vec<TokenRow>,
    /// Web apps that may ask to connect.
    apps: Vec<AllowedApp>,
    /// Apps on the owner's own computer connect without being listed.
    local_apps: bool,
    connections: Vec<ConnectionRow>,
    audit: Vec<AuditRow>,
}

async fn overview(
    State(st): State<SharedState>,
    Extension(Admin(me)): Extension<Admin>,
) -> Result<Json<Overview>, AppError> {
    let passkeys =
        sqlx::query_as("SELECT id, name, created_at, last_used_at FROM passkey ORDER BY id")
            .fetch_all(&st.db)
            .await?;
    let sessions = sqlx::query_as(
        "SELECT s.id_hash AS id, p.name AS passkey, s.created_at, s.last_seen_at, s.user_agent
         FROM session s JOIN passkey p ON p.id = s.passkey_id
         WHERE s.expires_at > ? ORDER BY s.last_seen_at DESC",
    )
    .bind(now())
    .fetch_all(&st.db)
    .await?;
    let tokens = sqlx::query_as(
        "SELECT id, name, app, scope, created_at, expires_at, last_used_at FROM token ORDER BY app, name",
    )
    .fetch_all(&st.db)
    .await?;
    let apps = allowed::list(&st.db, &st.cfg).await?;
    let connections = sqlx::query_as(
        "SELECT g.id, c.name AS client, g.resource, g.scope, g.created_at, g.last_used_at
         FROM oauth_grant g JOIN oauth_client c ON c.client_id = g.client_id
         ORDER BY g.last_used_at DESC",
    )
    .fetch_all(&st.db)
    .await?;
    let audit = sqlx::query_as("SELECT at, event, detail, ip FROM audit ORDER BY id DESC LIMIT 50")
        .fetch_all(&st.db)
        .await?;
    let via = if st.cfg.admin_via_tailscale() {
        "tailscale"
    } else {
        "passkey"
    };
    Ok(Json(Overview {
        me,
        via,
        passkeys,
        sessions,
        tokens,
        apps,
        local_apps: st.cfg.oauth_loopback,
        connections,
        audit,
    }))
}

async fn end_session(
    State(st): State<SharedState>,
    Extension(Admin(by)): Extension<Admin>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    sqlx::query("DELETE FROM session WHERE id_hash = ?")
        .bind(id)
        .execute(&st.db)
        .await?;
    let detail = format!("one browser (by {by})");
    db::audit(
        &st.db,
        "signed_out",
        Some(&detail),
        Some(&client_ip(&st.cfg, &headers, peer)),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn end_connection(
    State(st): State<SharedState>,
    Extension(Admin(by)): Extension<Admin>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<StatusCode, AppError> {
    let resource: Option<String> =
        sqlx::query_scalar("DELETE FROM oauth_grant WHERE id = ? RETURNING resource")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
    let resource = resource.ok_or(AppError::BadRequest("no such connection"))?;
    let detail = format!("{resource} (by {by})");
    db::audit(
        &st.db,
        "connection_revoked",
        Some(&detail),
        Some(&client_ip(&st.cfg, &headers, peer)),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn end_all_sessions(
    State(st): State<SharedState>,
    Extension(Admin(by)): Extension<Admin>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<StatusCode, AppError> {
    sqlx::query("DELETE FROM session").execute(&st.db).await?;
    st.admin_sessions.clear();
    st.confirmations.clear();
    let detail = format!("everywhere (by {by})");
    db::audit(
        &st.db,
        "signed_out",
        Some(&detail),
        Some(&client_ip(&st.cfg, &headers, peer)),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn with(name: header::HeaderName, value: &'static str) -> HeaderMap {
        HeaderMap::from_iter([(name, HeaderValue::from_static(value))])
    }

    #[test]
    fn host_must_be_the_admin_name() {
        let prod: Url = "https://admin.example.com".parse().unwrap();
        let dev: Url = "http://admin.tessera.localhost:7002".parse().unwrap();
        assert!(host_matches(
            &prod,
            &with(header::HOST, "admin.example.com")
        ));
        assert!(!host_matches(&prod, &with(header::HOST, "evil.example")));
        assert!(host_matches(
            &dev,
            &with(header::HOST, "admin.tessera.localhost:7002")
        ));
        assert!(!host_matches(&dev, &with(header::HOST, "localhost:7002")));
        assert!(!host_matches(
            &dev,
            &with(header::HOST, "rebind.example:7002")
        ));
        assert!(!host_matches(&dev, &HeaderMap::new()));
    }

    #[test]
    fn changes_must_come_from_the_admin_page() {
        let prod: Url = "https://admin.example.com".parse().unwrap();
        assert!(origin_matches(
            &prod,
            &with(header::ORIGIN, "https://admin.example.com")
        ));
        assert!(!origin_matches(
            &prod,
            &with(header::ORIGIN, "https://evil.example")
        ));
        assert!(!origin_matches(&prod, &HeaderMap::new()));
    }
}
