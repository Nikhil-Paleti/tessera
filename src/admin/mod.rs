//! Admin site. Its own listener, which Caddy serves only on the Tailscale IP.
//! Every request must come from the configured Tailscale login (or, in local dev,
//! from this machine), use the admin host name, and, if it changes anything,
//! come from the admin page itself (`Origin` check).

mod identity;

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::Serialize;
use webauthn_rs::prelude::Url;

use crate::crypto::now;
use crate::error::AppError;
use crate::web::{self, SharedState};
use identity::Admin;

pub fn router(state: SharedState) -> Router {
    let app = Router::new()
        .route("/", get(page))
        .route("/api/overview", get(overview))
        .merge(web::static_routes())
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));
    web::harden(app.with_state(state))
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
    let Some(admin) = identity::admin_login(&st.cfg, req.headers(), peer).await else {
        return AppError::Forbidden("this Tailscale login is not allowed").into_response();
    };
    req.extensions_mut().insert(admin);
    next.run(req).await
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
struct AuditRow {
    at: i64,
    event: String,
    detail: Option<String>,
    ip: Option<String>,
}

#[derive(Serialize)]
struct Overview {
    me: String,
    passkeys: Vec<PasskeyRow>,
    sessions: Vec<SessionRow>,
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
    let audit = sqlx::query_as("SELECT at, event, detail, ip FROM audit ORDER BY id DESC LIMIT 50")
        .fetch_all(&st.db)
        .await?;
    Ok(Json(Overview {
        me,
        passkeys,
        sessions,
        audit,
    }))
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
        let prod: Url = "https://admin.nikhilpaleti.com".parse().unwrap();
        let dev: Url = "http://localhost:7002".parse().unwrap();
        assert!(host_matches(
            &prod,
            &with(header::HOST, "admin.nikhilpaleti.com")
        ));
        assert!(!host_matches(&prod, &with(header::HOST, "evil.example")));
        assert!(host_matches(&dev, &with(header::HOST, "localhost:7002")));
        assert!(!host_matches(
            &dev,
            &with(header::HOST, "rebind.example:7002")
        ));
        assert!(!host_matches(&dev, &HeaderMap::new()));
    }

    #[test]
    fn changes_must_come_from_the_admin_page() {
        let prod: Url = "https://admin.nikhilpaleti.com".parse().unwrap();
        assert!(origin_matches(
            &prod,
            &with(header::ORIGIN, "https://admin.nikhilpaleti.com")
        ));
        assert!(!origin_matches(
            &prod,
            &with(header::ORIGIN, "https://evil.example")
        ));
        assert!(!origin_matches(&prod, &HeaderMap::new()));
    }
}
