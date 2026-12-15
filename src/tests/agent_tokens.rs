//! Agent tokens at `/verify`: bound to one app's origin, read-only when asked, and
//! dead once expired or revoked.

use axum::http::StatusCode;

use crate::crypto::now;
use crate::testing::{Reply, TestApp, get, send};

const APP: &str = "app.example.com";

/// A token stored the way tokens were before they named a port: a bare host name.
async fn make_token(app: &TestApp, scope: &str, expires_at: i64) -> String {
    make_token_for(app, APP, scope, expires_at).await
}

async fn make_token_for(app: &TestApp, bound: &str, scope: &str, expires_at: i64) -> String {
    let (secret, hash) = crate::tokens::new_secret();
    sqlx::query(
        "INSERT INTO token (name, app, scope, secret_hash, created_at, expires_at)
         VALUES ('ci bot', ?, ?, ?, ?, ?)",
    )
    .bind(bound)
    .bind(scope)
    .bind(hash)
    .bind(now())
    .bind(expires_at)
    .execute(app.db())
    .await
    .unwrap();
    secret
}

/// Caddy asking whether an https request to `host` with `method` may go through.
async fn verify(app: &TestApp, secret: &str, host: &str, method: &str) -> Reply {
    verify_at(app, secret, "https", host, method).await
}

async fn verify_at(app: &TestApp, secret: &str, proto: &str, host: &str, method: &str) -> Reply {
    let bearer = format!("Bearer {secret}");
    send(
        &app.verify,
        get(
            "/verify",
            &[
                ("authorization", &bearer),
                ("x-forwarded-proto", proto),
                ("x-forwarded-host", host),
                ("x-forwarded-method", method),
                ("x-forwarded-uri", "/api/things"),
            ],
        ),
    )
    .await
}

fn in_a_day() -> i64 {
    now() + 24 * 3600
}

#[tokio::test]
async fn token_works_on_its_own_app() {
    let app = TestApp::new().await;
    let secret = make_token(&app, "read", in_a_day()).await;
    let res = verify(&app, &secret, APP, "GET").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.header("x-tessera-user"), Some("owner"));
    assert_eq!(res.header("x-tessera-via"), Some("token"));
    assert_eq!(res.header("x-tessera-token"), Some("ci bot"));
    assert_eq!(res.header("x-tessera-scope"), Some("read"));

    let used: Option<i64> = sqlx::query_scalar("SELECT last_used_at FROM token")
        .fetch_one(app.db())
        .await
        .unwrap();
    assert!(used.is_some(), "use is recorded");
}

#[tokio::test]
async fn token_is_refused_on_other_apps() {
    let app = TestApp::new().await;
    let secret = make_token(&app, "read-write", in_a_day()).await;
    for host in [
        "other.example.com",
        "app.example.com.evil.example",
        "example.com",
        // Another port is another app.
        "app.example.com:8443",
        "",
    ] {
        let res = verify(&app, &secret, host, "GET").await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{host}");
        assert_eq!(res.header("x-tessera-user"), None);
    }
    // Plain http is another origin too.
    assert_eq!(
        verify_at(&app, &secret, "http", APP, "GET").await.status,
        StatusCode::UNAUTHORIZED
    );
    // https's own port and letter case don't make it another app.
    assert_eq!(
        verify(&app, &secret, "App.Example.com:443", "GET")
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_token_works_only_on_its_own_port() {
    let app = TestApp::new().await;
    let secret = make_token_for(
        &app,
        "http://slate.tessera.localhost:7443",
        "read",
        in_a_day(),
    )
    .await;
    let at = |proto: &'static str, host: &'static str| {
        let (app, secret) = (&app, &secret);
        async move { verify_at(app, secret, proto, host, "GET").await.status }
    };
    assert_eq!(
        at("http", "slate.tessera.localhost:7443").await,
        StatusCode::OK
    );
    assert_eq!(
        at("http", "Slate.Tessera.localhost:7443").await,
        StatusCode::OK
    );
    for (proto, host) in [
        ("http", "slate.tessera.localhost:7444"),
        ("http", "slate.tessera.localhost"),
        ("https", "slate.tessera.localhost:7443"),
        ("http", "notes.tessera.localhost:7443"),
    ] {
        assert_eq!(
            at(proto, host).await,
            StatusCode::UNAUTHORIZED,
            "{proto}://{host}"
        );
    }
}

#[tokio::test]
async fn read_tokens_cannot_write() {
    let app = TestApp::new().await;
    let read = make_token(&app, "read", in_a_day()).await;
    let write = make_token(&app, "read-write", in_a_day()).await;
    for method in ["GET", "HEAD", "OPTIONS"] {
        assert_eq!(
            verify(&app, &read, APP, method).await.status,
            StatusCode::OK,
            "{method}"
        );
    }
    for method in ["POST", "PUT", "PATCH", "DELETE", "NONSENSE"] {
        assert_eq!(
            verify(&app, &read, APP, method).await.status,
            StatusCode::UNAUTHORIZED,
            "{method}"
        );
        assert_eq!(
            verify(&app, &write, APP, method).await.status,
            StatusCode::OK,
            "{method}"
        );
    }
}

#[tokio::test]
async fn expired_and_revoked_tokens_stop_working() {
    let app = TestApp::new().await;
    let expired = make_token(&app, "read", now() - 1).await;
    assert_eq!(
        verify(&app, &expired, APP, "GET").await.status,
        StatusCode::UNAUTHORIZED
    );

    let live = make_token(&app, "read", in_a_day()).await;
    assert_eq!(verify(&app, &live, APP, "GET").await.status, StatusCode::OK);
    sqlx::query("DELETE FROM token")
        .execute(app.db())
        .await
        .unwrap();
    assert_eq!(
        verify(&app, &live, APP, "GET").await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn made_up_tokens_are_refused() {
    let app = TestApp::new().await;
    make_token(&app, "read-write", in_a_day()).await;
    for secret in ["tsr_", "tsr_nope", "nope", "tsa_whatever", ""] {
        let res = verify(&app, secret, APP, "GET").await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{secret:?}");
    }
}

#[tokio::test]
async fn smuggled_identity_headers_are_refused() {
    let app = TestApp::new().await;
    let secret = make_token(&app, "read", in_a_day()).await;
    let bearer = format!("Bearer {secret}");
    // PHP and CGI would read `X-Tessera_Scope` as `X-Tessera-Scope`.
    for spoof in ["x-tessera_scope", "x_tessera-user", "x-tessera-via"] {
        let res = send(
            &app.verify,
            get(
                "/verify",
                &[
                    ("authorization", &bearer),
                    ("x-forwarded-proto", "https"),
                    ("x-forwarded-host", APP),
                    ("x-forwarded-method", "GET"),
                    ("x-forwarded-uri", "/api/things"),
                    (spoof, "read-write"),
                ],
            ),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{spoof}");
    }
}
