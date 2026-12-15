//! `tessera enroll`: the one-time link that adds a passkey.

use axum::http::StatusCode;
use serde_json::json;

use crate::crypto::now;
use crate::testing::{
    OWNER_IP, Reply, SoftPasskey, TestApp, admin_request, get, post_json, send, sign_in,
};
use crate::web::enroll;

const ORIGIN: &str = "https://auth.example.com";

async fn link(app: &TestApp, name: &str) -> String {
    let link = enroll::make_link(&app.state.cfg, app.db(), name)
        .await
        .unwrap();
    let (page, token) = link.split_once('#').unwrap();
    assert_eq!(page, "https://auth.example.com/enroll");
    token.to_owned()
}

async fn start(app: &TestApp, token: &str) -> Reply {
    send(
        &app.login,
        post_json(
            "/enroll/start",
            &json!({ "token": token }),
            &[("origin", ORIGIN)],
        ),
    )
    .await
}

/// Open the link and create a passkey with `key`, as the page does.
async fn enroll_with(app: &TestApp, token: &str, key: &mut SoftPasskey) -> Reply {
    let started = start(app, token).await;
    assert_eq!(
        started.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&started.body)
    );
    let started = started.json();
    let credential = key.create(&started["options"], ORIGIN);
    send(
        &app.login,
        post_json(
            "/enroll/finish",
            &json!({ "id": started["id"], "credential": credential }),
            &[("origin", ORIGIN)],
        ),
    )
    .await
}

async fn events(app: &TestApp) -> Vec<(String, Option<String>)> {
    sqlx::query_as("SELECT event, detail FROM audit ORDER BY id")
        .fetch_all(app.db())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_link_adds_one_passkey_once() {
    let app = TestApp::new().await;
    let token = link(&app, "Laptop").await;

    let page = send(&app.login, get("/enroll", &[])).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.header("referrer-policy"), Some("no-referrer"));

    let mut key = SoftPasskey::new("example.com");
    assert_eq!(
        enroll_with(&app, &token, &mut key).await.status,
        StatusCode::NO_CONTENT
    );
    let (_, session) = sign_in(&app, &mut key, None).await;
    assert!(session.is_some(), "the new passkey signs in");
    let name: String = sqlx::query_scalar("SELECT name FROM passkey")
        .fetch_one(app.db())
        .await
        .unwrap();
    assert_eq!(name, "Laptop");

    assert_eq!(start(&app, &token).await.status, StatusCode::UNAUTHORIZED);
    let events = events(&app).await;
    let names: Vec<&str> = events.iter().map(|(e, _)| e.as_str()).collect();
    assert_eq!(
        names,
        [
            "enroll_link_made",
            "enroll_link_claimed",
            "passkey_added",
            "login",
            "enroll_link_refused"
        ]
    );
    assert_eq!(events[2].1.as_deref(), Some("Laptop (by enroll link)"));
}

#[tokio::test]
async fn opening_the_link_uses_it_up() {
    let app = TestApp::new().await;
    let token = link(&app, "Laptop").await;
    // The first visitor cancels the prompt; a second visitor still can't use the link.
    assert_eq!(start(&app, &token).await.status, StatusCode::OK);
    assert_eq!(start(&app, &token).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_new_link_cancels_the_old_one() {
    let app = TestApp::new().await;
    let old = link(&app, "Laptop").await;
    let new = link(&app, "Laptop").await;
    assert_eq!(start(&app, &old).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(start(&app, &new).await.status, StatusCode::OK);
}

#[tokio::test]
async fn links_run_out() {
    let app = TestApp::new().await;
    let token = link(&app, "Laptop").await;
    sqlx::query("UPDATE enroll_link SET expires_at = ?")
        .bind(now())
        .execute(app.db())
        .await
        .unwrap();
    assert_eq!(start(&app, &token).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(enroll::sweep(app.db()).await.unwrap(), 1);
}

#[tokio::test]
async fn only_the_token_hash_is_stored() {
    let app = TestApp::new().await;
    let token = link(&app, "Laptop").await;
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM enroll_link")
        .fetch_one(app.db())
        .await
        .unwrap();
    assert_ne!(stored, token);
    assert_eq!(token.len(), 43, "256 random bits, base64url");
}

#[tokio::test]
async fn another_site_cannot_spend_the_link() {
    let app = TestApp::new().await;
    let token = link(&app, "Laptop").await;
    for origin in ["https://evil.example", "https://admin.example.com"] {
        let res = send(
            &app.login,
            post_json(
                "/enroll/start",
                &json!({ "token": token }),
                &[("origin", origin)],
            ),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{origin}");
    }
    // Still unclaimed.
    assert_eq!(start(&app, &token).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_signature_for_another_site_adds_nothing() {
    let app = TestApp::new().await;
    let token = link(&app, "Laptop").await;
    let started = start(&app, &token).await.json();
    let mut key = SoftPasskey::new("example.com");
    let credential = key.create(&started["options"], "https://evil.example");
    let res = send(
        &app.login,
        post_json(
            "/enroll/finish",
            &json!({ "id": started["id"], "credential": credential }),
            &[("origin", ORIGIN)],
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkey")
        .fetch_one(app.db())
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn the_admin_site_never_adds_a_first_passkey() {
    let app = TestApp::new().await;
    for (path, body) in [
        ("/api/passkeys/start", json!({ "name": "Laptop" })),
        (
            "/api/tokens",
            json!({ "name": "ci", "app": "app.example.com", "scope": "read", "expires_in_days": 30 }),
        ),
    ] {
        let res = send(
            &app.admin,
            admin_request("POST", path, Some(&body), OWNER_IP, &[]),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{path}");
        assert!(
            res.json()["error"]
                .as_str()
                .unwrap()
                .contains("tessera enroll")
        );
    }
}

/// Sign-in is discoverable, so a new passkey must be stored on the authenticator,
/// and one added by link signs in without the server naming it.
#[tokio::test]
async fn new_passkeys_are_asked_to_be_discoverable() {
    let app = TestApp::new().await;
    let token = link(&app, "Laptop").await;
    let options = start(&app, &token).await.json()["options"].clone();
    let selection = &options["publicKey"]["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required");
    assert_eq!(selection["requireResidentKey"], true);

    let mut key = SoftPasskey::new("example.com");
    let token = link(&app, "Laptop").await;
    assert_eq!(
        enroll_with(&app, &token, &mut key).await.status,
        StatusCode::NO_CONTENT
    );
    let (finish, cookie) = sign_in(&app, &mut key, None).await;
    assert_eq!(finish.status, StatusCode::OK);
    assert!(cookie.is_some());
}
