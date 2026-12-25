//! The admin site: who may use it, and what a change to access needs.

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::testing::{
    OTHER_IP, OWNER_IP, SERVER_IP, SoftPasskey, TAGGED_IP, TestApp, add_passkey, admin_request,
    confirm, get, send, sign_in, sign_in_to_app,
};

async fn overview(app: &TestApp, from: &str, headers: &[(&str, &str)]) -> (StatusCode, Value) {
    let res = send(
        &app.admin,
        admin_request("GET", "/api/overview", None, from, headers),
    )
    .await;
    let body = serde_json::from_slice(&res.body).unwrap_or(Value::Null);
    (res.status, body)
}

async fn make_token(app: &TestApp, cookie: Option<&str>) -> (StatusCode, Value) {
    let cookie = cookie.map(|c| [("cookie", c)]);
    let res = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/tokens",
            Some(&json!({ "name": "ci", "app": "app.example.com", "scope": "read", "expires_in_days": 30 })),
            OWNER_IP,
            cookie.as_ref().map_or(&[], |c| c.as_slice()),
        ),
    )
    .await;
    (res.status, res.json())
}

/// What `/verify` says about a browser with this app cookie.
async fn session_status(app: &TestApp, cookie: &str) -> StatusCode {
    send(
        &app.verify,
        get(
            "/verify",
            &[
                ("cookie", cookie),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "app.example.com"),
                ("x-forwarded-method", "GET"),
                ("x-forwarded-uri", "/"),
            ],
        ),
    )
    .await
    .status
}

async fn audit_events(app: &TestApp) -> Vec<(String, Option<String>)> {
    sqlx::query_as("SELECT event, detail FROM audit ORDER BY id")
        .fetch_all(app.db())
        .await
        .unwrap()
}

#[tokio::test]
async fn only_the_owner_login_gets_in() {
    let app = TestApp::new().await;
    let (status, body) = overview(&app, OWNER_IP, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["me"], "owner@example.com");

    for (who, ip) in [
        ("someone else on the tailnet", OTHER_IP),
        ("a tagged device set up by the owner", TAGGED_IP),
        ("the server itself", SERVER_IP),
        ("an address Tailscale doesn't know", "100.64.0.50"),
        ("an address off the tailnet", "203.0.113.9"),
    ] {
        assert_eq!(
            overview(&app, ip, &[]).await.0,
            StatusCode::FORBIDDEN,
            "{who}"
        );
    }
}

#[tokio::test]
async fn only_requests_through_the_proxy_count() {
    let app = TestApp::new().await;
    let mut wrong_key = admin_request("GET", "/api/overview", None, OWNER_IP, &[]);
    wrong_key
        .headers_mut()
        .insert("x-tessera-admin-key", "guess".parse().unwrap());
    assert_eq!(
        send(&app.admin, wrong_key).await.status,
        StatusCode::FORBIDDEN
    );

    let mut no_key = admin_request("GET", "/api/overview", None, OWNER_IP, &[]);
    no_key.headers_mut().remove("x-tessera-admin-key");
    assert_eq!(send(&app.admin, no_key).await.status, StatusCode::FORBIDDEN);

    // DNS rebinding: a page on another name pointed at the admin address.
    let mut rebound = admin_request("GET", "/api/overview", None, OWNER_IP, &[]);
    rebound
        .headers_mut()
        .insert("host", "rebind.example".parse().unwrap());
    assert_eq!(
        send(&app.admin, rebound).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn changes_must_come_from_the_admin_page() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = confirm(&app, &mut key).await.unwrap();
    for origin in ["https://evil.example", "https://auth.example.com", "null"] {
        let mut req = admin_request(
            "DELETE",
            "/api/sessions",
            None,
            OWNER_IP,
            &[("cookie", &cookie)],
        );
        req.headers_mut().insert("origin", origin.parse().unwrap());
        assert_eq!(
            send(&app.admin, req).await.status,
            StatusCode::FORBIDDEN,
            "{origin}"
        );
    }
}

#[tokio::test]
async fn new_tokens_need_a_fresh_passkey() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (status, body) = make_token(&app, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "confirm_required");
    let (status, _) = make_token(&app, Some("__Host-tessera_admin_ok=forged")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let cookie = confirm(&app, &mut key)
        .await
        .expect("a confirmation cookie");
    let (status, body) = make_token(&app, Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    let token = body["token"].as_str().unwrap();
    assert!(token.starts_with("tsr_"));

    let events = audit_events(&app).await;
    assert!(
        events
            .iter()
            .any(|(e, d)| e == "admin_confirmed" && d.as_deref() == Some("laptop"))
    );
    assert!(events.iter().any(|(e, d)| e == "token_created"
        && d.as_deref() == Some("ci for https://app.example.com, read (by owner@example.com)")));

    // The secret is shown once and never stored or listed.
    let (_, listed) = overview(&app, OWNER_IP, &[]).await;
    assert!(!listed.to_string().contains(token));
}

#[tokio::test]
async fn a_confirmation_cookie_is_host_only_and_short_lived() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let start = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/confirm/start",
            Some(&json!({})),
            OWNER_IP,
            &[],
        ),
    )
    .await
    .json();
    let credential = key.get(&start["options"], "https://admin.example.com");
    let finish = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/confirm/finish",
            Some(&json!({ "id": start["id"], "credential": credential })),
            OWNER_IP,
            &[],
        ),
    )
    .await;
    let set = finish.header("set-cookie").unwrap();
    assert!(set.starts_with("__Host-tessera_admin_ok="));
    for part in [
        "Path=/",
        "Max-Age=300",
        "HttpOnly",
        "SameSite=Strict",
        "Secure",
    ] {
        assert!(set.contains(part), "{set} lacks {part}");
    }
    assert!(!set.contains("Domain="), "{set}");
}

#[tokio::test]
async fn a_passkey_signed_for_another_site_does_not_confirm() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let start = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/confirm/start",
            Some(&json!({})),
            OWNER_IP,
            &[],
        ),
    )
    .await
    .json();
    let credential = key.get(&start["options"], "https://auth.example.com");
    let finish = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/confirm/finish",
            Some(&json!({ "id": start["id"], "credential": credential })),
            OWNER_IP,
            &[],
        ),
    )
    .await;
    assert_eq!(finish.status, StatusCode::UNAUTHORIZED);
    assert!(finish.cookie("__Host-tessera_admin_ok").is_none());
    assert!(
        audit_events(&app)
            .await
            .iter()
            .any(|(e, _)| e == "confirm_failed")
    );

    // An unknown passkey doesn't confirm either.
    let mut stranger = SoftPasskey::new("example.com");
    assert!(confirm(&app, &mut stranger).await.is_none());
}

#[tokio::test]
async fn a_confirmation_ends_with_its_passkey() {
    let app = TestApp::new().await;
    let mut laptop = add_passkey(&app, "laptop").await;
    let _phone = add_passkey(&app, "phone").await;
    let cookie = confirm(&app, &mut laptop).await.unwrap();

    // Removed from the server's shell, where this process's memory can't be reached.
    sqlx::query("DELETE FROM passkey WHERE name = 'laptop'")
        .execute(app.db())
        .await
        .unwrap();
    let (status, body) = make_token(&app, Some(&cookie)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "confirm_required");
}

/// SQLite gives a removed passkey's row number to the next one.
#[tokio::test]
async fn a_new_passkey_does_not_revive_a_removed_ones_confirmation() {
    let app = TestApp::new().await;
    let _laptop = add_passkey(&app, "laptop").await;
    let mut phone = add_passkey(&app, "phone").await;
    let cookie = confirm(&app, &mut phone).await.unwrap();
    sqlx::query("DELETE FROM passkey WHERE name = 'phone'")
        .execute(app.db())
        .await
        .unwrap();
    add_passkey(&app, "new phone").await;
    let (status, _) = make_token(&app, Some(&cookie)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn removing_a_passkey_through_the_site() {
    let app = TestApp::new().await;
    let mut laptop = add_passkey(&app, "laptop").await;
    let cookie = confirm(&app, &mut laptop).await.unwrap();
    let laptop_id: i64 = sqlx::query_scalar("SELECT id FROM passkey WHERE name = 'laptop'")
        .fetch_one(app.db())
        .await
        .unwrap();
    let remove = |id: i64, cookie: String| {
        let app = &app;
        async move {
            send(
                &app.admin,
                admin_request(
                    "DELETE",
                    &format!("/api/passkeys/{id}"),
                    None,
                    OWNER_IP,
                    &[("cookie", &cookie)],
                ),
            )
            .await
        }
    };

    // Never the last one.
    let last = remove(laptop_id, cookie.clone()).await;
    assert_eq!(last.status, StatusCode::BAD_REQUEST);

    let mut phone = add_passkey(&app, "phone").await;
    let phone_cookie = confirm(&app, &mut phone).await.unwrap();
    let session = sign_in_to_app(&app, &mut laptop).await;
    assert_eq!(session_status(&app, &session).await, StatusCode::OK);
    assert_eq!(
        remove(laptop_id, cookie).await.status,
        StatusCode::NO_CONTENT
    );

    // Its browser sessions end with it, and so does every confirmation, the phone's
    // included: whoever removed it must confirm again.
    assert_ne!(session_status(&app, &session).await, StatusCode::OK);
    let (status, body) = make_token(&app, Some(&phone_cookie)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "confirm_required");
    assert!(
        audit_events(&app)
            .await
            .iter()
            .any(|(e, d)| e == "passkey_removed"
                && d.as_deref() == Some("laptop (by owner@example.com)"))
    );
}

#[tokio::test]
async fn adding_a_passkey_needs_a_confirmation() {
    let app = TestApp::new().await;
    let mut laptop = add_passkey(&app, "laptop").await;
    let start = |cookie: Option<String>| {
        let app = &app;
        async move {
            let headers: Vec<(&str, &str)> = cookie
                .as_deref()
                .map(|c| ("cookie", c))
                .into_iter()
                .collect();
            send(
                &app.admin,
                admin_request(
                    "POST",
                    "/api/passkeys/start",
                    Some(&json!({ "name": "phone" })),
                    OWNER_IP,
                    &headers,
                ),
            )
            .await
        }
    };
    assert_eq!(start(None).await.status, StatusCode::FORBIDDEN);

    let cookie = confirm(&app, &mut laptop).await.unwrap();
    let started = start(Some(cookie.clone())).await;
    assert_eq!(started.status, StatusCode::OK);
    let started = started.json();
    let mut phone = SoftPasskey::new("example.com");
    let credential = phone.create(&started["options"], "https://admin.example.com");
    let finished = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/passkeys/finish",
            Some(&json!({ "id": started["id"], "credential": credential })),
            OWNER_IP,
            &[("cookie", &cookie)],
        ),
    )
    .await;
    assert_eq!(finished.status, StatusCode::NO_CONTENT);

    // The new passkey signs in on the login site.
    let (_, session) = sign_in(&app, &mut phone, None).await;
    assert!(session.is_some());
    assert!(
        audit_events(&app)
            .await
            .iter()
            .any(|(e, d)| e == "passkey_added"
                && d.as_deref() == Some("phone (by owner@example.com)"))
    );
}

#[tokio::test]
async fn signing_out_everywhere_and_revoking_need_no_confirmation() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let session = sign_in_to_app(&app, &mut key).await;
    assert_eq!(session_status(&app, &session).await, StatusCode::OK);
    let cookie = confirm(&app, &mut key).await.unwrap();
    let (_, made) = make_token(&app, Some(&cookie)).await;
    let token = made["token"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {token}");
    let token_works = || {
        let app = &app;
        let bearer = bearer.clone();
        async move {
            send(
                &app.verify,
                get(
                    "/verify",
                    &[
                        ("authorization", &bearer),
                        ("x-forwarded-proto", "https"),
                        ("x-forwarded-host", "app.example.com"),
                        ("x-forwarded-method", "GET"),
                    ],
                ),
            )
            .await
            .status
        }
    };
    assert_eq!(token_works().await, StatusCode::OK);

    // Taking access away never waits for a passkey: no confirmation cookie here.
    let out = send(
        &app.admin,
        admin_request("DELETE", "/api/sessions", None, OWNER_IP, &[]),
    )
    .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert_ne!(session_status(&app, &session).await, StatusCode::OK);

    let id: i64 = sqlx::query_scalar("SELECT id FROM token")
        .fetch_one(app.db())
        .await
        .unwrap();
    let revoked = send(
        &app.admin,
        admin_request("DELETE", &format!("/api/tokens/{id}"), None, OWNER_IP, &[]),
    )
    .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(token_works().await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_overview_shows_no_secrets() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, session) = sign_in(&app, &mut key, None).await;
    let session = session.unwrap();
    let (_, body) = overview(&app, OWNER_IP, &[]).await;
    let text = body.to_string();
    let session_value = session.split_once('=').unwrap().1;
    assert!(
        !text.contains(session_value),
        "a session cookie value is listed"
    );
    for column in ["secret_hash", "public_key", "passkey_json", "refresh_hash"] {
        assert!(!text.contains(column), "{column} is listed");
    }
    assert_eq!(body["passkeys"][0]["name"], "laptop");
    assert_eq!(body["sessions"].as_array().unwrap().len(), 1);
}
