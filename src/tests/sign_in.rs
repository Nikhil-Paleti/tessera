//! Browser sign-in with a passkey, the session cookie it sets, and what `/verify`
//! does with that cookie.

use axum::http::StatusCode;
use serde_json::json;

use crate::testing::{Reply, SoftPasskey, TestApp, add_passkey, get, post_json, send, sign_in};

/// Caddy asking about a browser request to `app.example.com`.
async fn verify(app: &TestApp, cookie: Option<&str>, extra: &[(&str, &str)]) -> Reply {
    // Defaults, each unless `extra` sets it.
    let mut headers: Vec<(&str, &str)> = [
        ("x-forwarded-proto", "https"),
        ("x-forwarded-host", "app.example.com"),
        ("x-forwarded-uri", "/notes?id=7"),
        ("x-forwarded-method", "GET"),
    ]
    .into_iter()
    .filter(|(name, _)| !extra.iter().any(|(n, _)| n == name))
    .collect();
    if let Some(cookie) = cookie {
        headers.push(("cookie", cookie));
    }
    headers.extend_from_slice(extra);
    send(&app.verify, get("/verify", &headers)).await
}

async fn audit_events(app: &TestApp) -> Vec<String> {
    sqlx::query_scalar("SELECT event FROM audit ORDER BY id")
        .fetch_all(app.db())
        .await
        .unwrap()
}

/// The public login site doesn't answer `/verify`: only Caddy, on the loopback
/// verify listener, can ask tessera to judge a cookie or token.
#[tokio::test]
async fn verify_is_not_on_the_login_site() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let cookie = cookie.unwrap();
    for path in ["/verify", "/verify/mcp"] {
        let headers = [
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-uri", "/"),
            ("x-forwarded-method", "GET"),
            ("cookie", cookie.as_str()),
        ];
        let res = send(&app.login, get(path, &headers)).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{path}");
        assert!(res.header("x-tessera-user").is_none(), "{path}");
    }
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::OK
    );
}

/// The session cookie reaches every host on the domain, but opens only the apps in
/// TESSERA_APPS; others aren't sent to the login page either.
#[tokio::test]
async fn sessions_open_listed_apps_only() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let cookie = cookie.unwrap();
    for host in ["blog.example.com", "example.com", "app.example.com:8443"] {
        let res = verify(
            &app,
            Some(&cookie),
            &[("x-forwarded-host", host), ("accept", "text/html")],
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{host}");
        assert!(res.header("x-tessera-user").is_none(), "{host}");
    }
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn sign_in_sets_a_locked_down_cookie() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (finish, cookie) = sign_in(&app, &mut key, Some("https://app.example.com/notes")).await;
    assert_eq!(finish.status, StatusCode::OK);
    assert_eq!(finish.json()["redirect"], "https://app.example.com/notes");
    assert!(cookie.is_some());
    let set = finish.header("set-cookie").unwrap();
    for part in [
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
        "Domain=example.com",
        "Path=/",
    ] {
        assert!(set.contains(part), "{part} missing from {set}");
    }
    assert_eq!(audit_events(&app).await, ["login"]);
}

#[tokio::test]
async fn session_lets_the_browser_through() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let res = verify(&app, cookie.as_deref(), &[]).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.header("x-tessera-user"), Some("owner"));
    assert_eq!(res.header("x-tessera-via"), Some("session"));
    assert_eq!(res.header("x-tessera-scope"), Some("read-write"));
}

#[tokio::test]
async fn without_a_session_browsers_go_to_the_login_page() {
    let app = TestApp::new().await;
    let browser = verify(&app, None, &[("accept", "text/html")]).await;
    assert!(browser.status.is_redirection());
    assert_eq!(
        browser.header("location"),
        Some("https://auth.example.com/login?next=https%3A%2F%2Fapp.example.com%2Fnotes%3Fid%3D7")
    );
    let api = verify(&app, None, &[("accept", "application/json")]).await;
    assert_eq!(api.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api.header("x-tessera-user"), None);

    let forged = verify(&app, Some("tessera_session=made-up"), &[]).await;
    assert_eq!(forged.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn next_never_leaves_our_sites() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    for next in [
        "https://evil.example/",
        "https://example.com.evil.example/",
        "http://app.example.com/",
        "//evil.example",
        "/\\evil.example",
        "javascript:alert(1)",
    ] {
        let (finish, _) = sign_in(&app, &mut key, Some(next)).await;
        assert_eq!(finish.json()["redirect"], "/", "{next}");
    }
}

#[tokio::test]
async fn a_signature_for_another_site_is_refused() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let start = send(&app.login, post_json("/login/start", &json!({}), &[]))
        .await
        .json();
    // A phishing page relaying our challenge: the browser puts its own origin in.
    let credential = key.get(&start["options"], "https://auth.example.com.evil.example");
    let res = send(
        &app.login,
        post_json(
            "/login/finish",
            &json!({ "id": start["id"], "credential": credential }),
            &[],
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert!(res.cookie("tessera_session").is_none());
    assert_eq!(audit_events(&app).await, ["login_failed"]);
}

#[tokio::test]
async fn unknown_passkeys_and_reused_challenges_are_refused() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let mut stranger = SoftPasskey::new("example.com");
    let start = send(&app.login, post_json("/login/start", &json!({}), &[]))
        .await
        .json();
    let credential = stranger.get(&start["options"], "https://auth.example.com");
    let res = send(
        &app.login,
        post_json(
            "/login/finish",
            &json!({ "id": start["id"], "credential": credential }),
            &[],
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    // Each challenge works once, even for the right passkey.
    let start = send(&app.login, post_json("/login/start", &json!({}), &[]))
        .await
        .json();
    let credential = key.get(&start["options"], "https://auth.example.com");
    let body = json!({ "id": start["id"], "credential": credential });
    let first = send(&app.login, post_json("/login/finish", &body, &[])).await;
    assert_eq!(first.status, StatusCode::OK);
    let again = send(&app.login, post_json("/login/finish", &body, &[])).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);
}

/// Try to sign in with `key`; returns the finish reply.
async fn finish_with(app: &TestApp, key: &mut SoftPasskey) -> crate::testing::Reply {
    let start = send(&app.login, post_json("/login/start", &json!({}), &[]))
        .await
        .json();
    let credential = key.get(&start["options"], "https://auth.example.com");
    send(
        &app.login,
        post_json(
            "/login/finish",
            &json!({ "id": start["id"], "credential": credential }),
            &[],
        ),
    )
    .await
}

/// `/login/start` names no passkeys and looks the same with or without any, so it
/// tells a stranger nothing about this install.
#[tokio::test]
async fn sign_in_start_reveals_nothing() {
    let app = TestApp::new().await;
    let empty = send(&app.login, post_json("/login/start", &json!({}), &[])).await;
    assert_eq!(empty.status, StatusCode::OK);
    add_passkey(&app, "laptop").await;
    let with_key = send(&app.login, post_json("/login/start", &json!({}), &[])).await;
    assert_eq!(with_key.status, StatusCode::OK);
    for reply in [empty.json(), with_key.json()] {
        let options = &reply["options"];
        let allowed = &options["publicKey"]["allowCredentials"];
        assert!(
            allowed.is_null() || allowed.as_array().is_some_and(Vec::is_empty),
            "{options}"
        );
        assert_eq!(options["publicKey"]["userVerification"], "required");
        // The page asks from a button, so no autofill-only prompt.
        assert!(options.get("mediation").is_none(), "{options}");
    }
}

#[tokio::test]
async fn no_passkeys_means_no_sign_in() {
    let app = TestApp::new().await;
    let mut stranger = SoftPasskey::new("example.com");
    let res = finish_with(&app, &mut stranger).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert!(res.cookie("tessera_session").is_none());
}

/// A passkey registered on another tessera (another user handle) is refused here,
/// even if its credential ID were somehow stored.
#[tokio::test]
async fn a_passkey_from_another_install_is_refused() {
    let app = TestApp::new().await;
    let other = TestApp::new().await;
    let mut key = add_passkey(&other, "laptop").await;
    // Store the same credential here too: only the user handle differs.
    let stored: String = sqlx::query_scalar("SELECT credential FROM passkey")
        .fetch_one(other.db())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO passkey (cred_id, name, credential, created_at) VALUES (?, 'copy', ?, 0)",
    )
    .bind(crate::crypto::b64url(&key.cred_id))
    .bind(stored)
    .execute(app.db())
    .await
    .unwrap();
    crate::db::user_handle(app.db()).await.unwrap();
    assert_eq!(
        finish_with(&app, &mut key).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(finish_with(&other, &mut key).await.status, StatusCode::OK);
}

/// A hardware key that didn't store the passkey can't say whose it is: refused with
/// a message saying what to do, and logged.
#[tokio::test]
async fn a_passkey_that_cannot_sign_in_alone_is_told_why() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "yubikey").await;
    key.discoverable = false;
    let res = finish_with(&app, &mut key).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert!(
        res.json()["error"]
            .as_str()
            .unwrap()
            .contains("add it again"),
        "{:?}",
        res.json()
    );
    assert!(
        audit_events(&app)
            .await
            .contains(&"login_failed".to_owned())
    );
}

#[tokio::test]
async fn sessions_end_with_logout_or_their_passkey() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;

    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let cookie = cookie.unwrap();
    // Logout needs our own origin, so another site can't sign the owner out.
    let cross = send(
        &app.login,
        post_json(
            "/logout",
            &json!({}),
            &[("cookie", &cookie), ("origin", "https://app.example.com")],
        ),
    )
    .await;
    assert_eq!(cross.status, StatusCode::FORBIDDEN);
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::OK
    );
    let out = send(
        &app.login,
        post_json(
            "/logout",
            &json!({}),
            &[("cookie", &cookie), ("origin", "https://auth.example.com")],
        ),
    )
    .await;
    assert!(out.status.is_redirection());
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::UNAUTHORIZED
    );

    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let cookie = cookie.unwrap();
    sqlx::query("DELETE FROM passkey")
        .execute(app.db())
        .await
        .unwrap();
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn sessions_refuse_cross_site_writes() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let cookie = cookie.as_deref();
    let post = [("x-forwarded-method", "POST")];

    let sibling = verify(&app, cookie, &[post[0], ("sec-fetch-site", "same-site")]).await;
    assert_eq!(sibling.status, StatusCode::FORBIDDEN);
    let own = verify(&app, cookie, &[post[0], ("sec-fetch-site", "same-origin")]).await;
    assert_eq!(own.status, StatusCode::OK);
    let other_origin = verify(
        &app,
        cookie,
        &[post[0], ("origin", "https://other.example.com")],
    )
    .await;
    assert_eq!(other_origin.status, StatusCode::FORBIDDEN);
    let upgrade = verify(
        &app,
        cookie,
        &[("upgrade", "websocket"), ("sec-fetch-site", "cross-site")],
    )
    .await;
    assert_eq!(upgrade.status, StatusCode::FORBIDDEN);
}
