//! Browser sign-in with a passkey, the session cookie it sets, and what `/verify`
//! does with that cookie.

use axum::http::StatusCode;
use serde_json::json;

use crate::config::Config;
use crate::testing::{
    Reply, SoftPasskey, TestApp, add_passkey, follow_callback, get, open_app, post_json, send,
    sign_in, sign_in_to_app, sign_in_with,
};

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
    let cookie = sign_in_to_app(&app, &mut key).await;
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

/// Only the apps in TESSERA_APPS take a session; others aren't sent to the login
/// page either.
#[tokio::test]
async fn sessions_open_listed_apps_only() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = sign_in_to_app(&app, &mut key).await;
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
    let next = Some("https://app.example.com/notes?id=7");
    let (finish, cookie) = sign_in(&app, &mut key, next).await;
    assert_eq!(finish.status, StatusCode::OK);
    assert!(cookie.is_some());
    let host_only = |set: &str| {
        for part in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
            assert!(set.contains(part), "{part} missing from {set}");
        }
        assert!(!set.contains("Domain"), "{set}");
    };
    let set = finish.header("set-cookie").unwrap();
    assert!(set.starts_with("__Host-tessera_session="), "{set}");
    host_only(set);

    // Then on to the app, which sets its own cookie and shows the page asked for.
    let link = finish.json()["redirect"].as_str().unwrap().to_owned();
    assert!(
        link.starts_with("https://app.example.com/.tessera/callback?code="),
        "{link}"
    );
    let landed = follow_callback(&app, &link).await;
    assert_eq!(landed.status, StatusCode::SEE_OTHER);
    assert_eq!(landed.header("location"), Some("/notes?id=7"));
    let set = landed.header("set-cookie").unwrap();
    assert!(set.starts_with("__Host-tessera_app="), "{set}");
    host_only(set);
    assert_eq!(audit_events(&app).await, ["login"]);
}

/// The login site's own cookie opens no app, and an app's cookie opens that app only.
#[tokio::test]
async fn each_cookie_opens_one_site() {
    let mut cfg = Config::for_tests();
    cfg.apps.push("https://files.example.com".parse().unwrap());
    let app = TestApp::with(cfg).await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, login) = sign_in(&app, &mut key, None).await;
    let login = login.unwrap();
    assert_eq!(
        verify(&app, Some(&login), &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
    let notes = open_app(&app, &login, "https://app.example.com/")
        .await
        .unwrap();
    let files = open_app(&app, &login, "https://files.example.com/")
        .await
        .unwrap();
    let on = |host| [("x-forwarded-host", host)];
    let status = |cookie, host| {
        let app = &app;
        async move { verify(app, Some(cookie), &on(host)).await.status }
    };
    assert_eq!(status(&notes, "app.example.com").await, StatusCode::OK);
    assert_eq!(status(&files, "files.example.com").await, StatusCode::OK);
    assert_eq!(
        status(&notes, "files.example.com").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status(&files, "app.example.com").await,
        StatusCode::UNAUTHORIZED
    );
}

/// The redirect a sign-in ends with, for `next`.
async fn handoff_link(app: &TestApp, key: &mut SoftPasskey, next: &str) -> String {
    let (finish, _) = sign_in(app, key, Some(next)).await;
    finish.json()["redirect"].as_str().unwrap().to_owned()
}

/// A hand-off code works once, for the app it was made for, for a minute.
#[tokio::test]
async fn handoff_codes_are_single_use_and_bound_to_one_app() {
    let mut cfg = Config::for_tests();
    cfg.apps.push("https://files.example.com".parse().unwrap());
    let app = TestApp::with(cfg).await;
    let mut key = add_passkey(&app, "laptop").await;
    let refused = |reply: Reply| {
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert!(reply.cookie("__Host-tessera_app").is_none());
    };

    // Taken to another app, the code is refused there, and spent.
    let link = handoff_link(&app, &mut key, "https://app.example.com/").await;
    let elsewhere = link.replace("app.example.com", "files.example.com");
    refused(follow_callback(&app, &elsewhere).await);
    refused(follow_callback(&app, &link).await);

    // A fresh one works once.
    let link = handoff_link(&app, &mut key, "https://app.example.com/").await;
    assert_eq!(
        follow_callback(&app, &link).await.status,
        StatusCode::SEE_OTHER
    );
    refused(follow_callback(&app, &link).await);

    // And not after its minute.
    let link = handoff_link(&app, &mut key, "https://app.example.com/").await;
    sqlx::query("UPDATE app_handoff SET expires_at = expires_at - 61")
        .execute(app.db())
        .await
        .unwrap();
    refused(follow_callback(&app, &link).await);

    // Nor with no code, or a made-up one.
    refused(follow_callback(&app, "https://app.example.com/.tessera/callback").await);
    refused(follow_callback(&app, "https://app.example.com/.tessera/callback?code=x").await);

    // Codes are opened, never posted.
    let link = handoff_link(&app, &mut key, "https://app.example.com/").await;
    let uri = link.strip_prefix("https://app.example.com").unwrap();
    let posted = verify(
        &app,
        None,
        &[("x-forwarded-uri", uri), ("x-forwarded-method", "POST")],
    )
    .await;
    refused(posted);
}

/// Signing out ends every app's cookie with the login site's.
#[tokio::test]
async fn signing_out_ends_app_cookies() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, login) = sign_in(&app, &mut key, None).await;
    let login = login.unwrap();
    let cookie = open_app(&app, &login, "https://app.example.com/")
        .await
        .unwrap();
    // A code made before signing out is no good after it either.
    let next = "/login?next=https%3A%2F%2Fapp.example.com%2F";
    let handed = send(&app.login, get(next, &[("cookie", &login)])).await;
    let link = handed.header("location").unwrap().to_owned();
    let out = send(
        &app.login,
        post_json(
            "/logout",
            &json!({}),
            &[("cookie", &login), ("origin", "https://auth.example.com")],
        ),
    )
    .await;
    assert!(out.status.is_redirection());
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
    let late = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM app_session")
        .fetch_one(app.db())
        .await
        .unwrap();
    assert_eq!(late, 0);
    assert_eq!(
        follow_callback(&app, &link).await.status,
        StatusCode::FORBIDDEN
    );
}

/// Signing in again in the same browser, as the consent page asks for, leaves one session.
/// The apps stay open through it, and signing out ends them.
#[tokio::test]
async fn signing_in_again_leaves_nothing_behind() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, first) = sign_in(&app, &mut key, None).await;
    let first = first.unwrap();
    let cookie = open_app(&app, &first, "https://app.example.com/")
        .await
        .unwrap();
    // Another browser of the owner's, which none of this may touch.
    let elsewhere = sign_in_to_app(&app, &mut key).await;

    let (_, second) = sign_in_with(&app, &mut key, None, &[("cookie", &first)]).await;
    let second = second.unwrap();
    let old = send(&app.login, get("/", &[("cookie", &first)])).await;
    assert_eq!(old.header("location"), Some("/login"));
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::OK
    );

    send(
        &app.login,
        post_json(
            "/logout",
            &json!({}),
            &[("cookie", &second), ("origin", "https://auth.example.com")],
        ),
    )
    .await;
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        verify(&app, Some(&elsewhere), &[]).await.status,
        StatusCode::OK
    );
}

/// Signing in again can't keep one app cookie going for ever.
#[tokio::test]
async fn app_cookies_end_after_ninety_days() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = sign_in_to_app(&app, &mut key).await;
    sqlx::query("UPDATE app_session SET created_at = created_at - 90 * 24 * 3600")
        .execute(app.db())
        .await
        .unwrap();
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
}

/// Signed in already, the login page hands the browser straight on to the app, and
/// never to a page on another host.
#[tokio::test]
async fn first_visit_to_an_app_is_one_silent_round_trip() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, login) = sign_in(&app, &mut key, None).await;
    let login = login.unwrap();

    // No app cookie yet: /verify sends the browser to the login site...
    let first = verify(&app, None, &[("accept", "text/html")]).await;
    let to_login = first.header("location").unwrap().to_owned();
    let path = to_login.strip_prefix("https://auth.example.com").unwrap();
    // ...which, signed in, sends it straight on to the app's callback...
    let handed = send(&app.login, get(path, &[("cookie", &login)])).await;
    assert!(handed.status.is_redirection());
    let link = handed.header("location").unwrap().to_owned();
    assert!(link.starts_with("https://app.example.com/.tessera/callback?code="));
    // ...which sets the cookie and lands on the page first asked for.
    let landed = follow_callback(&app, &link).await;
    assert_eq!(landed.header("location"), Some("/notes?id=7"));
    let cookie = landed.cookie("__Host-tessera_app").unwrap();
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::OK
    );

    // A `//host` path would leave the app: it lands on `/` instead.
    for page in [
        "https://app.example.com//evil.example/x",
        "https://app.example.com/\\evil.example",
    ] {
        let link = handoff_link(&app, &mut key, page).await;
        let landed = follow_callback(&app, &link).await;
        assert_eq!(landed.header("location"), Some("/"), "{page}");
    }
}

#[tokio::test]
async fn session_lets_the_browser_through() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = sign_in_to_app(&app, &mut key).await;
    let res = verify(&app, Some(&cookie), &[]).await;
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

    let forged = verify(&app, Some("__Host-tessera_app=made-up"), &[]).await;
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
    assert!(res.cookie("__Host-tessera_session").is_none());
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
    assert!(res.cookie("__Host-tessera_session").is_none());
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

    let (_, login) = sign_in(&app, &mut key, None).await;
    let login = login.unwrap();
    let cookie = open_app(&app, &login, "https://app.example.com/")
        .await
        .unwrap();
    // Logout needs our own origin, so another site can't sign the owner out.
    let cross = send(
        &app.login,
        post_json(
            "/logout",
            &json!({}),
            &[("cookie", &login), ("origin", "https://app.example.com")],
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
            &[("cookie", &login), ("origin", "https://auth.example.com")],
        ),
    )
    .await;
    assert!(out.status.is_redirection());
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::UNAUTHORIZED
    );

    let cookie = sign_in_to_app(&app, &mut key).await;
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
    let cookie = sign_in_to_app(&app, &mut key).await;
    let cookie = Some(cookie.as_str());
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

/// Apps like slate send the browser to the sign-out address with a plain link (a GET).
/// That shows a page whose button signs out from tessera's own origin.
#[tokio::test]
async fn the_sign_out_page_signs_out_of_every_app() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, login) = sign_in(&app, &mut key, None).await;
    let login = login.unwrap();
    let cookie = open_app(&app, &login, "https://app.example.com/")
        .await
        .unwrap();

    let page = send(
        &app.login,
        get(
            "/logout?next=https%3A%2F%2Fapp.example.com%2F",
            &[("cookie", &login)],
        ),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    let html = String::from_utf8_lossy(&page.body).into_owned();
    assert!(html.contains("Sign out of every app?"));
    assert!(html.contains("laptop"));
    let action = "/logout?next=https%3A%2F%2Fapp.example.com%2F";
    assert!(html.contains(&format!(r#"action="{action}""#)));

    // Showing the page alone signs nobody out.
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::OK
    );

    // The button: a form post from tessera's own page.
    let out = send(
        &app.login,
        axum::http::Request::post(action)
            .header("cookie", &login)
            .header("origin", "https://auth.example.com")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await;
    assert!(out.status.is_redirection());
    assert_eq!(
        out.header("location"),
        Some("/login?next=https%3A%2F%2Fapp.example.com%2F")
    );
    assert_eq!(
        verify(&app, Some(&cookie), &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
    // The way back to the app now asks for a passkey again.
    let back = send(
        &app.login,
        get(
            "/login?next=https%3A%2F%2Fapp.example.com%2F",
            &[("cookie", &login)],
        ),
    )
    .await;
    assert_eq!(back.status, StatusCode::OK);
}

#[tokio::test]
async fn the_sign_out_page_drops_a_next_that_is_not_one_of_our_apps() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, login) = sign_in(&app, &mut key, None).await;
    let login = login.unwrap();

    let page = send(
        &app.login,
        get(
            "/logout?next=https%3A%2F%2Fevil.example%2F",
            &[("cookie", &login)],
        ),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    let html = String::from_utf8_lossy(&page.body).into_owned();
    assert!(!html.contains("evil.example"));
    assert!(html.contains(r#"action="/logout""#));

    let out = send(
        &app.login,
        post_json(
            "/logout?next=https%3A%2F%2Fevil.example%2F",
            &json!({}),
            &[("cookie", &login), ("origin", "https://auth.example.com")],
        ),
    )
    .await;
    assert_eq!(out.header("location"), Some("/login"));
}

#[tokio::test]
async fn the_sign_out_page_sends_a_signed_out_browser_to_sign_in() {
    let app = TestApp::new().await;
    let page = send(
        &app.login,
        get("/logout?next=https%3A%2F%2Fapp.example.com%2F", &[]),
    )
    .await;
    assert!(page.status.is_redirection());
    assert_eq!(
        page.header("location"),
        Some("/login?next=https%3A%2F%2Fapp.example.com%2F")
    );
}
