//! The admin site without Tailscale (`TESSERA_ADMIN_TAILSCALE=off`): any device, after
//! a passkey sign-in.

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::config::{Config, OnOff};
use crate::testing::{
    OTHER_IP, OWNER_IP, SoftPasskey, TestApp, add_passkey, admin_request, post_json, send,
    send_from, sign_in,
};

/// Somewhere on the internet, not on the tailnet.
const PHONE_IP: &str = "203.0.113.9";

fn off() -> Config {
    let mut cfg = Config::for_tests();
    cfg.admin_tailscale = Some(OnOff::Off);
    cfg
}

#[tokio::test]
async fn the_page_loads_for_anyone_but_its_api_needs_a_sign_in() {
    let app = TestApp::with(off()).await;
    for from in [OWNER_IP, OTHER_IP, PHONE_IP] {
        let page = send(&app.admin, admin_request("GET", "/", None, from, &[])).await;
        assert_eq!(page.status, StatusCode::OK);
        let api = send(
            &app.admin,
            admin_request("GET", "/api/overview", None, from, &[]),
        )
        .await;
        // Being the owner's tailnet device counts for nothing once Tailscale is off.
        assert_eq!(api.status, StatusCode::UNAUTHORIZED);
        assert_eq!(api.json()["error"], "sign_in_required");
    }
}

#[tokio::test]
async fn a_forged_admin_cookie_gets_nothing() {
    let app = TestApp::with(off()).await;
    let res = send(
        &app.admin,
        admin_request(
            "GET",
            "/api/overview",
            None,
            PHONE_IP,
            &[("cookie", "__Host-tessera_admin=made-up")],
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_host_and_origin_checks_still_hold() {
    let app = TestApp::with(off()).await;
    let mut req = admin_request("GET", "/", None, PHONE_IP, &[]);
    req.headers_mut()
        .insert("host", "evil.example".parse().unwrap());
    assert_eq!(send(&app.admin, req).await.status, StatusCode::FORBIDDEN);
    let mut req = admin_request("POST", "/api/confirm/start", None, PHONE_IP, &[]);
    req.headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    assert_eq!(send(&app.admin, req).await.status, StatusCode::FORBIDDEN);
}

/// Sign in to the admin site with `key` from `from`. The `Cookie` header value for the
/// sign-in and the confirmation, or the failed reply's status.
async fn admin_sign_in(
    app: &TestApp,
    key: &mut SoftPasskey,
    from: &str,
) -> Result<String, StatusCode> {
    let start = send(
        &app.admin,
        admin_request("POST", "/api/signin/start", Some(&json!({})), from, &[]),
    )
    .await;
    if start.status != StatusCode::OK {
        return Err(start.status);
    }
    let start = start.json();
    let credential = key.get(&start["options"], "https://admin.example.com");
    let finish = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/signin/finish",
            Some(&json!({ "id": start["id"], "credential": credential })),
            from,
            &[],
        ),
    )
    .await;
    if finish.status != StatusCode::OK {
        return Err(finish.status);
    }
    let session = finish.cookie("__Host-tessera_admin").unwrap();
    let confirmed = finish.cookie("__Host-tessera_admin_ok").unwrap();
    Ok(format!("{session}; {confirmed}"))
}

async fn overview(app: &TestApp, cookie: &str, from: &str) -> StatusCode {
    send(
        &app.admin,
        admin_request("GET", "/api/overview", None, from, &[("cookie", cookie)]),
    )
    .await
    .status
}

async fn audit_events(app: &TestApp) -> Vec<String> {
    sqlx::query_scalar("SELECT event FROM audit ORDER BY id")
        .fetch_all(app.db())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_passkey_signs_in_from_any_device_and_can_change_access_at_once() {
    let app = TestApp::with(off()).await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = admin_sign_in(&app, &mut key, PHONE_IP).await.unwrap();
    assert_eq!(overview(&app, &cookie, PHONE_IP).await, StatusCode::OK);
    // The sign-in used a passkey just now, so adding another needs no second press.
    let add = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/passkeys/start",
            Some(&json!({ "name": "phone" })),
            PHONE_IP,
            &[("cookie", &cookie)],
        ),
    )
    .await;
    assert_eq!(add.status, StatusCode::OK);
    assert!(
        audit_events(&app)
            .await
            .contains(&"admin_signed_in".to_owned())
    );
}

#[tokio::test]
async fn an_unknown_passkey_cannot_sign_in() {
    let app = TestApp::with(off()).await;
    add_passkey(&app, "laptop").await;
    let mut stranger = SoftPasskey::new(&app.state.cfg.rp_id);
    assert_eq!(
        admin_sign_in(&app, &mut stranger, PHONE_IP).await,
        Err(StatusCode::UNAUTHORIZED)
    );
    assert!(
        audit_events(&app)
            .await
            .contains(&"admin_sign_in_failed".to_owned())
    );
}

/// The first step of a sign-in from `from`.
async fn start(app: &TestApp, from: &str) -> Value {
    let start = send(
        &app.admin,
        admin_request("POST", "/api/signin/start", Some(&json!({})), from, &[]),
    )
    .await;
    assert_eq!(start.status, StatusCode::OK);
    start.json()
}

/// Anyone may ask to sign in, so the answer is the same with no passkeys as with some.
#[tokio::test]
async fn starting_a_sign_in_reveals_nothing() {
    let app = TestApp::with(off()).await;
    let without = start(&app, OTHER_IP).await;
    add_passkey(&app, "laptop").await;
    let with = start(&app, OTHER_IP).await;
    for reply in [without, with] {
        let options = &reply["options"]["publicKey"];
        assert_eq!(options["allowCredentials"], json!([]));
        assert_eq!(reply["options"]["mediation"], Value::Null);
    }
}

/// Someone else's sign-ins, however many, don't end the one the owner is in the middle of.
#[tokio::test]
async fn other_visitors_cannot_interrupt_a_sign_in() {
    let app = TestApp::with(off()).await;
    let mut key = add_passkey(&app, "laptop").await;
    let mine = start(&app, PHONE_IP).await;
    for _ in 0..20 {
        start(&app, OTHER_IP).await;
    }
    let credential = key.get(&mine["options"], "https://admin.example.com");
    let finish = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/signin/finish",
            Some(&json!({ "id": mine["id"], "credential": credential })),
            PHONE_IP,
            &[],
        ),
    )
    .await;
    assert_eq!(finish.status, StatusCode::OK);
}

/// SQLite gives a removed passkey's row number to the next one. Neither its sign-in nor its
/// confirmation may come back with it.
#[tokio::test]
async fn a_new_passkey_does_not_revive_a_removed_ones_sign_in() {
    let app = TestApp::with(off()).await;
    add_passkey(&app, "laptop").await;
    let mut phone = add_passkey(&app, "phone").await;
    let cookie = admin_sign_in(&app, &mut phone, PHONE_IP).await.unwrap();
    sqlx::query("DELETE FROM passkey WHERE name = 'phone'")
        .execute(app.db())
        .await
        .unwrap();
    add_passkey(&app, "new phone").await;
    assert_eq!(
        overview(&app, &cookie, PHONE_IP).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn signing_out_of_the_admin_site_ends_the_sign_in() {
    let app = TestApp::with(off()).await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = admin_sign_in(&app, &mut key, PHONE_IP).await.unwrap();
    let out = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/signout",
            Some(&json!({})),
            PHONE_IP,
            &[("cookie", &cookie)],
        ),
    )
    .await;
    assert_eq!(out.status, StatusCode::OK);
    // The browser drops the cookie, and a copy kept elsewhere is no good either.
    assert_eq!(
        out.cookie("__Host-tessera_admin").as_deref(),
        Some("__Host-tessera_admin=")
    );
    assert_eq!(
        overview(&app, &cookie, PHONE_IP).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        audit_events(&app)
            .await
            .contains(&"admin_signed_out".to_owned())
    );
}

/// One owner, one sign-out: leaving from an app (through the login site) also ends
/// the admin site's sign-in.
#[tokio::test]
async fn signing_out_of_the_login_site_ends_the_admin_sign_in() {
    let app = TestApp::with(off()).await;
    let mut key = add_passkey(&app, "laptop").await;
    let (_, login) = sign_in(&app, &mut key, None).await;
    let login = login.unwrap();
    let cookie = admin_sign_in(&app, &mut key, PHONE_IP).await.unwrap();

    // A stranger's post to /logout, with no session, changes nothing.
    send(
        &app.login,
        post_json(
            "/logout",
            &json!({}),
            &[("origin", "https://auth.example.com")],
        ),
    )
    .await;
    assert_eq!(overview(&app, &cookie, PHONE_IP).await, StatusCode::OK);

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
        overview(&app, &cookie, PHONE_IP).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn sign_out_everywhere_ends_admin_sign_ins_too() {
    let app = TestApp::with(off()).await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = admin_sign_in(&app, &mut key, PHONE_IP).await.unwrap();
    let res = send(
        &app.admin,
        admin_request(
            "DELETE",
            "/api/sessions",
            None,
            PHONE_IP,
            &[("cookie", &cookie)],
        ),
    )
    .await;
    assert!(res.status.is_success());
    assert_eq!(
        overview(&app, &cookie, PHONE_IP).await,
        StatusCode::UNAUTHORIZED
    );
}

/// With Tailscale on (every install that sets `TESSERA_ADMIN_LOGIN`), a passkey sign-in
/// opens nothing from outside the owner's tailnet.
#[tokio::test]
async fn with_tailscale_on_a_sign_in_cookie_is_not_enough() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = admin_sign_in(&app, &mut key, OWNER_IP).await.unwrap();
    assert_eq!(overview(&app, &cookie, OWNER_IP).await, StatusCode::OK);
    assert_eq!(
        overview(&app, &cookie, OTHER_IP).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        overview(&app, &cookie, PHONE_IP).await,
        StatusCode::FORBIDDEN
    );
}

/// The page shows how this browser got in, and offers sign-out only for a passkey.
#[tokio::test]
async fn the_overview_says_how_this_browser_got_in() {
    let app = TestApp::with(off()).await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = admin_sign_in(&app, &mut key, PHONE_IP).await.unwrap();
    let data = send(
        &app.admin,
        admin_request(
            "GET",
            "/api/overview",
            None,
            PHONE_IP,
            &[("cookie", &cookie)],
        ),
    )
    .await
    .json();
    assert_eq!(data["via"], "passkey");
    assert_eq!(data["me"], "passkey laptop");

    let app = TestApp::new().await;
    let data = send(
        &app.admin,
        admin_request("GET", "/api/overview", None, OWNER_IP, &[]),
    )
    .await
    .json();
    assert_eq!(data["via"], "tailscale");
}

/// Local development, as `--dev` would set it (the test origins stay as they are).
fn dev() -> Config {
    let mut cfg = Config::for_tests();
    cfg.dev = true;
    cfg
}

/// A browser on this machine going straight to the admin port: no Caddy, no
/// forwarded address. In dev this used to count as the owner.
fn local(uri: &str, cookie: Option<&str>) -> axum::http::Request<axum::body::Body> {
    let mut req = axum::http::Request::get(uri).header("host", "admin.example.com");
    if let Some(cookie) = cookie {
        req = req.header("cookie", cookie);
    }
    req.body(axum::body::Body::empty()).unwrap()
}

#[test]
fn dev_always_uses_the_passkey_sign_in() {
    let mut cfg = dev();
    assert!(cfg.admin_login.is_some());
    assert!(!cfg.admin_via_tailscale());
    cfg.admin_tailscale = Some(OnOff::On);
    assert!(!cfg.admin_via_tailscale());
}

#[test]
fn dev_refuses_tailscale_on() {
    let mut cfg = dev();
    cfg.rp_id = "tessera.localhost".into();
    cfg.origin = "http://tessera.localhost:7000".parse().unwrap();
    cfg.admin_origin = "http://admin.tessera.localhost:7002".parse().unwrap();
    cfg.apps = vec!["http://slate.localhost:7443".parse().unwrap()];
    cfg.mcp_resources.clear();
    cfg.check().unwrap();
    cfg.admin_tailscale = Some(OnOff::On);
    let err = cfg.check().unwrap_err().to_string();
    assert!(err.contains("TESSERA_ADMIN_TAILSCALE"), "{err}");
}

#[tokio::test]
async fn in_dev_a_local_caller_still_needs_a_passkey() {
    let app = TestApp::with(dev()).await;
    // The page loads, but nothing of the owner's does.
    assert_eq!(
        send(&app.admin, local("/", None)).await.status,
        StatusCode::OK
    );
    let api = send(&app.admin, local("/api/overview", None)).await;
    assert_eq!(api.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api.json()["error"], "sign_in_required");
    // A forwarded port looks the same to tessera, and gets the same answer.
    let forwarded = send_from(
        &app.admin,
        local("/api/overview", None),
        "[::1]:51000".parse().unwrap(),
    )
    .await;
    assert_eq!(forwarded.status, StatusCode::UNAUTHORIZED);

    let mut key = add_passkey(&app, "laptop").await;
    let cookie = admin_sign_in(&app, &mut key, OWNER_IP).await.unwrap();
    let api = send(&app.admin, local("/api/overview", Some(&cookie))).await;
    assert_eq!(api.status, StatusCode::OK);
    assert_eq!(api.json()["via"], "passkey");
}
