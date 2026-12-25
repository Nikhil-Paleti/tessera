//! Which web apps may connect: the server's setting, and the owner's own choices,
//! which win over it.

use axum::http::StatusCode;
use serde_json::json;

use crate::config::Config;
use crate::testing::{Reply, TestApp, add_passkey, get, post_form, post_json, send, sign_in};

/// In the test settings' `TESSERA_OAUTH_REDIRECTS`.
const FROM_SERVER: &str = "https://claude.ai/api/mcp/auth_callback";
const OTHER: &str = "https://chat.example/connector/r/user-0000";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
/// S256 of [`VERIFIER`].
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// Store the owner's choice for `uri`.
async fn choose(app: &TestApp, uri: &str, allowed: bool) {
    sqlx::query("INSERT OR REPLACE INTO setting (name, value) VALUES (?, ?)")
        .bind(format!("oauth_redirect:{uri}"))
        .bind(json!({ "allowed": allowed }).to_string())
        .execute(app.db())
        .await
        .unwrap();
}

async fn register(app: &TestApp, uri: &str) -> Reply {
    let body = json!({ "redirect_uris": [uri], "client_name": "Chat" });
    send(&app.login, post_json("/oauth/register", &body, &[])).await
}

async fn client_id(app: &TestApp, uri: &str) -> String {
    let res = register(app, uri).await;
    assert_eq!(res.status, StatusCode::CREATED, "{uri}");
    res.json()["client_id"].as_str().unwrap().to_owned()
}

/// Press Allow on the consent page.
async fn allow(app: &TestApp, client_id: &str, uri: &str, cookie: &str) -> Reply {
    let fields = [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", uri),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("decision", "allow"),
    ];
    let headers = [("cookie", cookie), ("origin", "https://auth.example.com")];
    send(&app.login, post_form("/oauth/authorize", &fields, &headers)).await
}

/// The code in the page that goes back to the client.
fn code(res: &Reply) -> String {
    assert_eq!(res.status, StatusCode::OK);
    let html = std::str::from_utf8(&res.body).unwrap();
    let (_, rest) = html.split_once("?code=").expect("a code");
    rest.split('&').next().unwrap().to_owned()
}

async fn swap(app: &TestApp, client_id: &str, uri: &str, code: &str) -> Reply {
    let fields = [
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("code", code),
        ("code_verifier", VERIFIER),
        ("redirect_uri", uri),
    ];
    send(&app.login, post_form("/oauth/token", &fields, &[])).await
}

#[tokio::test]
async fn the_owners_choice_wins_over_the_setting() {
    let app = TestApp::new().await;
    let status = async |uri| register(&app, uri).await.status;
    assert_eq!(status(FROM_SERVER).await, StatusCode::CREATED);
    assert_eq!(status(OTHER).await, StatusCode::BAD_REQUEST);

    choose(&app, FROM_SERVER, false).await;
    choose(&app, OTHER, true).await;
    assert_eq!(status(FROM_SERVER).await, StatusCode::BAD_REQUEST);
    assert_eq!(status(OTHER).await, StatusCode::CREATED);

    // Another start, with the address the owner removed still in the setting, and one more.
    let mut cfg = Config::for_tests();
    cfg.oauth_redirects.push("https://new.example/cb".into());
    let app = TestApp::with_db(cfg, app.db().clone()).await;
    let status = async |uri| register(&app, uri).await.status;
    assert_eq!(status(FROM_SERVER).await, StatusCode::BAD_REQUEST);
    assert_eq!(status(OTHER).await, StatusCode::CREATED);
    assert_eq!(
        status("https://new.example/cb").await,
        StatusCode::CREATED,
        "later additions to the setting still count"
    );
}

#[tokio::test]
async fn only_the_exact_address_is_allowed() {
    let app = TestApp::new().await;
    choose(&app, OTHER, true).await;
    for near in [
        "https://chat.example/connector/r/user-0001",
        "https://chat.example/connector/r/user-0000/",
        "https://chat.example/connector/r/user-0000?x=1",
        "https://chat.example/connector/r/user-0000#x",
        "https://chat.example/connector/r/user-000",
        "https://chat.example/connector/r/USER-0000",
        "https://chat.example:8443/connector/r/user-0000",
        "https://chat.example.evil.example/connector/r/user-0000",
        "https://x@chat.example/connector/r/user-0000",
        "http://chat.example/connector/r/user-0000",
        "https://chat.example/connector/r/%",
        "https://chat.example/connector/r/*",
    ] {
        assert_eq!(
            register(&app, near).await.status,
            StatusCode::BAD_REQUEST,
            "{near}"
        );
    }
}

#[tokio::test]
async fn an_unreadable_choice_allows_nothing() {
    let app = TestApp::new().await;
    sqlx::query("INSERT INTO setting (name, value) VALUES (?, 'yes')")
        .bind(format!("oauth_redirect:{FROM_SERVER}"))
        .execute(app.db())
        .await
        .unwrap();
    let res = register(&app, FROM_SERVER).await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// Removing an app stops it at every later step of connecting, but leaves the
/// connection it already has.
#[tokio::test]
async fn removing_an_app_stops_new_connections_at_once() {
    let app = TestApp::new().await;
    choose(&app, OTHER, true).await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = sign_in(&app, &mut key, None).await.1.unwrap();

    let connected = client_id(&app, OTHER).await;
    let given = code(&allow(&app, &connected, OTHER, &cookie).await);
    let tokens = swap(&app, &connected, OTHER, &given).await;
    assert_eq!(tokens.status, StatusCode::OK);

    let waiting = client_id(&app, OTHER).await;
    let given = code(&allow(&app, &waiting, OTHER, &cookie).await);
    choose(&app, OTHER, false).await;

    let late = swap(&app, &waiting, OTHER, &given).await;
    assert_eq!(late.json()["error"], "invalid_grant", "a code already out");
    let again = allow(&app, &waiting, OTHER, &cookie).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST, "the consent page");
    let new = register(&app, OTHER).await;
    assert_eq!(new.status, StatusCode::BAD_REQUEST, "registering");

    let bearer = format!("Bearer {}", tokens.json()["access_token"].as_str().unwrap());
    let headers = [
        ("authorization", bearer.as_str()),
        ("x-forwarded-proto", "https"),
        ("x-forwarded-host", "mcp.example.com"),
        ("x-forwarded-uri", "/mcp"),
        ("x-forwarded-method", "POST"),
    ];
    let existing = send(&app.verify, get("/verify/mcp", &headers)).await;
    assert_eq!(existing.status, StatusCode::OK);
}
