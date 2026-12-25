//! Which web apps may connect: the server's setting, and the owner's own choices,
//! which win over it.

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::config::Config;
use crate::testing::{
    OWNER_IP, Reply, TestApp, add_passkey, admin_request, confirm, get, post_form, post_json, send,
    sign_in,
};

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

/// A change from the admin page, with this confirmation cookie if there is one.
async fn change(app: &TestApp, uri: &str, body: Value, cookie: Option<&str>) -> Reply {
    let cookie = cookie.map(|c| [("cookie", c)]);
    let headers = cookie.as_ref().map_or(&[][..], |c| c.as_slice());
    let req = admin_request("POST", uri, Some(&body), OWNER_IP, headers);
    send(&app.admin, req).await
}

/// The allowed apps in the admin page's data, as `(name, address)`.
async fn listed(app: &TestApp) -> Vec<(String, String)> {
    let req = admin_request("GET", "/api/overview", None, OWNER_IP, &[]);
    let text = |v: &Value| v.as_str().unwrap().to_owned();
    send(&app.admin, req).await.json()["apps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (text(&a["name"]), text(&a["uri"])))
        .collect()
}

fn pair(name: &str, uri: &str) -> (String, String) {
    (name.to_owned(), uri.to_owned())
}

#[tokio::test]
async fn the_owner_adds_and_removes_apps() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = confirm(&app, &mut key).await.unwrap();
    assert_eq!(listed(&app).await, [pair("Claude", FROM_SERVER)]);

    let body = json!({ "name": " Chat ", "uri": format!(" {OTHER}\n") });
    let added = change(&app, "/api/apps", body, Some(&cookie)).await;
    assert_eq!(added.status, StatusCode::NO_CONTENT);
    assert_eq!(
        listed(&app).await,
        [pair("Claude", FROM_SERVER), pair("Chat", OTHER)]
    );
    assert_eq!(register(&app, OTHER).await.status, StatusCode::CREATED);

    // Removing asks for no passkey, and works on the server's own too.
    for uri in [FROM_SERVER, OTHER] {
        let body = json!({ "uri": uri });
        let removed = change(&app, "/api/apps/remove", body.clone(), None).await;
        assert_eq!(removed.status, StatusCode::NO_CONTENT, "{uri}");
        assert_eq!(register(&app, uri).await.status, StatusCode::BAD_REQUEST);
        let again = change(&app, "/api/apps/remove", body, None).await;
        assert_eq!(again.status, StatusCode::BAD_REQUEST, "{uri}");
    }
    assert!(listed(&app).await.is_empty());

    // A removed one can come back, under the name it is given now.
    let body = json!({ "name": "Claude on the web", "uri": FROM_SERVER });
    let back = change(&app, "/api/apps", body, Some(&cookie)).await;
    assert_eq!(back.status, StatusCode::NO_CONTENT);
    assert_eq!(listed(&app).await, [pair("Claude on the web", FROM_SERVER)]);

    let audit: Vec<(String, String)> =
        sqlx::query_as("SELECT event, detail FROM audit WHERE event LIKE 'app_%' ORDER BY id")
            .fetch_all(app.db())
            .await
            .unwrap();
    let by = "(by owner@example.com)";
    assert_eq!(
        audit,
        [
            pair("app_allowed", &format!("Chat, {OTHER} {by}")),
            pair("app_removed", &format!("Claude, {FROM_SERVER} {by}")),
            pair("app_removed", &format!("Chat, {OTHER} {by}")),
            pair(
                "app_allowed",
                &format!("Claude on the web, {FROM_SERVER} {by}")
            ),
        ]
    );
}

#[tokio::test]
async fn adding_an_app_needs_a_fresh_passkey() {
    let app = TestApp::new().await;
    add_passkey(&app, "laptop").await;
    let body = json!({ "name": "Chat", "uri": OTHER });
    for cookie in [None, Some("__Host-tessera_admin_ok=forged")] {
        let res = change(&app, "/api/apps", body.clone(), cookie).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        assert_eq!(res.json()["error"], "confirm_required");
    }
    assert_eq!(register(&app, OTHER).await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn app_changes_must_come_from_the_admin_page() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = confirm(&app, &mut key).await.unwrap();
    for (uri, body) in [
        ("/api/apps", json!({ "name": "Chat", "uri": OTHER })),
        ("/api/apps/remove", json!({ "uri": FROM_SERVER })),
    ] {
        for origin in ["https://evil.example", "https://auth.example.com", "null"] {
            let headers = [("cookie", cookie.as_str())];
            let mut req = admin_request("POST", uri, Some(&body), OWNER_IP, &headers);
            req.headers_mut().insert("origin", origin.parse().unwrap());
            let res = send(&app.admin, req).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri} from {origin}");
        }
    }
    assert_eq!(listed(&app).await, [pair("Claude", FROM_SERVER)]);
}

#[tokio::test]
async fn only_full_https_addresses_can_be_added() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = confirm(&app, &mut key).await.unwrap();
    let long = format!("https://chat.example/{}", "x".repeat(500));
    for uri in [
        "",
        "chat.example/cb",
        "http://chat.example/cb",
        "http://127.0.0.1:9/cb",
        "https://",
        "https://chat.example/cb#x",
        "https://me@chat.example/cb",
        "https://chat.example/a b",
        "https://chat.example/a\tb",
        "https://ch\u{430}t.example/cb",
        "javascript:alert(1)",
        &long,
        FROM_SERVER,
    ] {
        let body = json!({ "name": "Chat", "uri": uri });
        let res = change(&app, "/api/apps", body, Some(&cookie)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{uri}");
    }
    for name in ["", "  ", "a\u{0}b", &"x".repeat(65)] {
        let body = json!({ "name": name, "uri": OTHER });
        let res = change(&app, "/api/apps", body, Some(&cookie)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{name:?}");
    }
    assert_eq!(listed(&app).await, [pair("Claude", FROM_SERVER)]);
}

#[tokio::test]
async fn the_list_of_added_apps_is_capped() {
    let app = TestApp::new().await;
    let mut key = add_passkey(&app, "laptop").await;
    let cookie = confirm(&app, &mut key).await.unwrap();
    let add = async |n: usize| {
        let body = json!({ "name": "Chat", "uri": format!("https://chat.example/{n}") });
        change(&app, "/api/apps", body, Some(&cookie)).await.status
    };
    for n in 0..50 {
        assert_eq!(add(n).await, StatusCode::NO_CONTENT, "{n}");
    }
    assert_eq!(add(50).await, StatusCode::BAD_REQUEST);
    let body = json!({ "uri": "https://chat.example/0" });
    change(&app, "/api/apps/remove", body, None).await;
    assert_eq!(add(50).await, StatusCode::NO_CONTENT, "removing makes room");
}

/// Addresses that come from the server's setting have no name there.
#[tokio::test]
async fn the_servers_own_addresses_get_the_usual_names() {
    let mut cfg = Config::for_tests();
    let gemini =
        "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-0000-example";
    cfg.oauth_redirects = [
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
        "https://antigravity.google/oauth-callback",
        "https://antigravity.google.com/oauth/callback",
        gemini,
        "https://chat.example/cb",
        "https://chat.example/cb",
    ]
    .map(str::to_owned)
    .to_vec();
    let app = TestApp::with(cfg).await;
    let names: Vec<String> = listed(&app).await.into_iter().map(|(n, _)| n).collect();
    assert_eq!(
        names,
        [
            "Claude",
            "Claude (claude.com)",
            "Antigravity",
            "Antigravity Remote Agents",
            "Gemini",
            "chat.example"
        ]
    );
}

#[tokio::test]
async fn the_page_knows_if_local_apps_can_connect() {
    for loopback in [true, false] {
        let mut cfg = Config::for_tests();
        cfg.oauth_loopback = loopback;
        let app = TestApp::with(cfg).await;
        let req = admin_request("GET", "/api/overview", None, OWNER_IP, &[]);
        assert_eq!(send(&app.admin, req).await.json()["local_apps"], loopback);
    }
}
