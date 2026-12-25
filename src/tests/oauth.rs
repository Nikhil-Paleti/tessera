//! MCP OAuth end to end: registration, the consent page, the code swap with PKCE,
//! access at `/verify/mcp`, refresh rotation, and revocation when a one-use secret
//! comes back.

use axum::http::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::Url;

use crate::config::Config;
use crate::crypto::b64url;
use crate::testing::{
    Reply, TestApp, add_passkey, get, post_form, post_json, send, send_from, sign_in,
};

const REDIRECT: &str = "http://127.0.0.1:33418/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const OUR_ORIGIN: &str = "https://auth.example.com";

fn challenge() -> String {
    b64url(&Sha256::digest(VERIFIER.as_bytes()))
}

async fn register(app: &TestApp, redirects: &[&str]) -> Reply {
    send(
        &app.login,
        post_json(
            "/oauth/register",
            &json!({ "redirect_uris": redirects, "client_name": "Claude <b>Code</b>" }),
            &[],
        ),
    )
    .await
}

fn authorize_fields<'a>(client_id: &'a str, challenge: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("resource", "https://mcp.example.com/mcp"),
        ("state", "xyz"),
    ]
}

/// Where the page that answers the consent form sends the browser. Checks that the page
/// is one the form post ends on, that its link agrees, and that it keeps the code to
/// itself.
fn left_for(res: &Reply) -> Url {
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.header("location").is_none());
    assert_eq!(res.header("cache-control"), Some("no-store"));
    assert_eq!(res.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(res.header("x-frame-options"), Some("DENY"));
    assert_eq!(
        res.header("content-security-policy"),
        Some("default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    );
    let html = std::str::from_utf8(&res.body).unwrap();
    let after = |start: &str| {
        let (_, rest) = html.split_once(start).expect(start);
        rest.split_once('"').unwrap().0.replace("&amp;", "&")
    };
    let url = after(r#"<meta http-equiv="refresh" content="0;url="#);
    assert_eq!(after(r#"<a class="btn" href=""#), url);
    assert!(!html.contains("{{"), "{html}");
    Url::parse(&url).unwrap()
}

/// The query of the address the browser goes back to the client with.
fn query_of(res: &Reply) -> Vec<(String, String)> {
    left_for(res).query_pairs().into_owned().collect()
}

fn param(query: &[(String, String)], name: &str) -> Option<String> {
    query
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
}

async fn swap(app: &TestApp, fields: &[(&str, &str)]) -> Reply {
    send(&app.login, post_form("/oauth/token", fields, &[])).await
}

async fn mcp(app: &TestApp, access: &str) -> StatusCode {
    mcp_reply(app, access).await.status
}

async fn mcp_reply(app: &TestApp, access: &str) -> Reply {
    let bearer = format!("Bearer {access}");
    send(
        &app.verify,
        get(
            "/verify/mcp",
            &[
                ("authorization", &bearer),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "mcp.example.com"),
                ("x-forwarded-uri", "/mcp"),
                ("x-forwarded-method", "POST"),
            ],
        ),
    )
    .await
}

/// Register, sign in, allow on the consent page and swap the code. Returns the
/// client id and the token response.
async fn connect(app: &TestApp) -> (String, Value) {
    connect_with_scope(app, None).await
}

/// [`connect`], asking for `scope`.
async fn connect_with_scope(app: &TestApp, scope: Option<&str>) -> (String, Value) {
    let client_id = register(app, &[REDIRECT]).await.json()["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut key = add_passkey(app, "laptop").await;
    let (_, cookie) = sign_in(app, &mut key, None).await;
    let cookie = cookie.unwrap();
    let challenge = challenge();
    let mut fields = authorize_fields(&client_id, &challenge);
    fields.extend(scope.map(|s| ("scope", s)));
    fields.push(("decision", "allow"));
    let allowed = send(
        &app.login,
        post_form(
            "/oauth/authorize",
            &fields,
            &[("cookie", &cookie), ("origin", OUR_ORIGIN)],
        ),
    )
    .await;
    let query = query_of(&allowed);
    assert_eq!(param(&query, "state").as_deref(), Some("xyz"));
    assert_eq!(param(&query, "iss").as_deref(), Some(OUR_ORIGIN));
    let code = param(&query, "code").expect("a code");

    let tokens = swap(
        app,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("code", &code),
            ("code_verifier", VERIFIER),
            ("redirect_uri", REDIRECT),
        ],
    )
    .await;
    assert_eq!(
        tokens.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&tokens.body)
    );
    (client_id, tokens.json())
}

#[tokio::test]
async fn registration_takes_only_allowed_redirects() {
    let app = TestApp::new().await;
    for ok in [
        REDIRECT,
        "http://localhost:9/cb",
        "https://claude.ai/api/mcp/auth_callback",
    ] {
        assert_eq!(
            register(&app, &[ok]).await.status,
            StatusCode::CREATED,
            "{ok}"
        );
    }
    for bad in [
        "https://evil.example/cb",
        "http://evil.example/cb",
        "https://claude.ai.evil.example/api/mcp/auth_callback",
        "javascript:alert(1)",
    ] {
        assert_eq!(
            register(&app, &[bad]).await.status,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    assert_eq!(register(&app, &[]).await.status, StatusCode::BAD_REQUEST);
}

/// Gemini registers six addresses and uses one. Only the allowed one is registered, and
/// only that one works afterwards.
#[tokio::test]
async fn registration_leaves_out_addresses_that_are_not_allowed() {
    let mut cfg = Config::for_tests();
    let good = "https://relay.example/r/app-1";
    cfg.oauth_redirects = vec![good.to_owned()];
    let app = TestApp::with(cfg).await;
    let twins = [
        "https://relay-sandbox.example/r/app-1",
        "https://relay-test.example/r/app-1",
        "https://relay-sandbox.example/a/app-1",
        "https://relay-test.example/a/app-1",
        "https://relay.example/a/app-1",
    ];
    let mut six = twins.to_vec();
    six.insert(2, good);
    let res = register(&app, &six).await;
    assert_eq!(res.status, StatusCode::CREATED);
    let client = res.json();
    assert_eq!(client["redirect_uris"], json!([good]));
    let stored: String = sqlx::query_scalar("SELECT redirect_uris FROM oauth_client")
        .fetch_one(app.db())
        .await
        .unwrap();
    assert_eq!(stored, json!([good]).to_string());

    let challenge = challenge();
    let id = client["client_id"].as_str().unwrap();
    for uri in six {
        let mut fields = authorize_fields(id, &challenge);
        fields[2].1 = uri;
        let mut url = Url::parse("https://auth.example.com/oauth/authorize").unwrap();
        url.query_pairs_mut().extend_pairs(&fields);
        let path = format!("{}?{}", url.path(), url.query().unwrap());
        let res = send(&app.login, get(&path, &[])).await;
        if uri == good {
            assert!(res.header("location").unwrap().contains("/login?next="));
        } else {
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{uri}");
        }
    }

    assert_eq!(register(&app, &twins).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        register(&app, &[good; 10]).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        register(&app, &[good; 11]).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn consent_needs_a_session_and_escapes_the_client_name() {
    let app = TestApp::new().await;
    let client_id = register(&app, &[REDIRECT]).await.json()["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let challenge = challenge();
    let fields = authorize_fields(&client_id, &challenge);
    let mut url = Url::parse("https://auth.example.com/oauth/authorize").unwrap();
    url.query_pairs_mut().extend_pairs(&fields);
    let path = format!("{}?{}", url.path(), url.query().unwrap());

    let signed_out = send(&app.login, get(&path, &[])).await;
    assert!(signed_out.status.is_redirection());
    assert!(
        signed_out
            .header("location")
            .unwrap()
            .starts_with("https://auth.example.com/login?next=")
    );

    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let page = send(&app.login, get(&path, &[("cookie", &cookie.unwrap())])).await;
    assert_eq!(page.status, StatusCode::OK);
    let html = String::from_utf8(page.body).unwrap();
    assert!(html.contains("Claude &lt;b&gt;Code&lt;/b&gt;"));
    assert!(html.contains("An app calling itself"));
    assert!(html.contains("tessera can't check it"));
    assert!(html.contains("an app on the computer you're using"));
    assert!(html.contains(&format!("<code>{REDIRECT}</code>")));
    assert!(!html.contains("<b>Code</b>"));
}

#[tokio::test]
async fn consent_answers_only_from_our_own_page() {
    let app = TestApp::new().await;
    let client_id = register(&app, &[REDIRECT]).await.json()["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let challenge = challenge();
    let mut fields = authorize_fields(&client_id, &challenge);
    fields.push(("decision", "allow"));
    let cookie = cookie.unwrap();
    for origin in ["https://app.example.com", "https://evil.example", "null"] {
        let res = send(
            &app.login,
            post_form(
                "/oauth/authorize",
                &fields,
                &[("cookie", &cookie), ("origin", origin)],
            ),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{origin}");
    }
    let no_session = send(
        &app.login,
        post_form("/oauth/authorize", &fields, &[("origin", OUR_ORIGIN)]),
    )
    .await;
    assert_eq!(no_session.status, StatusCode::UNAUTHORIZED);

    fields.pop();
    fields.push(("decision", "deny"));
    let denied = send(
        &app.login,
        post_form(
            "/oauth/authorize",
            &fields,
            &[("cookie", &cookie), ("origin", OUR_ORIGIN)],
        ),
    )
    .await;
    assert_eq!(
        param(&query_of(&denied), "error").as_deref(),
        Some("access_denied")
    );
}

/// Browsers hold the redirects after a form post to the page's `form-action`, so the
/// answer to the form must be a page, whatever the client's address does next.
#[tokio::test]
async fn the_consent_form_never_leaves_tessera_by_itself() {
    let app = TestApp::new().await;
    let web = "https://claude.ai/api/mcp/auth_callback";
    let client_id = register(&app, &[web, REDIRECT]).await.json()["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let cookie = cookie.unwrap();
    let challenge = challenge();
    let state = r#"a"><script>'&amp; b"#;
    for redirect in [web, REDIRECT] {
        let mut fields = authorize_fields(&client_id, &challenge);
        fields[2].1 = redirect;
        fields[6].1 = state;
        let mut url = Url::parse("https://auth.example.com/oauth/authorize").unwrap();
        url.query_pairs_mut().extend_pairs(&fields);
        let path = format!("{}?{}", url.path(), url.query().unwrap());
        let page = send(&app.login, get(&path, &[("cookie", &cookie)])).await;
        let csp = page.header("content-security-policy").unwrap();
        assert!(csp.contains("form-action 'self';"), "{csp}");

        // The last one is a request that fails its checks when the form is posted.
        for (decision, scheme, expect) in [
            ("allow", "S256", "code"),
            ("deny", "S256", "error"),
            ("allow", "plain", "error"),
        ] {
            let mut fields = fields.clone();
            fields[4].1 = scheme;
            fields.push(("decision", decision));
            let headers = [("cookie", cookie.as_str()), ("origin", OUR_ORIGIN)];
            let res = send(&app.login, post_form("/oauth/authorize", &fields, &headers)).await;
            assert!(!String::from_utf8_lossy(&res.body).contains("<script"));
            let to = left_for(&res);
            assert!(to.as_str().starts_with(&format!("{redirect}?")), "{to}");
            let query = query_of(&res);
            assert!(param(&query, expect).is_some(), "{decision} {scheme}");
            assert_eq!(param(&query, "state").as_deref(), Some(state));
            assert_eq!(param(&query, "iss").as_deref(), Some(OUR_ORIGIN));
        }
    }
}

#[tokio::test]
async fn access_tokens_work_only_on_their_mcp_server() {
    let app = TestApp::new().await;
    let (_, tokens) = connect(&app).await;
    let access = tokens["access_token"].as_str().unwrap();
    assert_eq!(mcp(&app, access).await, StatusCode::OK);

    // Not on ordinary apps, and not as a cookie-less browser token.
    let bearer = format!("Bearer {access}");
    let on_app = send(
        &app.verify,
        get(
            "/verify",
            &[
                ("authorization", &bearer),
                ("x-forwarded-host", "app.example.com"),
            ],
        ),
    )
    .await;
    assert_eq!(on_app.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mcp_without_a_token_points_at_the_metadata() {
    let app = TestApp::new().await;
    let res = send(
        &app.verify,
        get(
            "/verify/mcp",
            &[
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "mcp.example.com"),
                ("x-forwarded-uri", "/mcp"),
            ],
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        res.header("www-authenticate"),
        Some(
            r#"Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp""#
        )
    );
}

#[tokio::test]
async fn a_made_up_code_revokes_nothing() {
    let app = TestApp::new().await;
    let (client_id, tokens) = connect(&app).await;
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let wrong = swap(
        &app,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("code", "not-a-code"),
            ("code_verifier", VERIFIER),
            ("redirect_uri", REDIRECT),
        ],
    )
    .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert_eq!(wrong.json()["error"], "invalid_grant");
    assert_eq!(
        mcp(&app, &access).await,
        StatusCode::OK,
        "a made-up code revokes nothing"
    );
}

#[tokio::test]
async fn a_code_swapped_twice_ends_the_connection() {
    let app = TestApp::new().await;
    let client_id = register(&app, &[REDIRECT]).await.json()["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let challenge = challenge();
    let mut fields = authorize_fields(&client_id, &challenge);
    fields.push(("decision", "allow"));
    let allowed = send(
        &app.login,
        post_form(
            "/oauth/authorize",
            &fields,
            &[("cookie", &cookie.unwrap()), ("origin", OUR_ORIGIN)],
        ),
    )
    .await;
    let code = param(&query_of(&allowed), "code").unwrap();
    let swap_with = |verifier: &'static str| {
        let (client_id, code) = (client_id.clone(), code.clone());
        let app = &app;
        async move {
            swap(
                app,
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", &client_id),
                    ("code", &code),
                    ("code_verifier", verifier),
                    ("redirect_uri", REDIRECT),
                ],
            )
            .await
        }
    };

    let first = swap_with(VERIFIER).await;
    assert_eq!(first.status, StatusCode::OK);
    let access = first.json()["access_token"].as_str().unwrap().to_owned();
    assert_eq!(mcp(&app, &access).await, StatusCode::OK);

    // An hour later the code turns up again (an old URL from a log, say): refused,
    // but the connection stays.
    let shift = |secs: i64| {
        sqlx::query("UPDATE oauth_grant SET created_at = created_at + ?")
            .bind(secs)
            .execute(app.db())
    };
    shift(-3600).await.unwrap();
    let late = swap_with(VERIFIER).await;
    assert_eq!(late.json()["error"], "invalid_grant");
    assert_eq!(mcp(&app, &access).await, StatusCode::OK);

    // Within minutes of the grant, a second swap means the code leaked: it ends.
    shift(3600).await.unwrap();
    let second = swap_with(VERIFIER).await;
    assert_eq!(second.json()["error"], "invalid_grant");
    assert_eq!(mcp(&app, &access).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_wrong_verifier_gets_nothing() {
    let app = TestApp::new().await;
    let client_id = register(&app, &[REDIRECT]).await.json()["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let challenge = challenge();
    let mut fields = authorize_fields(&client_id, &challenge);
    fields.push(("decision", "allow"));
    let allowed = send(
        &app.login,
        post_form(
            "/oauth/authorize",
            &fields,
            &[("cookie", &cookie.unwrap()), ("origin", OUR_ORIGIN)],
        ),
    )
    .await;
    let code = param(&query_of(&allowed), "code").unwrap();
    let res = swap(
        &app,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("code", &code),
            ("code_verifier", "x".repeat(43).as_str()),
            ("redirect_uri", REDIRECT),
        ],
    )
    .await;
    assert_eq!(res.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn refresh_rotates_and_reuse_ends_the_connection() {
    let app = TestApp::new().await;
    let (client_id, tokens) = connect(&app).await;
    let first_refresh = tokens["refresh_token"].as_str().unwrap().to_owned();
    let refresh = |token: String| {
        let client_id = client_id.clone();
        let app = &app;
        async move {
            swap(
                app,
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", &client_id),
                    ("refresh_token", &token),
                ],
            )
            .await
        }
    };

    let rotated = refresh(first_refresh.clone()).await;
    assert_eq!(rotated.status, StatusCode::OK);
    let new = rotated.json();
    let access = new["access_token"].as_str().unwrap().to_owned();
    assert_eq!(mcp(&app, &access).await, StatusCode::OK);
    assert_eq!(
        mcp(&app, tokens["access_token"].as_str().unwrap()).await,
        StatusCode::UNAUTHORIZED,
        "the old access token stops"
    );

    // Two refreshes racing within seconds: the loser is refused, nothing revoked.
    assert_eq!(
        refresh(first_refresh.clone()).await.json()["error"],
        "invalid_grant"
    );
    assert_eq!(mcp(&app, &access).await, StatusCode::OK);

    // An old refresh token turning up later means someone copied it, however many newer
    // ones there have been since.
    let next = refresh(new["refresh_token"].as_str().unwrap().to_owned()).await;
    let access = next.json()["access_token"].as_str().unwrap().to_owned();
    assert_eq!(mcp(&app, &access).await, StatusCode::OK);
    sqlx::query("UPDATE oauth_used_refresh SET used_at = used_at - 60")
        .execute(app.db())
        .await
        .unwrap();
    assert_eq!(
        refresh(first_refresh).await.json()["error"],
        "invalid_grant"
    );
    assert_eq!(mcp(&app, &access).await, StatusCode::UNAUTHORIZED);
    let revoked: Vec<String> =
        sqlx::query_scalar("SELECT event FROM audit WHERE event = 'connection_revoked'")
            .fetch_all(app.db())
            .await
            .unwrap();
    assert_eq!(revoked.len(), 1);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_used_refresh")
        .fetch_one(app.db())
        .await
        .unwrap();
    assert_eq!(left, 0, "they go with the connection");
}

#[tokio::test]
async fn a_failed_new_connection_keeps_the_old_one() {
    let app = TestApp::new().await;
    let (client_id, tokens) = connect(&app).await;
    sqlx::raw_sql(
        "CREATE TRIGGER full BEFORE INSERT ON oauth_grant BEGIN SELECT RAISE(ABORT, 'full'); END",
    )
    .execute(app.db())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oauth_code
         (code_hash, client_id, redirect_uri, code_challenge, resource, scope, expires_at)
         VALUES (?, ?, ?, ?, 'https://mcp.example.com', 'read-write', ?)",
    )
    .bind(crate::crypto::hash_token("the-code"))
    .bind(&client_id)
    .bind(REDIRECT)
    .bind(challenge())
    .bind(crate::crypto::now() + 60)
    .execute(app.db())
    .await
    .unwrap();
    let res = swap(
        &app,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("code", "the-code"),
            ("code_verifier", VERIFIER),
            ("redirect_uri", REDIRECT),
        ],
    )
    .await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
    let old = tokens["access_token"].as_str().unwrap();
    assert_eq!(mcp(&app, old).await, StatusCode::OK);
}

#[tokio::test]
async fn no_scope_means_read_and_write() {
    let app = TestApp::new().await;
    let (_, tokens) = connect(&app).await;
    assert_eq!(tokens["scope"], "read write");
    let res = mcp_reply(&app, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(res.header("x-tessera-scope"), Some("read-write"));
    assert_eq!(res.header("x-tessera-via"), Some("oauth"));
}

#[tokio::test]
async fn a_read_connection_stays_read_only() {
    let app = TestApp::new().await;
    let (client_id, tokens) = connect_with_scope(&app, Some("read offline_access")).await;
    assert_eq!(tokens["scope"], "read");
    let res = mcp_reply(&app, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.header("x-tessera-scope"), Some("read"));

    // Refreshing keeps it read-only, whatever the refresh asks for.
    let refreshed = swap(
        &app,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", &client_id),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
            ("scope", "read write"),
        ],
    )
    .await
    .json();
    assert_eq!(refreshed["scope"], "read");
    let res = mcp_reply(&app, refreshed["access_token"].as_str().unwrap()).await;
    assert_eq!(res.header("x-tessera-scope"), Some("read"));
}

#[tokio::test]
async fn the_consent_page_says_what_access_is_asked_for() {
    let app = TestApp::new().await;
    let client_id = register(&app, &[REDIRECT]).await.json()["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let cookie = cookie.unwrap();
    let challenge = challenge();
    for (scope, says) in [
        (None, "read and change"),
        (Some("read"), "read, but not change,"),
    ] {
        let mut fields = authorize_fields(&client_id, &challenge);
        fields.extend(scope.map(|s| ("scope", s)));
        let mut url = Url::parse("https://auth.example.com/oauth/authorize").unwrap();
        url.query_pairs_mut().extend_pairs(&fields);
        let path = format!("{}?{}", url.path(), url.query().unwrap());
        let page = send(&app.login, get(&path, &[("cookie", &cookie)])).await;
        let html = String::from_utf8(page.body).unwrap();
        assert!(html.contains(says), "{scope:?}");
    }
}

#[tokio::test]
async fn metadata_lists_the_scopes() {
    let app = TestApp::new().await;
    let server = send(
        &app.login,
        get("/.well-known/oauth-authorization-server", &[]),
    )
    .await;
    assert_eq!(server.json()["scopes_supported"], json!(["read", "write"]));
    let resource = send(
        &app.login,
        get(
            "/.well-known/oauth-protected-resource/mcp",
            &[("host", "mcp.example.com")],
        ),
    )
    .await;
    assert_eq!(
        resource.json()["scopes_supported"],
        json!(["read", "write"])
    );
    assert_eq!(resource.json()["resource"], "https://mcp.example.com/mcp");
}

#[tokio::test]
async fn loopback_clients_can_be_turned_off() {
    let app = TestApp::new().await;
    let client_id = register(&app, &[REDIRECT]).await.json()["client_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // The same database, now with loopback turned off.
    let mut cfg = Config::for_tests();
    cfg.oauth_loopback = false;
    let strict = TestApp::with_db(cfg, app.db().clone()).await;
    assert_eq!(
        register(&strict, &[REDIRECT]).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        register(&strict, &["https://claude.ai/api/mcp/auth_callback"])
            .await
            .status,
        StatusCode::CREATED
    );

    // A loopback client registered before is refused too, before any redirect.
    let challenge = challenge();
    let fields = authorize_fields(&client_id, &challenge);
    let mut url = Url::parse("https://auth.example.com/oauth/authorize").unwrap();
    url.query_pairs_mut().extend_pairs(&fields);
    let path = format!("{}?{}", url.path(), url.query().unwrap());
    let res = send(&strict.login, get(&path, &[])).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(res.header("location").is_none());
}

#[tokio::test]
async fn allowing_needs_a_passkey_used_just_now() {
    let app = TestApp::new().await;
    let client_id = register(&app, &[REDIRECT]).await.json()["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut key = add_passkey(&app, "laptop").await;
    let (_, cookie) = sign_in(&app, &mut key, None).await;
    let cookie = cookie.unwrap();
    // A session from yesterday, say one copied off the laptop.
    sqlx::query("UPDATE session SET created_at = created_at - 86400")
        .execute(app.db())
        .await
        .unwrap();

    let challenge = challenge();
    let mut fields = authorize_fields(&client_id, &challenge);
    let mut url = Url::parse("https://auth.example.com/oauth/authorize").unwrap();
    url.query_pairs_mut().extend_pairs(&fields);
    let path = format!("{}?{}", url.path(), url.query().unwrap());
    let page = send(&app.login, get(&path, &[("cookie", &cookie)])).await;
    assert!(page.status.is_redirection());
    let login = page.header("location").unwrap().to_owned();
    assert!(login.starts_with("https://auth.example.com/login?next="));
    assert!(login.ends_with("&again=1"));

    // The login page asks for the passkey even though the session is still valid.
    let login_path = login.trim_start_matches("https://auth.example.com");
    let shown = send(&app.login, get(login_path, &[("cookie", &cookie)])).await;
    assert_eq!(shown.status, StatusCode::OK);

    fields.push(("decision", "allow"));
    let allowed = send(
        &app.login,
        post_form(
            "/oauth/authorize",
            &fields,
            &[("cookie", &cookie), ("origin", OUR_ORIGIN)],
        ),
    )
    .await;
    assert_eq!(allowed.status, StatusCode::UNAUTHORIZED);
    let codes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM oauth_code")
        .fetch_one(app.db())
        .await
        .unwrap();
    assert_eq!(codes, 0);
}

async fn register_from(app: &TestApp, ip: &str) -> StatusCode {
    let peer = std::net::SocketAddr::new(ip.parse().unwrap(), 40000);
    let body = json!({ "redirect_uris": [REDIRECT], "client_name": "test" });
    send_from(&app.login, post_json("/oauth/register", &body, &[]), peer)
        .await
        .status
}

async fn age_clients(app: &TestApp, secs: i64) {
    sqlx::query("UPDATE oauth_client SET created_at = created_at - ?")
        .bind(secs)
        .execute(app.db())
        .await
        .unwrap();
}

#[tokio::test]
async fn one_ipv6_network_registers_a_few_dozen_clients_an_hour() {
    let app = TestApp::new().await;
    for i in 0..30 {
        let ip = format!("2001:db8:7:{i:x}::1");
        assert_eq!(register_from(&app, &ip).await, StatusCode::CREATED, "{ip}");
    }
    // A fresh /64 doesn't help: the /48 is used up.
    assert_eq!(
        register_from(&app, "2001:db8:7:ffff::1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        register_from(&app, "2001:db8:8::1").await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn abandoned_registrations_stop_counting_against_an_address() {
    let app = TestApp::new().await;
    for _ in 0..10 {
        assert_eq!(
            register_from(&app, "198.51.100.4").await,
            StatusCode::CREATED
        );
    }
    assert_eq!(
        register_from(&app, "198.51.100.4").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Ten minutes on, nobody connected with them: the block is gone, but they still can.
    age_clients(&app, 601).await;
    assert_eq!(
        register_from(&app, "198.51.100.4").await,
        StatusCode::CREATED
    );
    let clients = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM oauth_client")
            .fetch_one(app.db())
            .await
            .unwrap()
    };
    assert_eq!(clients().await, 11);
    // A day on, they're gone.
    age_clients(&app, 24 * 3600 + 1).await;
    assert_eq!(
        register_from(&app, "198.51.100.4").await,
        StatusCode::CREATED
    );
    assert_eq!(clients().await, 1);
}

#[tokio::test]
async fn a_full_table_never_pushes_out_a_brand_new_client() {
    let app = TestApp::new().await;
    for i in 0..100 {
        let ip = format!("198.51.100.{}", i / 10 + 1);
        assert_eq!(register_from(&app, &ip).await, StatusCode::CREATED, "{i}");
    }
    // Every client is minutes old, perhaps someone's half-done approval: refuse.
    assert_eq!(
        register_from(&app, "203.0.113.50").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // A few minutes later the oldest unused one makes way.
    age_clients(&app, 200).await;
    assert_eq!(
        register_from(&app, "203.0.113.50").await,
        StatusCode::CREATED
    );
}
