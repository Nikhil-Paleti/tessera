//! What a person sees when a link or request is refused: a page in a browser, the same
//! JSON as ever everywhere else.

use axum::http::StatusCode;

use crate::testing::{Reply, TestApp, get, post_form, send};

const BROWSER: (&str, &str) = ("accept", "text/html,application/xhtml+xml,*/*;q=0.8");
const BAD_LINK: &str = "/oauth/authorize?client_id=nobody";

fn page(reply: &Reply) -> String {
    assert_eq!(
        reply.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    // The page gets the same protection as every other one.
    let csp = reply.header("content-security-policy").unwrap();
    assert!(csp.starts_with("default-src 'self'"), "{csp}");
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    let html = String::from_utf8(reply.body.to_vec()).unwrap();
    assert!(!html.contains("{{"), "{html}");
    html
}

#[tokio::test]
async fn a_bad_app_link_shows_a_page_in_a_browser_only() {
    let app = TestApp::new().await;
    let person = send(&app.login, get(BAD_LINK, &[BROWSER])).await;
    assert_eq!(person.status, StatusCode::BAD_REQUEST);
    let html = page(&person);
    assert!(html.contains("This app can&#39;t connect"));
    assert!(html.contains("missing or invalid OAuth parameters"));

    let program = send(&app.login, get(BAD_LINK, &[("accept", "*/*")])).await;
    assert_eq!(program.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        program.json()["error"],
        "missing or invalid OAuth parameters"
    );
}

#[tokio::test]
async fn a_form_from_another_site_shows_a_page() {
    let app = TestApp::new().await;
    let evil = ("origin", "https://evil.example");
    let reply = send(&app.login, post_form("/logout", &[], &[BROWSER, evil])).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert!(page(&reply).contains("nothing changed"));
}

#[tokio::test]
async fn too_many_tries_shows_a_page_that_says_to_wait() {
    let app = TestApp::new().await;
    for _ in 0..crate::ratelimit::PER_MINUTE {
        let reply = send(&app.login, get(BAD_LINK, &[])).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }
    let person = send(&app.login, get(BAD_LINK, &[BROWSER])).await;
    assert_eq!(person.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(person.header("retry-after"), Some("60"));
    assert!(page(&person).contains("Wait a minute"));

    let program = send(&app.login, get(BAD_LINK, &[])).await;
    assert_eq!(program.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(program.header("retry-after"), Some("60"));
    assert!(program.body.starts_with(b"too many requests"));
}

/// An app's name doesn't serve tessera's styles, so an old link there goes to a page on
/// the login site.
#[tokio::test]
async fn an_old_app_link_leads_to_a_page_on_the_login_site() {
    let app = TestApp::new().await;
    let callback = |accept: &'static str| {
        [
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-uri", "/.tessera/callback?code=old"),
            ("x-forwarded-method", "GET"),
            ("accept", accept),
        ]
    };
    let person = send(&app.verify, get("/verify", &callback(BROWSER.1))).await;
    assert_eq!(person.status, StatusCode::SEE_OTHER);
    assert_eq!(
        person.header("location"),
        Some("https://auth.example.com/link-expired")
    );
    assert!(person.cookie("__Host-tessera_app").is_none());
    let program = send(&app.verify, get("/verify", &callback("*/*"))).await;
    assert_eq!(program.status, StatusCode::FORBIDDEN);

    let shown = send(&app.login, get("/link-expired", &[BROWSER])).await;
    assert_eq!(shown.status, StatusCode::GONE);
    assert!(page(&shown).contains("Open the app again"));
}
