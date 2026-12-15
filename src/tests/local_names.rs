//! `--dev` on `.localhost` names: the passkey ceremonies and cookies with the
//! defaults a one-machine install starts with.

use axum::http::{StatusCode, header};
use serde_json::json;

use crate::config::Config;
use crate::testing::{Reply, SoftPasskey, TestApp, add_passkey, send};

const LOGIN: &str = "http://tessera.localhost:7000";
const ADMIN: &str = "http://admin.tessera.localhost:7002";

fn local() -> Config {
    let mut cfg = Config::for_tests_at(LOGIN);
    cfg.dev = true;
    cfg.rp_id = "tessera.localhost".into();
    cfg.admin_origin = ADMIN.parse().unwrap();
    cfg.admin_login = None;
    cfg.admin_proxy_key = None;
    cfg.apps = vec!["http://slate.tessera.localhost:7443".parse().unwrap()];
    cfg.mcp_resources.clear();
    cfg.check().unwrap();
    cfg
}

/// A JSON POST from a page on `origin`, straight to tessera on this machine.
fn post(
    origin: &str,
    uri: &str,
    body: &serde_json::Value,
) -> axum::http::Request<axum::body::Body> {
    let host = origin.trim_start_matches("http://");
    axum::http::Request::post(uri)
        .header(header::HOST, host)
        .header(header::ORIGIN, origin)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap()
}

async fn ceremony(router: &axum::Router, origin: &str, path: &str, key: &mut SoftPasskey) -> Reply {
    let start = send(router, post(origin, &format!("{path}/start"), &json!({}))).await;
    assert_eq!(start.status, StatusCode::OK, "{path}/start");
    let start = start.json();
    let credential = key.get(&start["options"], origin);
    send(
        router,
        post(
            origin,
            &format!("{path}/finish"),
            &json!({ "id": start["id"], "credential": credential }),
        ),
    )
    .await
}

#[tokio::test]
async fn passkeys_work_on_localhost_names() {
    let app = TestApp::with(local()).await;
    let mut key = add_passkey(&app, "laptop").await;

    let login = ceremony(&app.login, LOGIN, "/login", &mut key).await;
    assert_eq!(login.status, StatusCode::OK);
    // Plain http: no Secure flag and no __Host- prefix, which browsers refuse there.
    let set = login.header("set-cookie").unwrap().to_owned();
    assert!(set.starts_with("tessera_session="), "{set}");
    assert!(!set.contains("Secure"), "{set}");
    assert!(!set.to_ascii_lowercase().contains("domain="), "{set}");

    let admin = ceremony(&app.admin, ADMIN, "/api/signin", &mut key).await;
    assert_eq!(admin.status, StatusCode::OK);
    assert!(admin.cookie("tessera_admin").is_some());
}

#[tokio::test]
async fn passkeys_made_for_plain_localhost_stop_working() {
    let app = TestApp::with(local()).await;
    // A passkey from before this change, made for rp id `localhost`.
    let old_origin = "http://localhost:7000";
    let old_rp = webauthn_rs::WebauthnBuilder::new("localhost", &old_origin.parse().unwrap())
        .unwrap()
        .build()
        .unwrap();
    let mut old = SoftPasskey::new("localhost");
    let handle = crate::db::user_handle(app.db()).await.unwrap();
    let passkey = old.register(&old_rp, old_origin, handle);
    crate::db::insert_passkey(app.db(), "old laptop", &passkey)
        .await
        .unwrap();
    let reply = ceremony(&app.login, LOGIN, "/login", &mut old).await;
    assert_ne!(reply.status, StatusCode::OK);
}
