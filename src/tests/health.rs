//! `/healthz`, which says that a listener is up.

use axum::http::StatusCode;
use serde_json::json;

use crate::testing::{TestApp, get, send};

#[tokio::test]
async fn healthz_answers_json() {
    let app = TestApp::new().await;
    for router in [&app.login, &app.verify] {
        let reply = send(router, get("/healthz", &[])).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.header("content-type"), Some("application/json"));
        assert_eq!(reply.json(), json!({ "ok": true }));
    }
}
