//! The logo: the tab icon and mark, and the icon for an iPhone's home screen.

use axum::http::StatusCode;

use crate::testing::{OWNER_IP, TestApp, admin_request, get, send};

#[tokio::test]
async fn both_sites_serve_the_logos_their_pages_link() {
    let app = TestApp::new().await;
    for (path, kind) in [
        ("/static/logo.svg", "image/svg+xml"),
        ("/static/apple-touch-icon.png", "image/png"),
    ] {
        let login = send(&app.login, get(path, &[])).await;
        let admin = send(&app.admin, admin_request("GET", path, None, OWNER_IP, &[])).await;
        for reply in [login, admin] {
            assert_eq!(reply.status, StatusCode::OK, "{path}");
            assert_eq!(reply.header("content-type"), Some(kind));
        }
        for page in [
            include_str!("../../static/admin.html"),
            include_str!("../../static/consent.html"),
            include_str!("../../static/enroll.html"),
            include_str!("../../static/error.html"),
            include_str!("../../static/home.html"),
            include_str!("../../static/leave.html"),
            include_str!("../../static/login.html"),
            include_str!("../../static/logout.html"),
        ] {
            assert!(page.contains(&format!("href=\"{path}\"")), "{path}");
        }
    }
}
