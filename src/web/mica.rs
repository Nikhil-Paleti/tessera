//! mica, the design system tessera's pages use: a pinned copy of its tokens and
//! fonts, served from the binary so the pages load nothing from outside. Where it came
//! from, and how to update it, is in `static/mica/README.md`.

use axum::Router;
use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use super::SharedState;

/// Every file served under `/static/mica/`, with its SHA-256 as it came from mica.
const FILES: &[(&str, &str, &[u8], &str)] = &[
    (
        "tokens.css",
        "text/css; charset=utf-8",
        include_bytes!("../../static/mica/tokens.css"),
        "0d29cffeb554c32c68602a512fe5c5f2a8debee01fe59dc6e34975ff7d30dc18",
    ),
    (
        "fonts.css",
        "text/css; charset=utf-8",
        include_bytes!("../../static/mica/fonts.css"),
        "a470a7918bdf98b324046e045e06ac591c8e637c595eddf3ee68eefdf6a1a5d9",
    ),
    (
        "fonts/geist-latin-wght-normal.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/geist-latin-wght-normal.woff2"),
        "19f9c92546aa300c312235e3125af1b81394d8db9a4bc4a425cd5b641d2d54e1",
    ),
    (
        "fonts/geist-latin-ext-wght-normal.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/geist-latin-ext-wght-normal.woff2"),
        "824f485b5d26e2f2da3c2b236132ece1bc8e4e43373452950bb0e40548b4313f",
    ),
    (
        "fonts/geist-latin-wght-italic.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/geist-latin-wght-italic.woff2"),
        "9b10496762af92659f3b05d2b084b0c8f962c3ecdf637aa764e3b7fd17f5acaf",
    ),
    (
        "fonts/geist-latin-ext-wght-italic.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/geist-latin-ext-wght-italic.woff2"),
        "56dc9ac98e3fc45e7ee487d03ee205b35858c672f2e15053eabbb119c0bc1e74",
    ),
    (
        "fonts/geist-mono-latin-wght-normal.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/geist-mono-latin-wght-normal.woff2"),
        "684ad5b531f81d43c1e8c7038262d5db7cdc1f68006e04d6c7769efa8d33c8cc",
    ),
    (
        "fonts/geist-mono-latin-ext-wght-normal.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/geist-mono-latin-ext-wght-normal.woff2"),
        "1a189eb997c3e2ece68373e387afaec9e8617424186c4b1ab3cff7c54ba6223b",
    ),
];

pub fn routes() -> Router<SharedState> {
    Router::new().route("/static/mica/{*file}", get(file))
}

async fn file(Path(name): Path<String>) -> Response {
    match FILES.iter().find(|(path, ..)| *path == name) {
        Some((_, kind, body, _)) => ([(header::CONTENT_TYPE, *kind)], *body).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::FILES;

    /// The copy is mica's own, byte for byte: an edit here would quietly fork it.
    #[test]
    fn the_mica_files_are_the_pinned_ones() {
        for (path, _, body, sha) in FILES {
            let got: String = Sha256::digest(body)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(&got, sha, "static/mica/{path} differs from mica 0.15.1");
        }
    }

    /// fonts.css names only fonts that are served.
    #[test]
    fn every_font_fonts_css_names_is_served() {
        let css = std::str::from_utf8(FILES[1].2).unwrap();
        for part in css.split("url(\"./").skip(1) {
            let path = part.split('"').next().unwrap();
            assert!(
                FILES.iter().any(|(p, ..)| *p == path),
                "fonts.css names {path}, which isn't served"
            );
        }
    }

    #[tokio::test]
    async fn both_sites_serve_the_files_and_nothing_else() {
        use crate::testing::{TestApp, admin_request, get, send};
        let app = TestApp::new().await;
        let css = send(&app.login, get("/static/mica/tokens.css", &[])).await;
        assert_eq!(css.status, axum::http::StatusCode::OK);
        assert_eq!(css.header("content-type"), Some("text/css; charset=utf-8"));
        let font = send(
            &app.admin,
            admin_request(
                "GET",
                "/static/mica/fonts/geist-latin-wght-normal.woff2",
                None,
                crate::testing::OWNER_IP,
                &[],
            ),
        )
        .await;
        assert_eq!(font.header("content-type"), Some("font/woff2"));
        for path in [
            "/static/mica/README.md",
            "/static/mica/../Cargo.toml",
            "/static/mica/LICENSE",
        ] {
            let res = send(&app.login, get(path, &[])).await;
            assert_ne!(res.status, axum::http::StatusCode::OK, "{path}");
        }
    }
}
