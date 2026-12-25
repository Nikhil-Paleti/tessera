//! mica, the design system tessera's pages use: a pinned copy of its tokens and
//! fonts, served from the binary so the pages load nothing from outside. Where it came
//! from, and how to update it, is in `static/mica/README.md`.

use axum::Router;
use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use super::SharedState;

/// Where the files are served. mica's version is part of the address, so a browser can
/// keep them for good and still get the new ones after an update.
const ROUTE: &str = "/static/mica/0.23.12/{*file}";

/// Every file served under `/static/mica/<version>/`, with its SHA-256 as it came from
/// mica.
const FILES: &[(&str, &str, &[u8], &str)] = &[
    (
        "tokens.css",
        "text/css; charset=utf-8",
        include_bytes!("../../static/mica/tokens.css"),
        "93a8f3f9caaf954a1555fd193e1e22824da9cf253a6725f450b10d44979cd0be",
    ),
    (
        "fonts.css",
        "text/css; charset=utf-8",
        include_bytes!("../../static/mica/fonts.css"),
        "716e6520600237611911d75e7416149d6b1c7c6d1076913845e31d56ff174a32",
    ),
    (
        "fonts/google-sans-flex-latin.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/google-sans-flex-latin.woff2"),
        "3d43de7e50fb9a7ee2b7c9a51fa17e8383680b3d920ca9b972348caac620fc40",
    ),
    (
        "fonts/google-sans-flex-latin-ext.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/google-sans-flex-latin-ext.woff2"),
        "ac944d1a578c549cedf21e08491c440a4b9f7ef7623798b198f57f7c9f0482f0",
    ),
    (
        "fonts/roboto-flex-latin.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/roboto-flex-latin.woff2"),
        "551c7026d4bd880a2fca1cad6792fee79e2063d968e7b89f212959f79f8e5a0a",
    ),
    (
        "fonts/roboto-flex-latin-ext.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/roboto-flex-latin-ext.woff2"),
        "c37aa9b130207edef3b7825383f4c85158b2e1e3112cf9773f1f73bc2cfb8d31",
    ),
    (
        "fonts/google-sans-code-latin.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/google-sans-code-latin.woff2"),
        "b62f5682b3abeea32c4722747b3870eeafc97d619fde13181b1a84a5d438ee2f",
    ),
    (
        "fonts/google-sans-code-latin-ext.woff2",
        "font/woff2",
        include_bytes!("../../static/mica/fonts/google-sans-code-latin-ext.woff2"),
        "6518a3dcbe20457dc2802665f923dc86a5d1aa808fbd0541965976e0c063ad8d",
    ),
];

pub fn routes() -> Router<SharedState> {
    Router::new().route(ROUTE, get(file))
}

async fn file(Path(name): Path<String>) -> Response {
    match FILES.iter().find(|(path, ..)| *path == name) {
        Some((_, kind, body, _)) => (
            [
                (header::CONTENT_TYPE, *kind),
                (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            *body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::{FILES, ROUTE};

    /// The copy is mica's own, byte for byte: an edit here would quietly fork it.
    #[test]
    fn the_mica_files_are_the_pinned_ones() {
        for (path, _, body, sha) in FILES {
            let got: String = Sha256::digest(body)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(&got, sha, "static/mica/{path} differs from mica 0.23.12");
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

    /// Every page links mica's files at the address they are served from.
    #[test]
    fn pages_link_only_served_files() {
        let base = ROUTE.trim_end_matches("{*file}");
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
            let links: Vec<&str> = page
                .split('"')
                .filter(|part| part.starts_with("/static/mica/"))
                .collect();
            assert!(!links.is_empty());
            for link in links {
                let name = link.strip_prefix(base).unwrap_or_default();
                assert!(FILES.iter().any(|(p, ..)| *p == name), "{link}");
            }
        }
    }

    /// A renamed or removed token would silently drop the style that uses it.
    #[test]
    fn our_styles_use_only_tokens_mica_has() {
        let tokens = std::str::from_utf8(FILES[0].2).unwrap();
        for css in [
            include_str!("../../static/tessera.css"),
            include_str!("../../static/admin.css"),
        ] {
            for part in css.split("var(--mica-").skip(1) {
                let name = part.split([')', ',']).next().unwrap();
                assert!(tokens.contains(&format!("--mica-{name}:")), "{name}");
            }
        }
    }

    #[tokio::test]
    async fn both_sites_serve_the_files_and_nothing_else() {
        use crate::testing::{TestApp, admin_request, get, send};
        let app = TestApp::new().await;
        let css = send(&app.login, get("/static/mica/0.23.12/tokens.css", &[])).await;
        assert_eq!(css.status, axum::http::StatusCode::OK);
        assert_eq!(css.header("content-type"), Some("text/css; charset=utf-8"));
        let font = send(
            &app.admin,
            admin_request(
                "GET",
                "/static/mica/0.23.12/fonts/roboto-flex-latin.woff2",
                None,
                crate::testing::OWNER_IP,
                &[],
            ),
        )
        .await;
        assert_eq!(font.header("content-type"), Some("font/woff2"));
        // Kept by the browser, unlike the pages themselves.
        let kept = Some("public, max-age=31536000, immutable");
        assert_eq!(css.header("cache-control"), kept);
        assert_eq!(font.header("cache-control"), kept);
        let page = send(&app.login, get("/login", &[])).await;
        assert_eq!(page.header("cache-control"), Some("no-store"));
        for path in [
            "/static/mica/tokens.css",
            "/static/mica/0.23.12/README.md",
            "/static/mica/0.23.12/../Cargo.toml",
            "/static/mica/0.23.12/LICENSE",
        ] {
            let res = send(&app.login, get(path, &[])).await;
            assert_ne!(res.status, axum::http::StatusCode::OK, "{path}");
        }
    }
}
