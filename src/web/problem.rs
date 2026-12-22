//! A page in place of a JSON error, for a person whose browser navigated here: a bad
//! link from an app, a sign-in that is too old, too many tries. Programs, and
//! tessera's own scripts, still get the JSON.

use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};

use super::{escape_html, render, wants_html};

/// Where [`super::verify`] sends a browser whose hand-off link no longer works. That
/// link is on the app's own name, which doesn't serve tessera's styles.
pub const EXPIRED_LINK: &str = "/link-expired";

/// What went wrong, left on an error response for [`explain`].
#[derive(Clone, Copy)]
pub struct Reason(pub &'static str);

/// Swap an error's JSON for the page, if a browser asked for a page.
pub async fn explain(req: Request, next: Next) -> Response {
    let person = wants_html(req.headers());
    let mut res = next.run(req).await;
    let Some(Reason(reason)) = res.extensions().get::<Reason>().copied() else {
        return res;
    };
    if !person {
        return res;
    }
    let status = res.status();
    let refused = format!("tessera refused its request: {reason}. Start again from the app.");
    let (title, text) = match status {
        StatusCode::BAD_REQUEST => ("This app can't connect", refused.as_str()),
        StatusCode::UNAUTHORIZED => (
            "Your sign-in is too old",
            "Allowing an app needs a passkey used in the last 10 minutes. Start again from the app.",
        ),
        StatusCode::FORBIDDEN => (
            "That didn't work",
            "The request didn't come from tessera's own page, so nothing changed.",
        ),
        StatusCode::TOO_MANY_REQUESTS => ("Too many tries", "Wait a minute, then try again."),
        _ => (
            "Something went wrong",
            "tessera hit an error. Its log on the server says more.",
        ),
    };
    // Keep the headers, such as Retry-After, except those about the old body.
    let mut page = (status, page(title, text)).into_response();
    res.headers_mut().remove(header::CONTENT_TYPE);
    res.headers_mut().remove(header::CONTENT_LENGTH);
    page.headers_mut().extend(std::mem::take(res.headers_mut()));
    page
}

pub async fn expired_link() -> Response {
    let text = "It expired or was already used. Open the app again to get a new one.";
    (StatusCode::GONE, page("This link has run out", text)).into_response()
}

fn page(title: &str, text: &str) -> Html<String> {
    Html(render(
        include_str!("../../static/error.html"),
        &[
            ("title", &escape_html(title)),
            ("message", &escape_html(text)),
        ],
    ))
}
