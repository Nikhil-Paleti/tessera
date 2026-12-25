//! `/oauth/authorize`: the user signs in with their passkey (if needed), sees who
//! is asking, and allows or denies. Allowing sends a one-minute, single-use code
//! back to the client.

use std::fmt::Write as _;
use std::net::SocketAddr;

use axum::Form;
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use webauthn_rs::prelude::Url;

use super::register::{is_loopback, redirect_matches, valid_redirect};
use super::{default_resource, granted_scope, issuer, resource_origin};
use crate::config::Config;
use crate::crypto::{hash_token, now, random_token};
use crate::db;
use crate::error::AppError;
use crate::session;
use crate::web::{SharedState, client_ip, escape_html, render, same_origin};

const CODE_SECS: i64 = 60;
/// Allowing a connection gives a client up to a year of access, so it needs a passkey
/// used this recently, not just a session cookie that may be weeks old (or stolen).
pub const CONSENT_FRESH_SECS: i64 = 10 * 60;

#[derive(Deserialize)]
pub struct Params {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    /// RFC 8707. Optional: without it, the only MCP server is meant.
    resource: Option<String>,
    state: Option<String>,
    scope: Option<String>,
}

#[derive(Deserialize)]
pub struct Decision {
    #[serde(flatten)]
    params: Params,
    decision: String,
}

/// A request that passed every check.
struct Checked {
    client_name: String,
    redirect: Url,
    resource: String,
}

pub async fn page(
    State(st): State<SharedState>,
    params: Result<Query<Params>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let Ok(Query(params)) = params else {
        return Err(AppError::BadRequest("missing or invalid OAuth parameters"));
    };
    let checked = match check(&st, &params).await? {
        Ok(c) => c,
        Err(back) => return Ok(Redirect::to(back.as_str()).into_response()),
    };
    let session = session::current(&st.db, &st.cfg, &headers).await?;
    if !session.is_some_and(|s| s.signed_in_within(CONSENT_FRESH_SECS)) {
        let mut back = st.cfg.origin.join("oauth/authorize").expect("valid origin");
        back.query_pairs_mut().extend_pairs(form_fields(&params));
        let next = format!("{}?{}", back.path(), back.query().unwrap_or(""));
        let mut login = st.cfg.origin.join("login").expect("valid origin");
        login.query_pairs_mut().append_pair("next", &next);
        login.query_pairs_mut().append_pair("again", "1");
        return Ok(Redirect::to(login.as_str()).into_response());
    }

    let mut hidden = String::new();
    for (name, value) in form_fields(&params) {
        let _ = write!(
            hidden,
            r#"<input type="hidden" name="{name}" value="{}">"#,
            escape_html(value)
        );
    }
    let page = render(
        include_str!("../../static/consent.html"),
        &[
            ("client", &escape_html(&checked.client_name)),
            ("resource", &escape_html(&checked.resource)),
            ("redirect", &escape_html(checked.redirect.as_str())),
            (
                "where",
                if is_loopback(&checked.redirect) {
                    "an app on the computer you're using"
                } else {
                    "this address"
                },
            ),
            (
                "access",
                match granted_scope(params.scope.as_deref()) {
                    "read" => "read, but not change,",
                    _ => "read and change",
                },
            ),
            ("fields", &hidden),
        ],
    );
    // With `no-referrer`, browsers send `Origin: null` on the form post; `same-origin`
    // keeps the real Origin for our own check and still sends nothing to the client.
    let headers = [(header::REFERRER_POLICY, "same-origin")];
    Ok((headers, Html(page)).into_response())
}

pub async fn decide(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    form: Result<Form<Decision>, FormRejection>,
) -> Result<Response, AppError> {
    let Ok(Form(form)) = form else {
        return Err(AppError::BadRequest("missing or invalid OAuth parameters"));
    };
    if !same_origin(&st.cfg.origin, &headers) {
        return Err(AppError::Forbidden("cross-site request"));
    }
    match session::current(&st.db, &st.cfg, &headers).await? {
        None => return Err(AppError::Unauthorized("sign in first")),
        Some(s) if !s.signed_in_within(CONSENT_FRESH_SECS) => {
            return Err(AppError::Unauthorized(
                "sign in again with your passkey, then allow",
            ));
        }
        Some(_) => {}
    }
    let checked = match check(&st, &form.params).await? {
        Ok(c) => c,
        Err(back) => return Ok(leave_for(&back)),
    };
    if form.decision != "allow" {
        return Ok(leave_for(&back_to_client(
            &st.cfg,
            checked.redirect,
            &form.params,
            &[("error", "access_denied")],
        )));
    }

    let t = now();
    sqlx::query("DELETE FROM oauth_code WHERE expires_at <= ?")
        .bind(t)
        .execute(&st.db)
        .await?;
    let code = random_token();
    let scope = granted_scope(form.params.scope.as_deref());
    sqlx::query(
        "INSERT INTO oauth_code (code_hash, client_id, redirect_uri, code_challenge, resource, scope, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(hash_token(&code))
    .bind(&form.params.client_id)
    .bind(&form.params.redirect_uri)
    .bind(&form.params.code_challenge)
    .bind(&checked.resource)
    .bind(scope)
    .bind(t + CODE_SECS)
    .execute(&st.db)
    .await?;
    let detail = format!("{} for {}, {scope}", checked.client_name, checked.resource);
    db::audit(
        &st.db,
        "connection_allowed",
        Some(&detail),
        Some(&client_ip(&st.cfg, &headers, peer)),
    )
    .await;
    Ok(leave_for(&back_to_client(
        &st.cfg,
        checked.redirect,
        &form.params,
        &[("code", &code)],
    )))
}

/// Validate a request. A bad client or redirect URI is shown as an error page
/// (never redirect to an unchecked URI); other problems go back to the client, at the
/// address in the inner `Err`.
async fn check(st: &SharedState, p: &Params) -> Result<Result<Checked, Url>, AppError> {
    let client: Option<(String, String)> =
        sqlx::query_as("SELECT name, redirect_uris FROM oauth_client WHERE client_id = ?")
            .bind(&p.client_id)
            .fetch_optional(&st.db)
            .await?;
    let Some((client_name, uris)) = client else {
        return Err(AppError::BadRequest("unknown client"));
    };
    let uris: Vec<String> = serde_json::from_str(&uris)?;
    let redirect = match Url::parse(&p.redirect_uri) {
        // Checked again here: the allowed list may have changed since registration.
        Ok(url)
            if uris.iter().any(|u| redirect_matches(u, &p.redirect_uri))
                && valid_redirect(&st.cfg, &p.redirect_uri) =>
        {
            url
        }
        _ => {
            return Err(AppError::BadRequest(
                "redirect_uri is not registered for this client",
            ));
        }
    };

    if p.response_type != "code" {
        return Ok(Err(back_to_client(
            &st.cfg,
            redirect,
            p,
            &[("error", "unsupported_response_type")],
        )));
    }
    // S256 of a verifier is 43 base64url characters.
    let pkce_ok = p.code_challenge_method == "S256"
        && p.code_challenge.len() == 43
        && p.code_challenge
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !pkce_ok {
        return Ok(Err(back_to_client(
            &st.cfg,
            redirect,
            p,
            &[("error", "invalid_request")],
        )));
    }
    let resource = match &p.resource {
        Some(r) => resource_origin(&st.cfg, r),
        None => default_resource(&st.cfg),
    };
    let Some(resource) = resource else {
        return Ok(Err(back_to_client(
            &st.cfg,
            redirect,
            p,
            &[("error", "invalid_target")],
        )));
    };
    Ok(Ok(Checked {
        client_name,
        redirect,
        resource,
    }))
}

/// The client's address with `pairs`, its `state`, and `iss` (RFC 9207, on errors
/// too, so a client talking to several servers knows which one answered).
fn back_to_client(cfg: &Config, mut redirect: Url, p: &Params, pairs: &[(&str, &str)]) -> Url {
    {
        let mut query = redirect.query_pairs_mut();
        query.extend_pairs(pairs);
        query.append_pair("iss", &issuer(cfg));
        if let Some(state) = &p.state {
            query.append_pair("state", state);
        }
    }
    redirect
}

/// Answer the consent form with a page that moves on to `url`, not with a redirect.
/// Browsers hold every redirect that follows a form post to the page's `form-action`,
/// also the client's own later ones, which tessera can't know: a client that sends the
/// browser on to a second origin would leave Allow doing nothing. A page's refresh
/// isn't part of the form post. `url` may hold a code: like every page, this one is
/// never stored, framed or named in a `Referer`.
fn leave_for(url: &Url) -> Response {
    Html(render(
        include_str!("../../static/leave.html"),
        &[("url", &escape_html(url.as_str()))],
    ))
    .into_response()
}

fn form_fields(p: &Params) -> Vec<(&'static str, &str)> {
    let mut fields = vec![
        ("response_type", p.response_type.as_str()),
        ("client_id", &p.client_id),
        ("redirect_uri", &p.redirect_uri),
        ("code_challenge", &p.code_challenge),
        ("code_challenge_method", &p.code_challenge_method),
    ];
    fields.extend(p.resource.as_deref().map(|s| ("resource", s)));
    fields.extend(p.state.as_deref().map(|s| ("state", s)));
    fields.extend(p.scope.as_deref().map(|s| ("scope", s)));
    fields
}
