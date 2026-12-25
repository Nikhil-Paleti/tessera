//! `/oauth/token`: trade a code (with its PKCE verifier) or a refresh token for
//! a one-hour access token. Refresh tokens rotate on every use, and an old one
//! coming back revokes the connection: one of the two copies was stolen.

use std::net::SocketAddr;

use axum::extract::rejection::FormRejection;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use serde::Deserialize;
use serde_json::json;
use sqlx::SqlitePool;

use super::register::valid_redirect;
use super::resource_origin;
use crate::crypto::{b64url, hash_token, now, random_token};
use crate::db;
use crate::error::AppError;
use crate::web::{SharedState, client_ip};

const ACCESS_SECS: i64 = 3600;
/// A connection unused for this long has to be approved again.
const IDLE_SECS: i64 = 90 * 24 * 3600;
/// However often it is used, an approval ends a year after it was given, and the
/// agent has to ask again on the consent page.
const MAX_GRANT_SECS: i64 = 365 * 24 * 3600;
/// Two refreshes racing with the same token aren't theft: no revoking this soon after.
const RACE_SECS: i64 = 30;
/// A code turning up again this soon after its grant was made means someone raced
/// the client for it. Much later it is more likely an old URL from a log or browser
/// history, and revoking would only let whoever found it cut the connection.
const CODE_REUSE_SECS: i64 = 600;
const ACCESS_PREFIX: &str = "tsa_";
const REFRESH_PREFIX: &str = "tso_";

#[derive(Deserialize)]
pub struct TokenRequest {
    grant_type: String,
    client_id: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

/// Errors in the shape RFC 6749 asks for: `{"error": "invalid_grant"}`.
pub enum TokenError {
    Grant(&'static str),
    /// Unknown client: 401, so the client knows to register again.
    Client,
    Internal(AppError),
}

impl From<AppError> for TokenError {
    fn from(e: AppError) -> Self {
        TokenError::Internal(e)
    }
}

impl From<sqlx::Error> for TokenError {
    fn from(e: sqlx::Error) -> Self {
        TokenError::Internal(e.into())
    }
}

impl IntoResponse for TokenError {
    fn into_response(self) -> Response {
        match self {
            TokenError::Grant(error) => {
                (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response()
            }
            TokenError::Client => (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid_client" })),
            )
                .into_response(),
            TokenError::Internal(e) => e.into_response(),
        }
    }
}

pub async fn token(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    form: Result<Form<TokenRequest>, FormRejection>,
) -> Result<Response, TokenError> {
    // A missing field or wrong content type is still answered in RFC 6749 form.
    let Ok(Form(req)) = form else {
        return Err(TokenError::Grant("invalid_request"));
    };
    let known: Option<i64> = sqlx::query_scalar("SELECT 1 FROM oauth_client WHERE client_id = ?")
        .bind(&req.client_id)
        .fetch_optional(&st.db)
        .await?;
    if known.is_none() {
        return Err(TokenError::Client);
    }
    match req.grant_type.as_str() {
        "authorization_code" => from_code(&st, &req, &client_ip(&st.cfg, &headers, peer)).await,
        "refresh_token" => from_refresh(&st, &req, &client_ip(&st.cfg, &headers, peer)).await,
        _ => Err(TokenError::Grant("unsupported_grant_type")),
    }
}

async fn from_code(st: &SharedState, req: &TokenRequest, ip: &str) -> Result<Response, TokenError> {
    let (Some(code), Some(verifier)) = (&req.code, &req.code_verifier) else {
        return Err(TokenError::Grant("invalid_request"));
    };
    // Single use: the code is gone whatever happens next.
    let row: Option<(String, String, String, String, String, i64)> = sqlx::query_as(
        "DELETE FROM oauth_code WHERE code_hash = ?
         RETURNING client_id, redirect_uri, code_challenge, resource, scope, expires_at",
    )
    .bind(hash_token(code))
    .fetch_optional(&st.db)
    .await?;
    let Some((client_id, redirect_uri, challenge, resource, scope, expires_at)) = row else {
        revoke(&st.db, Reused::Code, &hash_token(code), ip).await?;
        return Err(TokenError::Grant("invalid_grant"));
    };
    let resource_ok = req
        .resource
        .as_deref()
        .is_none_or(|r| resource_origin(&st.cfg, r).as_deref() == Some(resource.as_str()));
    if now() >= expires_at
        || client_id != req.client_id
        || req.redirect_uri.as_deref() != Some(redirect_uri.as_str())
        || !pkce_matches(verifier, &challenge)
        || !resource_ok
        // The app may have been removed since the code was given out.
        || !valid_redirect(st, &redirect_uri).await?
    {
        return Err(TokenError::Grant("invalid_grant"));
    }

    let (access, refresh) = (new_token(ACCESS_PREFIX), new_token(REFRESH_PREFIX));
    let t = now();
    // A new approval replaces the client's old one for this server; idle and
    // year-old ones go too. In one step, so a failure can't leave the client with neither.
    let mut tx = st.db.begin().await?;
    sqlx::query(
        "DELETE FROM oauth_grant
         WHERE (client_id = ? AND resource = ?) OR last_used_at <= ? OR created_at <= ?",
    )
    .bind(&client_id)
    .bind(&resource)
    .bind(t - IDLE_SECS)
    .bind(t - MAX_GRANT_SECS)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO oauth_grant
         (client_id, resource, scope, access_hash, access_expires_at, refresh_hash, created_at, last_used_at, code_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&client_id)
    .bind(&resource)
    .bind(&scope)
    .bind(hash_token(&access))
    .bind(t + ACCESS_SECS)
    .bind(hash_token(&refresh))
    .bind(t)
    .bind(t)
    .bind(hash_token(code))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(issued(&access, &refresh, &scope))
}

async fn from_refresh(
    st: &SharedState,
    req: &TokenRequest,
    ip: &str,
) -> Result<Response, TokenError> {
    let db = &st.db;
    let Some(old) = &req.refresh_token else {
        return Err(TokenError::Grant("invalid_request"));
    };
    // RFC 8707: a resource sent with a refresh must be the grant's own.
    let resource = match &req.resource {
        Some(r) => Some(resource_origin(&st.cfg, r).ok_or(TokenError::Grant("invalid_target"))?),
        None => None,
    };
    let (access, refresh) = (new_token(ACCESS_PREFIX), new_token(REFRESH_PREFIX));
    let t = now();
    // Rotate in one statement: the old refresh token stops working as the new one is issued.
    let mut tx = db.begin().await?;
    let rotated: Option<(i64, String)> = sqlx::query_as(
        "UPDATE oauth_grant
         SET access_hash = ?, access_expires_at = ?, refresh_hash = ?, last_used_at = ?,
             prev_refresh_hash = refresh_hash
         WHERE refresh_hash = ? AND client_id = ? AND last_used_at > ? AND created_at > ?
           AND (? IS NULL OR resource = ?)
         RETURNING id, scope",
    )
    .bind(hash_token(&access))
    .bind(t + ACCESS_SECS)
    .bind(hash_token(&refresh))
    .bind(t)
    .bind(hash_token(old))
    .bind(&req.client_id)
    .bind(t - IDLE_SECS)
    .bind(t - MAX_GRANT_SECS)
    .bind(&resource)
    .bind(&resource)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((grant, scope)) = rotated else {
        tx.rollback().await?;
        revoke(db, Reused::RefreshToken, &hash_token(old), ip).await?;
        return Err(TokenError::Grant("invalid_grant"));
    };
    sqlx::query(
        "INSERT INTO oauth_used_refresh (refresh_hash, grant_id, used_at) VALUES (?, ?, ?)",
    )
    .bind(hash_token(old))
    .bind(grant)
    .bind(t)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    // A refresh keeps the connection's scope; asking for more needs a new approval.
    Ok(issued(&access, &refresh, &scope))
}

/// Remove expired codes and approvals that ran out (idle 90 days, or a year old).
pub async fn sweep(db: &SqlitePool) -> Result<u64, sqlx::Error> {
    let t = now();
    let codes = sqlx::query("DELETE FROM oauth_code WHERE expires_at <= ?")
        .bind(t)
        .execute(db)
        .await?;
    let grants = sqlx::query("DELETE FROM oauth_grant WHERE last_used_at <= ? OR created_at <= ?")
        .bind(t - IDLE_SECS)
        .bind(t - MAX_GRANT_SECS)
        .execute(db)
        .await?;
    Ok(codes.rows_affected() + grants.rows_affected())
}

/// A secret meant for one use came back.
#[derive(Clone, Copy)]
enum Reused {
    /// A refresh token that has already been rotated.
    RefreshToken,
    /// An authorization code that has already been exchanged.
    Code,
}

/// Someone else holds a copy of a one-use secret, so the grant it led to is deleted
/// and logged. Refresh reuse within [`RACE_SECS`] of the rotation is two racing
/// refreshes, not theft, and is only refused; a code reused more than
/// [`CODE_REUSE_SECS`] after its grant is also only refused.
async fn revoke(db: &SqlitePool, reused: Reused, hash: &str, ip: &str) -> Result<(), TokenError> {
    let (query, used_before, why) = match reused {
        Reused::RefreshToken => (
            "DELETE FROM oauth_grant
             WHERE id = (SELECT grant_id FROM oauth_used_refresh WHERE refresh_hash = ? AND used_at <= ?)
             RETURNING (SELECT name FROM oauth_client c WHERE c.client_id = oauth_grant.client_id), resource",
            now() - RACE_SECS,
            "an old refresh token was used again",
        ),
        Reused::Code => (
            "DELETE FROM oauth_grant WHERE code_hash = ? AND created_at >= ?
             RETURNING (SELECT name FROM oauth_client c WHERE c.client_id = oauth_grant.client_id), resource",
            now() - CODE_REUSE_SECS,
            "a login code was used twice",
        ),
    };
    let revoked: Option<(String, String)> = sqlx::query_as(query)
        .bind(hash)
        .bind(used_before)
        .fetch_optional(db)
        .await?;
    if let Some((client, resource)) = revoked {
        let detail = format!("{client} for {resource}: {why}");
        tracing::warn!("revoked connection: {detail}");
        db::audit(db, "connection_revoked", Some(&detail), Some(ip)).await;
    }
    Ok(())
}

fn issued(access: &str, refresh: &str, scope: &str) -> Response {
    Json(json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": ACCESS_SECS,
        "refresh_token": refresh,
        "scope": super::oauth_scope(scope),
    }))
    .into_response()
}

fn new_token(prefix: &str) -> String {
    format!("{prefix}{}", random_token())
}

/// PKCE S256: the challenge is base64url(SHA-256(verifier)).
fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    use sha2::{Digest, Sha256};
    let well_formed = (43..=128).contains(&verifier.len())
        && verifier
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c));
    well_formed && b64url(&Sha256::digest(verifier.as_bytes())) == challenge
}

/// The grant's client name, if `secret` is a live access token for `resource`.
pub async fn check_access(
    db: &SqlitePool,
    secret: &str,
    resource: &str,
) -> Result<Option<Access>, AppError> {
    if !secret.starts_with(ACCESS_PREFIX) {
        return Ok(None);
    }
    let access = sqlx::query_as(
        "SELECT c.name AS client, g.scope FROM oauth_grant g JOIN oauth_client c ON c.client_id = g.client_id
         WHERE g.access_hash = ? AND g.resource = ? AND g.access_expires_at > ?",
    )
    .bind(hash_token(secret))
    .bind(resource)
    .bind(now())
    .fetch_optional(db)
    .await?;
    Ok(access)
}

/// What an OAuth access token gives: the connected app's name and `read` or
/// `read-write`.
#[derive(sqlx::FromRow)]
pub struct Access {
    pub client: String,
    pub scope: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_rfc7636_example() {
        // Appendix B of RFC 7636.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert!(pkce_matches(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_matches(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cX"
        ));
        assert!(!pkce_matches(
            "short",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
    }
}
