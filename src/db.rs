use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};
use webauthn_rs::prelude::Passkey;

use crate::crypto::{b64url, now};
use crate::error::AppError;

pub async fn open(path: &Path) -> anyhow::Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str("sqlite:")?
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

pub struct StoredPasskey {
    pub id: i64,
    pub name: String,
    pub passkey: Passkey,
}

pub async fn list_passkeys(db: &SqlitePool) -> Result<Vec<StoredPasskey>, AppError> {
    let rows: Vec<(i64, String, String)> =
        sqlx::query_as("SELECT id, name, credential FROM passkey ORDER BY id")
            .fetch_all(db)
            .await?;
    rows.into_iter()
        .map(|(id, name, json)| {
            Ok(StoredPasskey {
                id,
                name,
                passkey: serde_json::from_str(&json)?,
            })
        })
        .collect()
}

pub async fn insert_passkey(
    db: &SqlitePool,
    name: &str,
    passkey: &Passkey,
) -> Result<i64, AppError> {
    let id = sqlx::query(
        "INSERT INTO passkey (cred_id, name, credential, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(b64url(passkey.cred_id()))
    .bind(name)
    .bind(serde_json::to_string(passkey)?)
    .bind(now())
    .execute(db)
    .await?
    .last_insert_rowid();
    Ok(id)
}

/// Record a successful login: bump `last_used_at`, and save the credential if its counter changed.
pub async fn record_passkey_use(
    db: &SqlitePool,
    id: i64,
    updated: Option<&Passkey>,
) -> Result<(), AppError> {
    match updated {
        Some(pk) => {
            sqlx::query("UPDATE passkey SET credential = ?, last_used_at = ? WHERE id = ?")
                .bind(serde_json::to_string(pk)?)
                .bind(now())
                .bind(id)
                .execute(db)
                .await?;
        }
        None => {
            sqlx::query("UPDATE passkey SET last_used_at = ? WHERE id = ?")
                .bind(now())
                .bind(id)
                .execute(db)
                .await?;
        }
    }
    Ok(())
}

pub async fn insert_enroll_code(
    db: &SqlitePool,
    code_hash: &str,
    expires_at: i64,
) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO enroll_code (code_hash, expires_at) VALUES (?, ?)")
        .bind(code_hash)
        .bind(expires_at)
        .execute(db)
        .await?;
    Ok(())
}

pub async fn enroll_code_valid(db: &SqlitePool, code_hash: &str) -> Result<bool, AppError> {
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM enroll_code WHERE code_hash = ? AND expires_at > ?")
            .bind(code_hash)
            .bind(now())
            .fetch_optional(db)
            .await?;
    Ok(row.is_some())
}

/// Use up an enroll code. Returns false if it was already used or has expired.
pub async fn consume_enroll_code(db: &SqlitePool, code_hash: &str) -> Result<bool, AppError> {
    let done = sqlx::query("DELETE FROM enroll_code WHERE code_hash = ? AND expires_at > ?")
        .bind(code_hash)
        .bind(now())
        .execute(db)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// Best effort: an audit write failing must not break a login.
pub async fn audit(db: &SqlitePool, event: &str, detail: Option<&str>, ip: Option<&str>) {
    let res = sqlx::query("INSERT INTO audit (at, event, detail, ip) VALUES (?, ?, ?, ?)")
        .bind(now())
        .bind(event)
        .bind(detail)
        .bind(ip)
        .execute(db)
        .await;
    if let Err(e) = res {
        tracing::warn!("audit write failed: {e}");
    }
    tracing::info!(event, detail, ip, "audit");
}
