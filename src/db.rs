use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};
use webauthn_rs::prelude::{Passkey, Uuid};

use crate::crypto::{b64url, now};
use crate::error::AppError;

/// Open (and migrate) the database. `create`: make the file if it is missing.
pub async fn open(path: &Path, create: bool) -> anyhow::Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str("sqlite:")?
        .filename(path)
        .create_if_missing(create)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await?;
    // A newer tessera may have added to this database before the owner went back to this
    // one. Migrations only ever add (see CONTRIBUTING.md), so what this version needs is
    // still there.
    let mut migrations = sqlx::migrate!("./migrations");
    migrations.set_ignore_missing(true).run(&pool).await?;
    restrict_permissions(path);
    Ok(pool)
}

/// The database holds session and token hashes and the audit log: only tessera's own
/// user should read it. Tightens the file and its WAL files to 0600 if they are wider.
#[cfg(unix)]
fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut files = vec![path.to_path_buf()];
    for suffix in ["-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        files.push(name.into());
    }
    for file in files {
        let Ok(meta) = std::fs::metadata(&file) else {
            continue;
        };
        if meta.permissions().mode() & 0o077 != 0 {
            match std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)) {
                Ok(()) => tracing::info!("made {} readable by its owner only", file.display()),
                Err(e) => tracing::warn!("{} is readable by others: {e}", file.display()),
            }
        }
    }
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) {}

pub struct StoredPasskey {
    pub id: i64,
    pub name: String,
    pub passkey: Passkey,
}

impl StoredPasskey {
    /// Its credential ID, as the `cred_id` column holds it. Unlike `id`, which SQLite may
    /// give to the next passkey once this one is removed, it is never another passkey's.
    pub fn cred_id(&self) -> String {
        b64url(self.passkey.cred_id())
    }
}

/// The name of the passkey with this credential ID, if it is still registered.
pub async fn passkey_name(db: &SqlitePool, cred_id: &str) -> Result<Option<String>, AppError> {
    Ok(
        sqlx::query_scalar("SELECT name FROM passkey WHERE cred_id = ?")
            .bind(cred_id)
            .fetch_optional(db)
            .await?,
    )
}

pub async fn list_passkeys(db: &SqlitePool) -> Result<Vec<StoredPasskey>, AppError> {
    let rows: Vec<(i64, String, String)> =
        sqlx::query_as("SELECT id, name, credential FROM passkey ORDER BY id")
            .fetch_all(db)
            .await?;
    // One unreadable row shouldn't stop every other passkey from signing in.
    Ok(rows
        .into_iter()
        .filter_map(|(id, name, json)| match serde_json::from_str(&json) {
            Ok(passkey) => Some(StoredPasskey { id, name, passkey }),
            Err(e) => {
                tracing::error!("passkey {id} ({name}) is unreadable, skipping it: {e}");
                None
            }
        })
        .collect())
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

/// The WebAuthn user handle for this install's passkeys. tessera has one user, so it
/// is one value, picked at random the first time it is needed (installs from before
/// this was random keep the handle their passkeys were made with; see migration 0011).
pub async fn user_handle(db: &SqlitePool) -> Result<Uuid, AppError> {
    sqlx::query("INSERT OR IGNORE INTO setting (name, value) VALUES ('webauthn_user_handle', ?)")
        .bind(Uuid::new_v4().to_string())
        .execute(db)
        .await?;
    let value: String =
        sqlx::query_scalar("SELECT value FROM setting WHERE name = 'webauthn_user_handle'")
            .fetch_one(db)
            .await?;
    Uuid::parse_str(&value).map_err(|e| AppError::Internal(format!("stored user handle: {e}")))
}

/// Failures anyone can cause, such as a bad sign-in: events named `…_failed` or
/// `…_refused`.
fn is_failure(event: &str) -> bool {
    event.ends_with("_failed") || event.ends_with("_refused")
}

/// [`is_failure`] in SQL.
macro_rules! failure {
    () => {
        "(event GLOB '*_failed' OR event GLOB '*_refused')"
    };
}

/// Only the newest failures are kept, so a stranger can neither fill the disk nor push
/// the owner's own history out of the log.
const FAILURES_KEPT: i64 = 1_000;
const TRIM_FAILURES: &str = concat!(
    "DELETE FROM audit WHERE ",
    failure!(),
    " AND id < (SELECT id FROM audit WHERE ",
    failure!(),
    " ORDER BY id DESC LIMIT 1 OFFSET ?)"
);

/// What the admin page lists, newest first. Failures have a few places of their own, so
/// they can't push the owner's sign-ins and changes off the page.
const RECENT: &str = concat!(
    "SELECT at, event, detail, ip FROM audit WHERE id IN (SELECT id FROM audit WHERE NOT ",
    failure!(),
    " ORDER BY id DESC LIMIT 40) OR id IN (SELECT id FROM audit WHERE ",
    failure!(),
    " ORDER BY id DESC LIMIT 10) ORDER BY id DESC"
);

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct AuditRow {
    pub at: i64,
    pub event: String,
    pub detail: Option<String>,
    pub ip: Option<String>,
}

/// The latest events, for the admin page.
pub async fn recent_events(db: &SqlitePool) -> Result<Vec<AuditRow>, AppError> {
    Ok(sqlx::query_as(RECENT).fetch_all(db).await?)
}

/// Best effort: an audit write failing must not break a login.
pub async fn audit(db: &SqlitePool, event: &str, detail: Option<&str>, ip: Option<&str>) {
    let mut res = sqlx::query("INSERT INTO audit (at, event, detail, ip) VALUES (?, ?, ?, ?)")
        .bind(now())
        .bind(event)
        .bind(detail)
        .bind(ip)
        .execute(db)
        .await;
    if res.is_ok() && is_failure(event) {
        res = sqlx::query(TRIM_FAILURES)
            .bind(FAILURES_KEPT - 1)
            .execute(db)
            .await;
    }
    if let Err(e) = res {
        tracing::warn!("audit write failed: {e}");
    }
    tracing::info!(event, detail, ip, "audit");
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[tokio::test]
    async fn failures_anyone_can_cause_keep_only_the_newest() {
        let app = crate::testing::TestApp::new().await;
        audit(app.db(), "login", Some("laptop"), None).await;
        let failures = [
            "login_failed",
            "confirm_failed",
            "admin_sign_in_failed",
            "enroll_link_refused",
        ];
        for event in failures.iter().cycle().take(FAILURES_KEPT as usize + 50) {
            audit(app.db(), event, None, Some("203.0.113.9")).await;
        }
        let (failures, logins): (i64, i64) =
            sqlx::query_as("SELECT SUM(event != 'login'), SUM(event = 'login') FROM audit")
                .fetch_one(app.db())
                .await
                .unwrap();
        assert_eq!(failures, FAILURES_KEPT);
        assert_eq!(logins, 1);
        // However many there are, the owner's own events stay on the page.
        let shown = recent_events(app.db()).await.unwrap();
        assert_eq!(shown.len(), 11);
        assert_eq!(shown[10].event, "login");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    /// Going back to an older binary after an upgrade must not lock the owner out.
    #[tokio::test]
    async fn opens_a_database_a_newer_tessera_has_used() {
        let dir = std::env::temp_dir().join(format!("tessera-{}", crate::crypto::random_token()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("t.db");
        let db = super::open(&path, true).await.unwrap();
        sqlx::raw_sql(
            "CREATE TABLE from_the_future (id INTEGER PRIMARY KEY);
             INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
             VALUES (9999, 'from the future', TRUE, x'00', 0);",
        )
        .execute(&db)
        .await
        .unwrap();
        db.close().await;
        super::open(&path, false).await.unwrap().close().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn token_expiry_cap_migration() {
        let dir = std::env::temp_dir().join(format!(
            "tessera-db-{}-{}",
            std::process::id(),
            crate::crypto::random_token()
        ));
        std::fs::create_dir(&dir).unwrap();
        let db = super::open(&dir.join("t.db"), true).await.unwrap();
        let t = crate::crypto::now();
        let year = 365 * 24 * 3600;
        for (name, expires) in [
            ("never", None),
            ("far", Some(t + 3 * year)),
            ("soon", Some(t + 60)),
        ] {
            sqlx::query(
                "INSERT INTO token (name, app, scope, secret_hash, created_at, expires_at)
                 VALUES (?, 'app.example.com', 'read', ?, ?, ?)",
            )
            .bind(name)
            .bind(name)
            .bind(t)
            .bind(expires)
            .execute(&db)
            .await
            .unwrap();
        }
        sqlx::raw_sql(include_str!("../migrations/0008_token_expiry_cap.sql"))
            .execute(&db)
            .await
            .unwrap();
        let rows: Vec<(String, Option<i64>)> =
            sqlx::query_as("SELECT name, expires_at FROM token ORDER BY name")
                .fetch_all(&db)
                .await
                .unwrap();
        db.close().await;
        std::fs::remove_dir_all(&dir).unwrap();
        for (name, expires) in rows {
            let expires = expires.expect("every token expires");
            match name.as_str() {
                "soon" => assert_eq!(expires, t + 60),
                _ => assert!((expires - (t + year)).abs() < 60, "{name}: {expires}"),
            }
        }
    }

    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tessera-db-{}-{}",
            std::process::id(),
            crate::crypto::random_token()
        ));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn new_install_picks_its_own_user_handle() {
        let dir = temp_dir();
        let db = super::open(&dir.join("t.db"), true).await.unwrap();
        let first = super::user_handle(&db).await.unwrap();
        let again = super::user_handle(&db).await.unwrap();
        db.close().await;
        let other = super::open(&dir.join("u.db"), true).await.unwrap();
        let second = super::user_handle(&other).await.unwrap();
        other.close().await;
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(first, again, "the handle is chosen once");
        assert_ne!(first, second, "each install gets its own");
        assert_ne!(first, LEGACY_HANDLE);
    }

    const LEGACY_HANDLE: webauthn_rs::prelude::Uuid =
        webauthn_rs::prelude::Uuid::from_u128(0x7e55_e2a0_51ec_4f00_9a00_0000_0000_0001);

    /// An install that already has passkeys keeps the handle they were registered
    /// under, so new passkeys and discoverable sign-in still line up with old ones.
    #[tokio::test]
    async fn existing_passkeys_keep_the_old_handle() {
        let dir = temp_dir();
        let path = dir.join("t.db");
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true);
        let db = sqlx::SqlitePool::connect_with(opts).await.unwrap();
        let migrator = sqlx::migrate!("./migrations");
        for m in migrator.iter().filter(|m| m.version < 11) {
            sqlx::raw_sql(m.sql.clone()).execute(&db).await.unwrap();
        }
        sqlx::query(
            "INSERT INTO passkey (cred_id, name, credential, created_at)
             VALUES ('abc', 'Laptop', '{}', 0)",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0011_settings.sql"))
            .execute(&db)
            .await
            .unwrap();
        let handle = super::user_handle(&db).await.unwrap();
        db.close().await;
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(handle, LEGACY_HANDLE);
    }

    #[tokio::test]
    async fn database_is_owner_only() {
        let dir = std::env::temp_dir().join(format!(
            "tessera-db-{}-{}",
            std::process::id(),
            crate::crypto::random_token()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("t.db");
        super::open(&path, true).await.unwrap().close().await;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        super::open(&path, false).await.unwrap().close().await;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(mode & 0o777, 0o600);
    }
}
