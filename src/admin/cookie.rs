//! Short-lived cookies that prove a passkey was just used on the admin site: one for
//! being signed in, one for being allowed to change who can get in. They live only in
//! this process, so restarting tessera ends them all.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use sqlx::SqlitePool;

use crate::config::Config;
use crate::crypto::{hash_token, random_token};
use crate::db;
use crate::error::AppError;
use crate::session::cookie_values;

pub struct PasskeyCookie {
    /// Without the `__Host-` it gets over https, where no sibling subdomain can then set
    /// or shadow it.
    name: &'static str,
    valid: Duration,
    /// By hash of the cookie value: when it was given, and the credential ID of the
    /// passkey behind it.
    given: Mutex<HashMap<String, (Instant, String)>>,
}

impl PasskeyCookie {
    pub fn new(name: &'static str, valid: Duration) -> Self {
        Self {
            name,
            valid,
            given: Mutex::new(HashMap::new()),
        }
    }

    /// A `Set-Cookie` value for the browser that just used the passkey `cred_id`.
    pub fn give(&self, cfg: &Config, cred_id: String) -> String {
        let token = random_token();
        let mut given = self.given.lock().expect("cookie lock poisoned");
        given.retain(|_, (at, _)| at.elapsed() < self.valid);
        given.insert(hash_token(&token), (Instant::now(), cred_id));
        self.header(cfg, &token, self.valid.as_secs())
    }

    /// A `Set-Cookie` value that takes this browser's cookie away, server side too.
    pub fn end(&self, cfg: &Config, headers: &HeaderMap) -> String {
        let mut given = self.given.lock().expect("cookie lock poisoned");
        for token in cookie_values(headers, &self.full_name(cfg)) {
            given.remove(&hash_token(&token));
        }
        self.header(cfg, "", 0)
    }

    /// End every browser's.
    pub fn clear(&self) {
        self.given.lock().expect("cookie lock poisoned").clear();
    }

    /// The name of the passkey behind this request's cookie, if the cookie is fresh and
    /// the passkey still exists. Removing a passkey from the server's shell can't reach
    /// this process's memory, so the database is asked every time.
    pub async fn passkey(
        &self,
        cfg: &Config,
        db: &SqlitePool,
        headers: &HeaderMap,
    ) -> Result<Option<String>, AppError> {
        for token in cookie_values(headers, &self.full_name(cfg)) {
            if let Some(cred_id) = self.behind(&token)
                && let Some(name) = db::passkey_name(db, &cred_id).await?
            {
                return Ok(Some(name));
            }
        }
        Ok(None)
    }

    fn behind(&self, token: &str) -> Option<String> {
        let given = self.given.lock().expect("cookie lock poisoned");
        given
            .get(&hash_token(token))
            .filter(|(at, _)| at.elapsed() < self.valid)
            .map(|(_, cred_id)| cred_id.clone())
    }

    fn full_name(&self, cfg: &Config) -> String {
        let prefix = if https(cfg) { "__Host-" } else { "" };
        format!("{prefix}{}", self.name)
    }

    fn header(&self, cfg: &Config, value: &str, max_age: u64) -> String {
        let secure = if https(cfg) { "; Secure" } else { "" };
        format!(
            "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure}",
            self.full_name(cfg)
        )
    }
}

fn https(cfg: &Config) -> bool {
    cfg.admin_origin.scheme() == "https"
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderValue, header};

    #[test]
    fn remembered_by_token_until_ended_or_too_old() {
        let cfg = Config::for_tests();
        let sent = |set: &str| {
            let cookie = set.split(';').next().unwrap();
            HeaderMap::from_iter([(header::COOKIE, HeaderValue::from_str(cookie).unwrap())])
        };
        let behind = |c: &PasskeyCookie, h: &HeaderMap| {
            let token = cookie_values(h, "__Host-ok").pop()?;
            c.behind(&token)
        };
        let c = PasskeyCookie::new("ok", Duration::from_mins(5));
        let (a, b) = (
            sent(&c.give(&cfg, "a".into())),
            sent(&c.give(&cfg, "b".into())),
        );
        assert_eq!(behind(&c, &a), Some("a".into()));
        assert_eq!(behind(&c, &sent("__Host-ok=forged")), None);
        c.end(&cfg, &a);
        assert_eq!(behind(&c, &a), None);
        assert_eq!(behind(&c, &b), Some("b".into()));
        c.clear();
        assert_eq!(behind(&c, &b), None);
        let short = PasskeyCookie::new("ok", Duration::ZERO);
        let old = sent(&short.give(&cfg, "a".into()));
        assert_eq!(behind(&short, &old), None);
    }
}
