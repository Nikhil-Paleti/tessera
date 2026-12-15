//! A per-client request limit for the routes anyone can call without signing in:
//! sign-in ceremonies and the OAuth endpoints. Each would otherwise cost a database
//! write, a passkey check or an audit row per request, for free.
//!
//! Fixed one-minute windows, kept in memory. Clients are grouped as in
//! [`crate::pending::client_key`], so one IPv6 /64 is one client. The map is bounded:
//! when full, finished windows are dropped, and if it is still full the request is
//! counted against one shared overflow client instead of growing the map.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::pending::client_key;
use crate::web::{SharedState, client_ip};

const WINDOW: Duration = Duration::from_secs(60);
/// Requests per client per minute. A sign-in takes 2, an OAuth connection about 4.
pub const PER_MINUTE: u32 = 30;
const MAX_CLIENTS: usize = 10_000;
const OVERFLOW: &str = "overflow";

pub struct RateLimit {
    clients: Mutex<HashMap<String, (Instant, u32)>>,
    per_minute: u32,
}

impl RateLimit {
    pub fn new(per_minute: u32) -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
            per_minute,
        }
    }

    /// Count one request from `client`. False if it is over the limit.
    pub fn allow(&self, client: &str) -> bool {
        self.allow_at(client, Instant::now())
    }

    fn allow_at(&self, client: &str, now: Instant) -> bool {
        let mut clients = self.clients.lock().expect("rate limit lock poisoned");
        if clients.len() >= MAX_CLIENTS && !clients.contains_key(client) {
            clients.retain(|_, (start, _)| now.duration_since(*start) < WINDOW);
        }
        let key = if clients.len() >= MAX_CLIENTS && !clients.contains_key(client) {
            OVERFLOW
        } else {
            client
        };
        let (start, count) = clients.entry(key.to_owned()).or_insert((now, 0));
        if now.duration_since(*start) >= WINDOW {
            *start = now;
            *count = 0;
        }
        *count += 1;
        *count <= self.per_minute
    }
}

/// Middleware: 429 with `Retry-After` once a client is over the limit.
pub async fn limit(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let client = client_key(&client_ip(&st.cfg, req.headers(), peer));
    if st.limits.allow(&client) {
        return next.run(req).await;
    }
    tracing::warn!("rate limit: {client} is over {PER_MINUTE} requests a minute");
    let mut res = (
        StatusCode::TOO_MANY_REQUESTS,
        "too many requests, try again in a minute\n",
    )
        .into_response();
    res.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_resets_each_minute() {
        let rl = RateLimit::new(3);
        let t = Instant::now();
        assert!((0..3).all(|_| rl.allow_at("a", t)));
        assert!(!rl.allow_at("a", t));
        assert!(rl.allow_at("b", t), "other clients are not affected");
        assert!(rl.allow_at("a", t + WINDOW));
    }

    #[test]
    fn map_stays_bounded() {
        let rl = RateLimit::new(1);
        let t = Instant::now();
        for i in 0..MAX_CLIENTS + 50 {
            rl.allow_at(&i.to_string(), t);
        }
        assert!(rl.clients.lock().unwrap().len() <= MAX_CLIENTS + 1);
        // After a minute the old windows make room again.
        assert!(rl.allow_at("late", t + WINDOW));
    }
}
