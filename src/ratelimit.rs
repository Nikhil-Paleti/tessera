//! A per-client request limit for the routes anyone can call without signing in:
//! sign-in ceremonies and the OAuth endpoints. Each would otherwise cost a database
//! write, a passkey check or an audit row per request, for free.
//!
//! Fixed one-minute windows, kept in memory. Clients are grouped as in
//! [`crate::pending::client_key`], so one IPv6 /64 is one client, and each IPv6 /48
//! also has a limit of its own, so one site's many /64s can't add up to a flood.
//! The map is bounded: when full, finished windows are dropped, and if it is still
//! full the window that started first makes room. No client is ever counted against
//! anyone else's limit, so a flood from many addresses can't lock the owner out.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Extension;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::pending::{client_key, network_key};
use crate::web::problem::Reason;
use crate::web::{SharedState, client_ip};

const WINDOW: Duration = Duration::from_secs(60);
/// Requests per client per minute. A sign-in takes 2, an OAuth connection about 4.
pub const PER_MINUTE: u32 = 30;
/// Requests per IPv6 /48 per minute, across all its /64s.
const NETWORK_TIMES: u32 = 8;
const MAX_CLIENTS: usize = 10_000;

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

    /// Count one request from `client`, and from its IPv6 `network` if it has one.
    /// False if either is over its limit.
    pub fn allow(&self, client: &str, network: Option<&str>) -> bool {
        self.allow_at(client, network, Instant::now())
    }

    fn allow_at(&self, client: &str, network: Option<&str>, now: Instant) -> bool {
        let mut clients = self.clients.lock().expect("rate limit lock poisoned");
        let client_ok = count(&mut clients, client, now) <= self.per_minute;
        let network_ok = network
            .is_none_or(|net| count(&mut clients, net, now) <= self.per_minute * NETWORK_TIMES);
        client_ok && network_ok
    }
}

/// Add one request to `key`'s window and return the count so far.
fn count(clients: &mut HashMap<String, (Instant, u32)>, key: &str, now: Instant) -> u32 {
    if clients.len() >= MAX_CLIENTS && !clients.contains_key(key) {
        clients.retain(|_, (start, _)| now.duration_since(*start) < WINDOW);
        if clients.len() >= MAX_CLIENTS {
            let first = clients
                .iter()
                .min_by_key(|(_, (start, _))| *start)
                .map(|(k, _)| k.clone());
            if let Some(first) = first {
                clients.remove(&first);
            }
        }
    }
    let (start, count) = clients.entry(key.to_owned()).or_insert((now, 0));
    if now.duration_since(*start) >= WINDOW {
        *start = now;
        *count = 0;
    }
    *count += 1;
    *count
}

/// Middleware: 429 with `Retry-After` once a client is over the limit.
pub async fn limit(
    State(st): State<SharedState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let ip = client_ip(&st.cfg, req.headers(), peer);
    let client = client_key(&ip);
    if st.limits.allow(&client, network_key(&ip).as_deref()) {
        return next.run(req).await;
    }
    tracing::warn!("rate limit: {client} is over {PER_MINUTE} requests a minute");
    let mut res = (
        StatusCode::TOO_MANY_REQUESTS,
        Extension(Reason("too many requests")),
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
        assert!((0..3).all(|_| rl.allow_at("a", None, t)));
        assert!(!rl.allow_at("a", None, t));
        assert!(rl.allow_at("b", None, t), "other clients are not affected");
        assert!(rl.allow_at("a", None, t + WINDOW));
    }

    #[test]
    fn many_64s_in_one_48_share_a_limit() {
        let rl = RateLimit::new(3);
        let t = Instant::now();
        let allowed = (0..100)
            .filter(|i| {
                rl.allow_at(
                    &format!("2001:db8:1:{i:x}::/64"),
                    Some("2001:db8:1::/48"),
                    t,
                )
            })
            .count();
        assert_eq!(allowed, 3 * NETWORK_TIMES as usize);
        assert!(rl.allow_at("2001:db8:2::/64", Some("2001:db8:2::/48"), t));
    }

    #[test]
    fn a_full_map_never_locks_out_a_newcomer() {
        let rl = RateLimit::new(1);
        let t = Instant::now();
        for i in 0..MAX_CLIENTS + 100 {
            rl.allow_at(&i.to_string(), None, t);
        }
        assert!(rl.allow_at("owner", None, t));
        assert!(rl.clients.lock().unwrap().len() <= MAX_CLIENTS);
    }

    #[test]
    fn map_stays_bounded() {
        let rl = RateLimit::new(1);
        let t = Instant::now();
        for i in 0..MAX_CLIENTS + 50 {
            rl.allow_at(&i.to_string(), None, t);
        }
        assert!(rl.clients.lock().unwrap().len() <= MAX_CLIENTS);
        // After a minute the old windows make room again.
        assert!(rl.allow_at("late", None, t + WINDOW));
    }
}
