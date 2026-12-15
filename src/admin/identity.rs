//! Who is calling the admin site? Tailscale already proved it: ask the local
//! `tailscaled` which login owns the client's tailnet IP.
//!
//! The client IP comes from Caddy's `X-Forwarded-For`, which any local process could
//! also send. So it only counts when the request carries the key that Caddy adds.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::http::HeaderMap;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::process::Command;
use tokio::sync::{OnceCell, Semaphore};

use crate::config::Config;
use crate::web::client_ip;

const PROXY_KEY_HEADER: &str = "x-tessera-admin-key";

/// The admin making this request, for the audit log.
#[derive(Clone)]
pub struct Admin(pub String);

/// The caller's login if they may use the admin site.
pub async fn admin_login(cfg: &Config, headers: &HeaderMap, peer: SocketAddr) -> Option<Admin> {
    if cfg.is_dev() {
        // A browser on this machine, straight to the admin port.
        let direct = peer.ip().is_loopback() && !headers.contains_key("x-forwarded-for");
        return direct.then(|| Admin("local dev".to_owned()));
    }
    if !from_caddy(cfg, headers) {
        return None;
    }
    let ip: IpAddr = client_ip(cfg, headers, peer).parse().ok()?;
    if own_ips(cfg).await?.contains(&ip) {
        // This server's node belongs to the same login, so anything running here would pass.
        return None;
    }
    let whois = whois(cfg, ip).await?;
    if !whois.node.tags.is_empty() {
        return None;
    }
    let login = whois.user_profile.login_name;
    (Some(login.as_str()) == cfg.admin_login.as_deref()).then_some(Admin(login))
}

/// Did Caddy forward this request? Compares hashes so the check takes the same time
/// whatever was sent.
fn from_caddy(cfg: &Config, headers: &HeaderMap) -> bool {
    let (Some(want), Some(got)) = (
        cfg.admin_proxy_key
            .as_ref()
            .map(crate::config::Secret::expose),
        headers.get(PROXY_KEY_HEADER),
    ) else {
        return false;
    };
    Sha256::digest(want.as_bytes()) == Sha256::digest(got.as_bytes())
}

/// Runs `tailscale` with these arguments and parses its JSON output. Gives up after
/// 3 seconds, including any wait for a free slot.
async fn tailscale<T: for<'de> Deserialize<'de>>(cfg: &Config, args: &[&str]) -> Option<T> {
    // Each call is a process; a flood of requests shouldn't become a flood of processes.
    static RUNNING: Semaphore = Semaphore::const_new(4);
    let run = async {
        let _slot = RUNNING.acquire().await.ok()?;
        Command::new(&cfg.tailscale)
            .args(args)
            .kill_on_drop(true)
            .output()
            .await
            .ok()
    };
    let out = tokio::time::timeout(Duration::from_secs(3), run)
        .await
        .ok()??;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

/// At startup: wait up to 30 seconds for Tailscale to be up, so a server without it
/// fails to start instead of answering every admin request with 403.
pub async fn wait_for_tailscale(cfg: &Config) -> anyhow::Result<()> {
    for attempt in 1..=10 {
        if own_ips(cfg).await.is_some() {
            return Ok(());
        }
        if attempt < 10 {
            tracing::info!("waiting for Tailscale ({})", cfg.tailscale.display());
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }
    anyhow::bail!(
        "Tailscale is not running or not logged in ({} status). The admin site needs it; \
         start tailscaled and run `tailscale up`, or use --dev on a laptop",
        cfg.tailscale.display()
    )
}

async fn whois(cfg: &Config, ip: IpAddr) -> Option<Whois> {
    tailscale(cfg, &["whois", "--json", &ip.to_string()]).await
}

/// This server's own tailnet addresses, looked up once.
async fn own_ips(cfg: &Config) -> Option<&'static Vec<IpAddr>> {
    static IPS: OnceCell<Vec<IpAddr>> = OnceCell::const_new();
    IPS.get_or_try_init(|| async {
        let status: Status = tailscale(cfg, &["status", "--json", "--peers=false"])
            .await
            .ok_or(())?;
        status.running_ips().ok_or(())
    })
    .await
    .ok()
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Whois {
    node: Node,
    user_profile: Profile,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Profile {
    login_name: String,
}

#[derive(Deserialize)]
struct Status {
    #[serde(rename = "BackendState", default)]
    backend_state: String,
    #[serde(rename = "Self")]
    self_node: SelfNode,
}

impl Status {
    /// This node's addresses, or `None` while logged out or still starting.
    fn running_ips(self) -> Option<Vec<IpAddr>> {
        let ips = self.self_node.tailscale_ips;
        (self.backend_state == "Running" && !ips.is_empty()).then_some(ips)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SelfNode {
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Vec<IpAddr>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn only_a_running_tailscale_counts() {
        let status = |json: &str| serde_json::from_str::<Status>(json).unwrap().running_ips();
        assert_eq!(
            status(r#"{"BackendState":"Running","Self":{"TailscaleIPs":["100.64.0.1"]}}"#),
            Some(vec!["100.64.0.1".parse().unwrap()])
        );
        assert_eq!(
            status(r#"{"BackendState":"NeedsLogin","Self":{"TailscaleIPs":[]}}"#),
            None
        );
        assert_eq!(
            status(r#"{"BackendState":"Running","Self":{"TailscaleIPs":[]}}"#),
            None
        );
    }

    fn caddy_headers(key: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(PROXY_KEY_HEADER, HeaderValue::from_str(key).unwrap());
        h.insert("x-forwarded-for", HeaderValue::from_static("100.64.0.7"));
        h
    }

    #[test]
    fn only_caddy_knows_the_key() {
        let cfg = Config::for_tests();
        assert!(from_caddy(&cfg, &caddy_headers(&"k".repeat(32))));
        assert!(!from_caddy(&cfg, &caddy_headers("guess")));
        assert!(!from_caddy(&cfg, &HeaderMap::new()));
    }

    #[tokio::test]
    async fn forwarded_for_without_the_key_is_refused() {
        let cfg = Config::for_tests();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("100.64.0.7"));
        assert!(
            admin_login(&cfg, &h, "127.0.0.1:9".parse().unwrap())
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn dev_trusts_only_direct_local_browsers() {
        let mut cfg = Config::for_tests();
        cfg.dev = true;
        let local = "127.0.0.1:9".parse().unwrap();
        assert!(admin_login(&cfg, &HeaderMap::new(), local).await.is_some());
        assert!(
            admin_login(&cfg, &caddy_headers("x"), local)
                .await
                .is_none()
        );
        assert!(
            admin_login(&cfg, &HeaderMap::new(), "100.64.0.7:9".parse().unwrap())
                .await
                .is_none()
        );
    }
}
