//! Who is calling the admin site? Tailscale already proved it: ask the local
//! `tailscaled` which login owns the client's tailnet IP.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::http::HeaderMap;
use serde::Deserialize;
use tokio::process::Command;

use crate::config::Config;
use crate::web::client_ip;

/// The admin making this request, for the audit log.
#[derive(Clone)]
pub struct Admin(pub String);

/// The caller's login if they may use the admin site.
pub async fn admin_login(cfg: &Config, headers: &HeaderMap, peer: SocketAddr) -> Option<Admin> {
    let ip: IpAddr = client_ip(headers, peer).parse().ok()?;
    if ip.is_loopback() {
        // A browser on this machine, not via Caddy. Only trusted in local dev.
        return cfg.is_dev().then(|| Admin("local dev".to_owned()));
    }
    let wanted = cfg.admin_login.as_deref()?;
    let login = tailscale_login(ip).await?;
    (login == wanted).then_some(Admin(login))
}

async fn tailscale_login(ip: IpAddr) -> Option<String> {
    let whois = Command::new("tailscale")
        .args(["whois", "--json", &ip.to_string()])
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(3), whois)
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let whois: Whois = serde_json::from_slice(&out.stdout).ok()?;
    Some(whois.user_profile.login_name)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Whois {
    user_profile: Profile,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Profile {
    login_name: String,
}
