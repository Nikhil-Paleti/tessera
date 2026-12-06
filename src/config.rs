use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use webauthn_rs::prelude::Url;

#[derive(Parser)]
#[command(version, about = "tessera: passkey login service")]
pub struct Cli {
    #[command(flatten)]
    pub config: Config,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run the HTTP server.
    Serve,
}

#[derive(Args, Clone, Debug)]
pub struct Config {
    /// Address to listen on. Keep it on localhost; Caddy sits in front.
    #[arg(
        long,
        env = "TESSERA_LISTEN",
        default_value = "127.0.0.1:7000",
        global = true
    )]
    pub listen: SocketAddr,

    /// SQLite database file.
    #[arg(long, env = "TESSERA_DB", default_value = "tessera.db", global = true)]
    pub db: PathBuf,

    /// WebAuthn relying-party ID. `localhost` for dev, `nikhilpaleti.com` in prod.
    #[arg(
        long,
        env = "TESSERA_RP_ID",
        default_value = "localhost",
        global = true
    )]
    pub rp_id: String,

    /// Public origin of the login page, e.g. `https://tessera.nikhilpaleti.com`.
    #[arg(
        long,
        env = "TESSERA_ORIGIN",
        default_value = "http://localhost:7000",
        global = true
    )]
    pub origin: Url,

    /// Cookie `Domain`, e.g. `nikhilpaleti.com` to share the session across subdomains.
    /// Leave unset in dev (host-only cookie).
    #[arg(long, env = "TESSERA_COOKIE_DOMAIN", global = true)]
    pub cookie_domain: Option<String>,

    /// Address of the admin site. Caddy serves it on the Tailscale IP only.
    #[arg(
        long,
        env = "TESSERA_ADMIN_LISTEN",
        default_value = "127.0.0.1:7002",
        global = true
    )]
    pub admin_listen: SocketAddr,

    /// Public origin of the admin site, e.g. `https://admin.nikhilpaleti.com`.
    #[arg(
        long,
        env = "TESSERA_ADMIN_ORIGIN",
        default_value = "http://localhost:7002",
        global = true
    )]
    pub admin_origin: Url,

    /// The Tailscale login allowed into the admin site (the `LoginName` from `tailscale whois`).
    /// Unset: only this machine, and only in dev.
    #[arg(long, env = "TESSERA_ADMIN_LOGIN", global = true)]
    pub admin_login: Option<String>,

    /// Account name shown in the passkey picker.
    #[arg(
        long,
        env = "TESSERA_USER_NAME",
        default_value = "owner",
        global = true
    )]
    pub user_name: String,
}

impl Config {
    /// Local development: passkeys bound to `localhost`.
    pub fn is_dev(&self) -> bool {
        self.rp_id == "localhost"
    }

    pub fn secure_cookies(&self) -> bool {
        self.origin.scheme() == "https"
    }

    /// May the browser be sent to `url` after login? Same scheme as the origin, no
    /// credentials in the URL, and a host on the cookie domain (or, in dev, the origin's host).
    pub fn allows_return_to(&self, url: &Url) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        let host_ok = match &self.cookie_domain {
            Some(domain) => {
                let domain = domain.trim_start_matches('.');
                host == domain
                    || host
                        .strip_suffix(domain)
                        .is_some_and(|sub| sub.ends_with('.'))
            }
            None => Some(host) == self.origin.host_str(),
        };
        host_ok
            && url.scheme() == self.origin.scheme()
            && url.username().is_empty()
            && url.password().is_none()
    }
}

#[cfg(test)]
impl Config {
    /// Production-like settings for tests: `https://tessera.nikhilpaleti.com`.
    pub fn for_tests() -> Self {
        Self::for_tests_at("https://tessera.nikhilpaleti.com", Some("nikhilpaleti.com"))
    }

    pub fn for_tests_at(origin: &str, cookie_domain: Option<&str>) -> Self {
        Self {
            listen: "127.0.0.1:7000".parse().unwrap(),
            db: "tessera.db".into(),
            rp_id: "nikhilpaleti.com".into(),
            origin: origin.parse().unwrap(),
            cookie_domain: cookie_domain.map(Into::into),
            admin_listen: "127.0.0.1:7002".parse().unwrap(),
            admin_origin: "https://admin.nikhilpaleti.com".parse().unwrap(),
            admin_login: None,
            user_name: "owner".into(),
        }
    }
}
