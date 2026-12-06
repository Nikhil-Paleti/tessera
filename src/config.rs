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
    /// List or remove passkeys from the server's shell, e.g. after losing every
    /// device. With none left, the admin site lets you add one without a passkey.
    Passkeys {
        #[command(subcommand)]
        action: PasskeyAction,
    },
}

#[derive(Subcommand)]
pub enum PasskeyAction {
    /// Show each passkey's id and name.
    List,
    /// Remove the passkey with this id.
    Remove { id: i64 },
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

    /// Secret that Caddy adds to every admin request as `X-Tessera-Admin-Key`, at least
    /// 32 characters. Without it, `X-Forwarded-For` could come from any local process.
    #[arg(
        long,
        env = "TESSERA_ADMIN_PROXY_KEY",
        hide_env_values = true,
        global = true
    )]
    pub admin_proxy_key: Option<String>,

    /// The only `https` redirect URIs OAuth clients may register (loopback is always
    /// allowed). Others could pose as Claude on the consent page and collect codes.
    #[arg(
        long,
        env = "TESSERA_OAUTH_REDIRECTS",
        value_delimiter = ',',
        default_value = "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback",
        global = true
    )]
    pub oauth_redirects: Vec<String>,

    /// MCP servers that OAuth clients may get tokens for, as origins, e.g.
    /// `https://mcp.nikhilpaleti.com`. Other apps never accept OAuth tokens.
    #[arg(
        long,
        env = "TESSERA_MCP_RESOURCES",
        value_delimiter = ',',
        global = true
    )]
    pub mcp_resources: Vec<Url>,

    /// The `tailscale` binary, by absolute path so `PATH` can't swap it.
    #[arg(
        long,
        env = "TESSERA_TAILSCALE",
        default_value = "/usr/bin/tailscale",
        global = true
    )]
    pub tailscale: PathBuf,

    /// Local development: passkeys on `localhost`, and this machine is the admin.
    #[arg(long, env = "TESSERA_DEV", global = true)]
    pub dev: bool,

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
    pub fn is_dev(&self) -> bool {
        self.dev
    }

    /// Refuse settings that would quietly weaken the admin site or the cookies.
    pub fn check(&self) -> anyhow::Result<()> {
        // Apps get it as X-Tessera-User; empty would let a client's own header through.
        anyhow::ensure!(
            !self.user_name.trim().is_empty()
                && self
                    .user_name
                    .chars()
                    .all(|c| c.is_ascii_graphic() || c == ' '),
            "TESSERA_USER_NAME must be a plain ASCII name"
        );
        if self.dev {
            anyhow::ensure!(
                self.rp_id == "localhost",
                "--dev only works with TESSERA_RP_ID=localhost"
            );
            return Ok(());
        }
        anyhow::ensure!(
            self.rp_id != "localhost",
            "set TESSERA_RP_ID (or pass --dev for local development)"
        );
        anyhow::ensure!(
            self.origin.scheme() == "https" && self.admin_origin.scheme() == "https",
            "TESSERA_ORIGIN and TESSERA_ADMIN_ORIGIN must be https"
        );
        anyhow::ensure!(self.admin_login.is_some(), "set TESSERA_ADMIN_LOGIN");
        anyhow::ensure!(
            self.admin_proxy_key.as_ref().is_some_and(|k| k.len() >= 32),
            "set TESSERA_ADMIN_PROXY_KEY to at least 32 random characters"
        );
        // Reachable from elsewhere, X-Forwarded-* could be forged straight at tessera.
        anyhow::ensure!(
            self.listen.ip().is_loopback() && self.admin_listen.ip().is_loopback(),
            "TESSERA_LISTEN and TESSERA_ADMIN_LISTEN must be loopback; Caddy sits in front"
        );
        anyhow::ensure!(
            self.cookie_domain.is_some() && self.allows_return_to(&self.origin),
            "TESSERA_COOKIE_DOMAIN must be set and cover TESSERA_ORIGIN"
        );
        anyhow::ensure!(
            self.mcp_resources.iter().all(|u| u.scheme() == "https"),
            "TESSERA_MCP_RESOURCES must be https"
        );
        anyhow::ensure!(
            self.oauth_redirects
                .iter()
                .all(|u| u.starts_with("https://")),
            "TESSERA_OAUTH_REDIRECTS must be https"
        );
        anyhow::ensure!(
            self.tailscale.is_absolute(),
            "TESSERA_TAILSCALE must be an absolute path"
        );
        Ok(())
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
            admin_login: Some("owner@example.com".into()),
            admin_proxy_key: Some("k".repeat(32)),
            oauth_redirects: vec!["https://claude.ai/api/mcp/auth_callback".into()],
            mcp_resources: vec!["https://mcp.nikhilpaleti.com".parse().unwrap()],
            tailscale: "/usr/bin/tailscale".into(),
            dev: false,
            user_name: "owner".into(),
        }
    }
}
