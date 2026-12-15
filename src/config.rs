use std::net::{IpAddr, SocketAddr};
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
    /// Make a one-time link that adds a passkey: the first one on a new install, or a
    /// new one after losing every device. It works once, for 15 minutes, and making a
    /// new link cancels the last.
    Enroll {
        /// The new passkey's name, e.g. "Laptop".
        #[arg(long)]
        name: String,
    },
    /// List or remove passkeys from the server's shell.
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

    /// Address Caddy's `forward_auth` asks (`/verify` and `/verify/mcp`). Keep it on
    /// localhost and out of every public site: only Caddy should reach it.
    #[arg(
        long,
        env = "TESSERA_VERIFY_LISTEN",
        default_value = "127.0.0.1:7001",
        global = true
    )]
    pub verify_listen: SocketAddr,

    /// SQLite database file.
    #[arg(long, env = "TESSERA_DB", default_value = "tessera.db", global = true)]
    pub db: PathBuf,

    /// WebAuthn relying-party ID. `localhost` for dev, `example.com` in prod.
    #[arg(
        long,
        env = "TESSERA_RP_ID",
        default_value = "localhost",
        global = true
    )]
    pub rp_id: String,

    /// Public origin of the login page, e.g. `https://auth.example.com`.
    #[arg(
        long,
        env = "TESSERA_ORIGIN",
        default_value = "http://localhost:7000",
        global = true
    )]
    pub origin: Url,

    /// Cookie `Domain`, e.g. `example.com` to share the session across subdomains.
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

    /// Public origin of the admin site, e.g. `https://admin.example.com`.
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

    /// File holding the secret that Caddy adds to every admin request as
    /// `X-Tessera-Admin-Key` (at least 32 characters), e.g. a systemd credential.
    /// Or set `TESSERA_ADMIN_PROXY_KEY` itself. Never a command-line value: other
    /// users on the server can read every process's arguments.
    #[arg(long, env = "TESSERA_ADMIN_PROXY_KEY_FILE", global = true)]
    pub admin_proxy_key_file: Option<PathBuf>,

    /// Filled in by [`Config::prepare`] from the environment or the file above.
    #[arg(skip)]
    pub admin_proxy_key: Option<Secret>,

    /// Proxies whose `X-Forwarded-For` tessera believes, as addresses or CIDR ranges.
    /// Loopback by default, for Caddy on the same machine. Add a CDN's ranges only if it
    /// sits in front of Caddy and Caddy keeps its header.
    #[arg(
        long,
        env = "TESSERA_TRUSTED_PROXIES",
        value_delimiter = ',',
        default_value = "127.0.0.0/8,::1/128",
        global = true
    )]
    pub trusted_proxies: Vec<IpNet>,

    /// The only `https` redirect URIs OAuth clients may register (loopback is also
    /// allowed unless `TESSERA_OAUTH_LOOPBACK=false`; it covers Claude Code, Codex and
    /// Cursor). Others could pose as a
    /// known agent on the consent page and collect codes. The default is Claude's web
    /// callbacks and Google Antigravity's (app and Remote Agents); set it to your own
    /// list, or to an empty string for loopback clients only.
    #[arg(
        long,
        env = "TESSERA_OAUTH_REDIRECTS",
        value_delimiter = ',',
        default_value = DEFAULT_OAUTH_REDIRECTS,
        global = true
    )]
    pub oauth_redirects: Vec<String>,

    /// Let OAuth clients redirect to this computer (`http://127.0.0.1:<any port>`,
    /// `localhost`, `[::1]`), as local agents like Claude Code, Codex and Cursor do.
    /// Turn off (`false`) if only web agents (claude.ai, Antigravity) connect.
    #[arg(
        long,
        env = "TESSERA_OAUTH_LOOPBACK",
        default_value_t = true,
        action = clap::ArgAction::Set,
        global = true
    )]
    pub oauth_loopback: bool,

    /// The apps a browser session opens, as origins, e.g.
    /// `https://notes.example.com,https://files.example.com`. Sign-in only ever
    /// returns to these (or to the login site), and `/verify` refuses a session for
    /// any other host. Agent tokens and MCP servers don't need to be listed.
    #[arg(long, env = "TESSERA_APPS", value_delimiter = ',', global = true)]
    pub apps: Vec<Url>,

    /// MCP servers that OAuth clients may get tokens for, as origins, e.g.
    /// `https://mcp.example.com`. Other apps never accept OAuth tokens.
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

/// Claude (claude.ai and claude.com) and Google Antigravity (local app, then Remote
/// Agents), as each one documents its OAuth callback.
const DEFAULT_OAUTH_REDIRECTS: &str = "https://claude.ai/api/mcp/auth_callback,\
https://claude.com/api/mcp/auth_callback,\
https://antigravity.google/oauth-callback,\
https://antigravity.google.com/oauth/callback";

/// An address range such as `10.0.0.0/8`, or one address.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let bits = |ip: IpAddr| match ip.to_canonical() {
            IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
            IpAddr::V6(v6) => (u128::from(v6), 128),
        };
        let (net, net_len) = bits(self.addr);
        let (ip, ip_len) = bits(ip);
        let shift = net_len - u32::from(self.prefix);
        net_len == ip_len && (shift == 128 || net >> shift == ip >> shift)
    }
}

impl std::str::FromStr for IpNet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || format!("{s:?} is not an address or a range like 10.0.0.0/8");
        let (addr, prefix) = match s.trim().split_once('/') {
            Some((addr, len)) => (addr, Some(len)),
            None => (s.trim(), None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| bad())?;
        let addr = addr.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(len) => len.parse().ok().filter(|l| *l <= max).ok_or_else(bad)?,
            None => max,
        };
        Ok(Self { addr, prefix })
    }
}

/// A secret that never shows up in `{:?}` output or logs.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

const PROXY_KEY_ENV: &str = "TESSERA_ADMIN_PROXY_KEY";

impl Config {
    /// Finish the config after parsing: drop empty list entries, so an empty
    /// `TESSERA_OAUTH_REDIRECTS` means none, and read secrets from the environment or
    /// their files. A file must not be readable by other users, and the same secret
    /// may not come from both places.
    pub fn prepare(&mut self) -> anyhow::Result<()> {
        self.oauth_redirects.retain(|r| !r.is_empty());
        let from_env = std::env::var(PROXY_KEY_ENV).ok();
        self.admin_proxy_key = proxy_key(from_env, self.admin_proxy_key_file.as_deref())?;
        Ok(())
    }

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
            self.admin_proxy_key
                .as_ref()
                .is_some_and(|k| k.expose().len() >= 32),
            "set TESSERA_ADMIN_PROXY_KEY (or TESSERA_ADMIN_PROXY_KEY_FILE) to at least 32 random characters"
        );
        // Reachable from elsewhere, X-Forwarded-* could be forged straight at tessera.
        anyhow::ensure!(
            [self.listen, self.verify_listen, self.admin_listen]
                .iter()
                .all(|a| a.ip().is_loopback()),
            "TESSERA_LISTEN, TESSERA_VERIFY_LISTEN and TESSERA_ADMIN_LISTEN must be loopback; Caddy sits in front"
        );
        anyhow::ensure!(
            self.origin.origin() != self.admin_origin.origin(),
            "TESSERA_ORIGIN and TESSERA_ADMIN_ORIGIN must be different sites"
        );
        let domain = self.cookie_domain.as_deref().unwrap_or_default();
        let domain = domain.trim_start_matches('.');
        let covered = |url: &Url| url.host_str().is_some_and(|host| on_domain(host, domain));
        anyhow::ensure!(
            self.cookie_domain.is_some() && covered(&self.origin),
            "TESSERA_COOKIE_DOMAIN must be set and cover TESSERA_ORIGIN"
        );
        for app in &self.apps {
            anyhow::ensure!(
                app.scheme() == "https" && is_bare_origin(app),
                "TESSERA_APPS: {app} must be an https origin like https://notes.example.com, \
                 with no path"
            );
            anyhow::ensure!(
                covered(app),
                "TESSERA_APPS: {app} is outside TESSERA_COOKIE_DOMAIN, so the session can't reach it"
            );
            anyhow::ensure!(
                app.origin() != self.origin.origin() && app.origin() != self.admin_origin.origin(),
                "TESSERA_APPS: {app} is tessera's own site"
            );
        }
        // A bare top-level name or an address would hand the session to strangers' sites
        // (browsers refuse most of these anyway, so it would also just not work).
        anyhow::ensure!(
            domain.contains('.')
                && domain.parse::<std::net::IpAddr>().is_err()
                && domain
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'),
            "TESSERA_COOKIE_DOMAIN must be a lowercase domain you own, like example.com"
        );
        anyhow::ensure!(
            self.mcp_resources.iter().all(|u| u.scheme() == "https"),
            "TESSERA_MCP_RESOURCES must be https"
        );
        for uri in &self.oauth_redirects {
            anyhow::ensure!(
                Url::parse(uri).is_ok_and(|u| u.scheme() == "https"
                    && u.host_str().is_some()
                    && u.fragment().is_none()
                    && u.username().is_empty()
                    && u.password().is_none()),
                "TESSERA_OAUTH_REDIRECTS: {uri} must be a full https URL with no #fragment"
            );
        }
        anyhow::ensure!(
            self.oauth_loopback
                || !self.oauth_redirects.is_empty()
                || self.mcp_resources.is_empty(),
            "TESSERA_OAUTH_LOOPBACK=false with an empty TESSERA_OAUTH_REDIRECTS leaves no way for \
             an MCP client to connect; allow one, or leave TESSERA_MCP_RESOURCES empty"
        );
        anyhow::ensure!(
            self.tailscale.is_absolute(),
            "TESSERA_TAILSCALE must be an absolute path"
        );
        Ok(())
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|net| net.contains(ip))
    }

    pub fn secure_cookies(&self) -> bool {
        self.origin.scheme() == "https"
    }

    /// May the browser be sent to `url` after login? Only to the login site itself or
    /// one of [`Config::apps`], and never a URL carrying credentials.
    pub fn allows_return_to(&self, url: &Url) -> bool {
        (url.origin() == self.origin.origin() || self.is_app(url))
            && url.username().is_empty()
            && url.password().is_none()
    }

    /// Is `url` on one of [`Config::apps`]?
    pub fn is_app(&self, url: &Url) -> bool {
        let origin = url.origin();
        origin.is_tuple() && self.apps.iter().any(|app| app.origin() == origin)
    }
}

/// `host` is `domain` or one of its subdomains.
fn on_domain(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|sub| sub.ends_with('.'))
}

/// Scheme, host and maybe a port: nothing a browser would treat as part of a page.
fn is_bare_origin(url: &Url) -> bool {
    url.host_str().is_some()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

/// The admin proxy key from the environment value or the key file, but not both.
fn proxy_key(
    from_env: Option<String>,
    file: Option<&std::path::Path>,
) -> anyhow::Result<Option<Secret>> {
    match (from_env.filter(|v| !v.is_empty()), file) {
        (Some(_), Some(_)) => {
            anyhow::bail!("set TESSERA_ADMIN_PROXY_KEY or TESSERA_ADMIN_PROXY_KEY_FILE, not both")
        }
        (Some(key), None) => Ok(Some(Secret::new(key))),
        (None, Some(path)) => read_secret_file(path).map(Some),
        (None, None) => Ok(None),
    }
}

/// The secret in `path`, without a trailing newline. Refuses a file that other users
/// on the server could read.
fn read_secret_file(path: &std::path::Path) -> anyhow::Result<Secret> {
    use anyhow::Context;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("reading {}", path.display()))?
            .permissions()
            .mode();
        anyhow::ensure!(
            mode & 0o077 == 0,
            "{} must not be readable by other users (chmod 600)",
            path.display()
        );
    }
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(Secret::new(raw.trim_end_matches(['\r', '\n'])))
}

#[cfg(test)]
impl Config {
    /// Production-like settings for tests: `https://auth.example.com`.
    pub fn for_tests() -> Self {
        Self::for_tests_at("https://auth.example.com", Some("example.com"))
    }

    pub fn for_tests_at(origin: &str, cookie_domain: Option<&str>) -> Self {
        Self {
            listen: "127.0.0.1:7000".parse().unwrap(),
            verify_listen: "127.0.0.1:7001".parse().unwrap(),
            db: "tessera.db".into(),
            rp_id: "example.com".into(),
            origin: origin.parse().unwrap(),
            cookie_domain: cookie_domain.map(Into::into),
            admin_listen: "127.0.0.1:7002".parse().unwrap(),
            admin_origin: "https://admin.example.com".parse().unwrap(),
            admin_login: Some("owner@example.com".into()),
            admin_proxy_key_file: None,
            admin_proxy_key: Some(Secret::new("k".repeat(32))),
            oauth_redirects: vec!["https://claude.ai/api/mcp/auth_callback".into()],
            oauth_loopback: true,
            trusted_proxies: vec!["127.0.0.0/8".parse().unwrap(), "::1".parse().unwrap()],
            apps: vec!["https://app.example.com".parse().unwrap()],
            mcp_resources: vec!["https://mcp.example.com".parse().unwrap()],
            tailscale: "/usr/bin/tailscale".into(),
            dev: false,
            user_name: "owner".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temporary key file, removed when dropped.
    struct KeyFile(PathBuf);

    impl Drop for KeyFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn key_file(contents: &str, mode: u32) -> KeyFile {
        let path = std::env::temp_dir().join(format!(
            "tessera-key-{}-{}",
            std::process::id(),
            crate::crypto::random_token()
        ));
        std::fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
        KeyFile(path)
    }

    #[test]
    fn test_settings_pass_the_check() {
        Config::for_tests().check().unwrap();
    }

    #[test]
    fn check_refuses_weak_settings() {
        let refused = |change: fn(&mut Config)| {
            let mut cfg = Config::for_tests();
            change(&mut cfg);
            cfg.check().is_err()
        };
        assert!(refused(|c| c.admin_origin = c.origin.clone()));
        assert!(refused(
            |c| c.apps = vec!["http://app.example.com".parse().unwrap()]
        ));
        assert!(refused(
            |c| c.apps = vec!["https://app.example.com/x".parse().unwrap()]
        ));
        assert!(refused(
            |c| c.apps = vec!["https://app.other.example".parse().unwrap()]
        ));
        assert!(refused(|c| c.apps = vec![c.origin.clone()]));
        assert!(refused(|c| c.apps = vec![c.admin_origin.clone()]));
        assert!(refused(|c| c.listen = "0.0.0.0:7000".parse().unwrap()));
        assert!(refused(
            |c| c.verify_listen = "0.0.0.0:7001".parse().unwrap()
        ));
        assert!(refused(|c| c.admin_listen = "[::]:7002".parse().unwrap()));
        assert!(refused(|c| c.cookie_domain = Some("com".into())));
        assert!(refused(|c| c.cookie_domain = Some("Example.com".into())));
        assert!(refused(|c| c.oauth_redirects = vec!["https://".into()]));
        assert!(refused(|c| {
            c.oauth_redirects = vec!["https://a.example/cb#x".into()];
        }));
        assert!(refused(|c| {
            c.oauth_redirects = vec!["http://a.example/cb".into()];
        }));
        assert!(refused(|c| {
            c.oauth_loopback = false;
            c.oauth_redirects.clear();
        }));
        // Without MCP servers, OAuth is unused and nothing needs to connect.
        assert!(!refused(|c| {
            c.oauth_loopback = false;
            c.oauth_redirects.clear();
            c.mcp_resources.clear();
        }));
    }

    #[test]
    fn ip_ranges() {
        let net = |s: &str| s.parse::<IpNet>().unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(net("127.0.0.0/8").contains(ip("127.9.9.9")));
        assert!(net("127.0.0.0/8").contains(ip("::ffff:127.0.0.1")));
        assert!(!net("127.0.0.0/8").contains(ip("128.0.0.1")));
        assert!(net("::1/128").contains(ip("::1")));
        assert!(!net("::1/128").contains(ip("::2")));
        assert!(net("10.1.2.3").contains(ip("10.1.2.3")));
        assert!(!net("10.1.2.3").contains(ip("10.1.2.4")));
        assert!(net("0.0.0.0/0").contains(ip("8.8.8.8")));
        assert!(!net("0.0.0.0/0").contains(ip("::8")));
        assert!(net("2001:db8::/32").contains(ip("2001:db8:1::5")));
        for bad in ["", "10.0.0.0/33", "::/129", "10.0.0.0/x", "example.com"] {
            assert!(bad.parse::<IpNet>().is_err(), "{bad}");
        }
    }

    #[test]
    fn default_redirects() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["tessera", "serve"]).unwrap();
        assert_eq!(
            cli.config.oauth_redirects,
            [
                "https://claude.ai/api/mcp/auth_callback",
                "https://claude.com/api/mcp/auth_callback",
                "https://antigravity.google/oauth-callback",
                "https://antigravity.google.com/oauth/callback",
            ]
        );
    }

    #[test]
    fn empty_redirects_mean_loopback_only() {
        use clap::Parser;
        let mut cli = Cli::try_parse_from(["tessera", "--oauth-redirects", "", "serve"]).unwrap();
        cli.config.prepare().unwrap();
        assert!(cli.config.oauth_redirects.is_empty());
    }

    #[test]
    fn secret_never_prints() {
        let cfg = Config::for_tests();
        let shown = format!("{cfg:?}");
        assert!(!shown.contains(&"k".repeat(32)));
        assert!(shown.contains("[redacted]"));
    }

    #[test]
    fn proxy_key_from_env() {
        let key = proxy_key(Some("x".repeat(40)), None).unwrap().unwrap();
        assert_eq!(key.expose(), "x".repeat(40));
        assert!(proxy_key(Some(String::new()), None).unwrap().is_none());
        assert!(proxy_key(None, None).unwrap().is_none());
    }

    #[test]
    fn proxy_key_from_file_drops_newline() {
        let file = key_file(&format!("{}\n", "y".repeat(40)), 0o600);
        let key = proxy_key(None, Some(&file.0)).unwrap().unwrap();
        assert_eq!(key.expose(), "y".repeat(40));
    }

    #[test]
    fn proxy_key_not_both() {
        let file = key_file(&"y".repeat(40), 0o600);
        assert!(proxy_key(Some("x".repeat(40)), Some(&file.0)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn proxy_key_file_must_be_private() {
        let file = key_file(&"y".repeat(40), 0o644);
        let err = proxy_key(None, Some(&file.0)).unwrap_err().to_string();
        assert!(err.contains("chmod 600"), "{err}");
    }
}
