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

    /// The only `https` redirect URIs OAuth clients may register (loopback is always
    /// allowed, which covers Claude Code, Codex and Cursor). Others could pose as a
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
            self.listen.ip().is_loopback() && self.admin_listen.ip().is_loopback(),
            "TESSERA_LISTEN and TESSERA_ADMIN_LISTEN must be loopback; Caddy sits in front"
        );
        anyhow::ensure!(
            self.origin.origin() != self.admin_origin.origin(),
            "TESSERA_ORIGIN and TESSERA_ADMIN_ORIGIN must be different sites"
        );
        anyhow::ensure!(
            self.cookie_domain.is_some() && self.allows_return_to(&self.origin),
            "TESSERA_COOKIE_DOMAIN must be set and cover TESSERA_ORIGIN"
        );
        let domain = self.cookie_domain.as_deref().unwrap_or_default();
        let domain = domain.trim_start_matches('.');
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
        assert!(refused(|c| c.cookie_domain = Some("com".into())));
        assert!(refused(|c| c.cookie_domain = Some("Example.com".into())));
        assert!(refused(|c| c.oauth_redirects = vec!["https://".into()]));
        assert!(refused(|c| {
            c.oauth_redirects = vec!["https://a.example/cb#x".into()];
        }));
        assert!(refused(|c| {
            c.oauth_redirects = vec!["http://a.example/cb".into()];
        }));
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
