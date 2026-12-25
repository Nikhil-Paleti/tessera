use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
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
    /// new one after losing every device. Prints the link and a QR code of it. It works
    /// once, for 15 minutes, and making a new link cancels the last.
    #[command(visible_alias = "enroll")]
    Setup {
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

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnOff {
    On,
    Off,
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

    /// WebAuthn relying-party ID: `example.com` on a server, a `.localhost` name such as
    /// `tessera.localhost` with `--dev`.
    #[arg(
        long,
        env = "TESSERA_RP_ID",
        default_value = "tessera.localhost",
        global = true
    )]
    pub rp_id: String,

    /// Public origin of the login page, e.g. `https://auth.example.com`.
    #[arg(
        long,
        env = "TESSERA_ORIGIN",
        default_value = "http://tessera.localhost:7000",
        global = true
    )]
    pub origin: Url,

    /// No longer used: every cookie is host-only now. Read only to warn that it's set.
    #[arg(long, env = "TESSERA_COOKIE_DOMAIN", global = true, hide = true)]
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
        default_value = "http://admin.tessera.localhost:7002",
        global = true
    )]
    pub admin_origin: Url,

    /// The Tailscale login allowed into the admin site (the `LoginName` from `tailscale whois`).
    /// Unset: Tailscale isn't used for the admin site.
    #[arg(long, env = "TESSERA_ADMIN_LOGIN", global = true)]
    pub admin_login: Option<String>,

    /// Who may open the admin site. `on`: only `TESSERA_ADMIN_LOGIN`'s own tailnet
    /// devices. `off`: any device, after signing in with a passkey. Unset: `on` when
    /// `TESSERA_ADMIN_LOGIN` is set (so an upgrade never opens the admin site), else `off`.
    #[arg(long, env = "TESSERA_ADMIN_TAILSCALE", global = true)]
    pub admin_tailscale: Option<OnOff>,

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
    /// list, or to an empty string for loopback clients only. Apps added or removed on
    /// the admin site win over this.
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

    /// One machine with no DNS names: `.localhost` names over plain http. Everything
    /// else, the admin site's passkey sign-in included, works as on a server.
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

    /// Is the admin site for the owner's tailnet devices only (`true`), or for any
    /// device after a passkey sign-in (`false`)? Dev always uses the passkey sign-in:
    /// a local-caller shortcut would let anything that reaches the port in, such as a
    /// forwarded port on a shared machine.
    pub fn admin_via_tailscale(&self) -> bool {
        if self.dev {
            return false;
        }
        match self.admin_tailscale {
            Some(OnOff::On) => true,
            Some(OnOff::Off) => false,
            None => self.admin_login.is_some(),
        }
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
                is_localhost_name(&self.rp_id),
                "--dev needs TESSERA_RP_ID to be a name under .localhost, such as \
                 tessera.localhost (browsers won't let pages on sub-names of plain \
                 `localhost` use its passkeys)"
            );
            anyhow::ensure!(
                self.admin_tailscale != Some(OnOff::On),
                "--dev signs in to the admin site with a passkey: unset TESSERA_ADMIN_TAILSCALE"
            );
        } else {
            anyhow::ensure!(
                self.rp_id != "localhost" && !self.rp_id.ends_with(".localhost"),
                "set TESSERA_RP_ID to your domain (or pass --dev to run on .localhost names)"
            );
        }
        anyhow::ensure!(
            self.serves(&self.origin) && self.serves(&self.admin_origin),
            "TESSERA_ORIGIN and TESSERA_ADMIN_ORIGIN must be https{}",
            self.http_note()
        );
        if self.admin_via_tailscale() {
            anyhow::ensure!(
                self.admin_login.is_some(),
                "set TESSERA_ADMIN_LOGIN, or TESSERA_ADMIN_TAILSCALE=off to sign in to the admin \
                 site with a passkey instead"
            );
            anyhow::ensure!(
                self.admin_proxy_key
                    .as_ref()
                    .is_some_and(|k| k.expose().len() >= 32),
                "set TESSERA_ADMIN_PROXY_KEY (or TESSERA_ADMIN_PROXY_KEY_FILE) to at least 32 random characters"
            );
            anyhow::ensure!(
                self.tailscale.is_absolute(),
                "TESSERA_TAILSCALE must be an absolute path"
            );
        }
        // Reachable from elsewhere, X-Forwarded-* could be forged straight at tessera.
        anyhow::ensure!(
            [self.listen, self.verify_listen, self.admin_listen]
                .iter()
                .all(|a| a.ip().is_loopback()),
            "TESSERA_LISTEN, TESSERA_VERIFY_LISTEN and TESSERA_ADMIN_LISTEN must be loopback; Caddy sits in front"
        );
        // Browsers scope cookies by host, not port: two sites on one host would share
        // tessera's cookies.
        anyhow::ensure!(
            self.origin.host_str() != self.admin_origin.host_str(),
            "TESSERA_ORIGIN and TESSERA_ADMIN_ORIGIN must be different hosts"
        );
        let own_host = |u: &Url| {
            u.host_str() == self.origin.host_str() || u.host_str() == self.admin_origin.host_str()
        };
        for app in &self.apps {
            anyhow::ensure!(
                self.serves(app) && is_bare_origin(app),
                "TESSERA_APPS: {app} must be an https origin like https://notes.example.com, \
                 with no path{}",
                self.http_note()
            );
            anyhow::ensure!(
                !own_host(app),
                "TESSERA_APPS: {app} is on tessera's own host, so it would get tessera's cookies"
            );
        }
        anyhow::ensure!(
            self.mcp_resources.iter().all(|u| self.serves(u)),
            "TESSERA_MCP_RESOURCES must be https{}",
            self.http_note()
        );
        // Over plain http, tessera's cookies can't use `__Host-`, so a site under the
        // passkey name could set a `Domain=` cookie that tessera's sites would read.
        if self.dev {
            let under_rp = |u: &Url| {
                u.host_str()
                    .and_then(|h| h.strip_suffix(self.rp_id.as_str()))
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            };
            for u in self.apps.iter().chain(&self.mcp_resources) {
                anyhow::ensure!(
                    !under_rp(u),
                    "{u} is under {}, tessera's own name: put it on a name of its own, such \
                     as http://notes.localhost:8080, so it can't set cookies for tessera's sites",
                    self.rp_id
                );
            }
        }
        for uri in &self.mcp_resources {
            anyhow::ensure!(
                !own_host(uri),
                "TESSERA_MCP_RESOURCES: {uri} is on tessera's own host, so it would get tessera's cookies"
            );
        }
        for uri in &self.oauth_redirects {
            anyhow::ensure!(
                is_web_callback(uri),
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
        Ok(())
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|net| net.contains(ip))
    }

    /// May a site of tessera's, or an app behind it, live at `url`? https always; with
    /// `--dev`, plain http too, but only on a `.localhost` name, which browsers keep on
    /// this machine and treat as secure.
    pub fn serves(&self, url: &Url) -> bool {
        url.scheme() == "https"
            || (self.dev && url.scheme() == "http" && url.host_str().is_some_and(is_localhost_name))
    }

    fn http_note(&self) -> &'static str {
        if self.dev {
            " (or http on a .localhost name)"
        } else {
            ""
        }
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

/// `something.localhost`: a name browsers resolve to this machine on their own.
fn is_localhost_name(host: &str) -> bool {
    host.strip_suffix(".localhost")
        .is_some_and(|name| !name.is_empty() && !name.starts_with('.') && !name.ends_with('.'))
}

/// A full `https` address a web app can take an OAuth answer at: no fragment, no login.
pub fn is_web_callback(uri: &str) -> bool {
    Url::parse(uri).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str().is_some()
            && u.fragment().is_none()
            && u.username().is_empty()
            && u.password().is_none()
    })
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
/// on the server could read. A file from systemd's `LoadCredential=` may be readable by
/// its group: only the service itself can reach the directory it is in.
fn read_secret_file(path: &std::path::Path) -> anyhow::Result<Secret> {
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY").map(std::path::PathBuf::from);
    read_secret_file_in(path, credentials.as_deref())
}

/// [`read_secret_file`], with systemd's credentials directory passed in.
fn read_secret_file_in(
    path: &std::path::Path,
    credentials: Option<&std::path::Path>,
) -> anyhow::Result<Secret> {
    use anyhow::Context;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("reading {}", path.display()))?
            .permissions()
            .mode();
        let from_systemd = credentials.is_some_and(|dir| {
            matches!(
                (dir.canonicalize(), path.canonicalize()),
                (Ok(dir), Ok(file)) if file.parent() == Some(dir.as_path())
            )
        });
        let others = if from_systemd { 0o007 } else { 0o077 };
        anyhow::ensure!(
            mode & others == 0,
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
        Self::for_tests_at("https://auth.example.com")
    }

    pub fn for_tests_at(origin: &str) -> Self {
        Self {
            listen: "127.0.0.1:7000".parse().unwrap(),
            verify_listen: "127.0.0.1:7001".parse().unwrap(),
            db: "tessera.db".into(),
            rp_id: "example.com".into(),
            origin: origin.parse().unwrap(),
            cookie_domain: None,
            admin_listen: "127.0.0.1:7002".parse().unwrap(),
            admin_origin: "https://admin.example.com".parse().unwrap(),
            admin_login: Some("owner@example.com".into()),
            admin_tailscale: None,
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
    fn admin_tailscale_defaults_to_on_when_a_login_is_set() {
        let mut cfg = Config::for_tests();
        assert!(cfg.admin_via_tailscale());
        cfg.admin_tailscale = Some(OnOff::Off);
        assert!(!cfg.admin_via_tailscale());
        // Off needs neither the Tailscale login nor Caddy's admin key.
        cfg.admin_login = None;
        cfg.admin_proxy_key = None;
        cfg.tailscale = "tailscale".into();
        cfg.check().unwrap();
        // A new install without a login signs in with a passkey.
        cfg.admin_tailscale = None;
        assert!(!cfg.admin_via_tailscale());
        cfg.check().unwrap();
        // On, it needs both, as before.
        cfg.admin_tailscale = Some(OnOff::On);
        assert!(cfg.check().is_err());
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
        assert!(refused(|c| c.apps = vec![c.origin.clone()]));
        assert!(refused(|c| c.apps = vec![c.admin_origin.clone()]));
        // Another port on tessera's host still gets its cookies.
        assert!(refused(
            |c| c.apps = vec!["https://auth.example.com:8443".parse().unwrap()]
        ));
        assert!(refused(
            |c| c.admin_origin = "https://auth.example.com:8443".parse().unwrap()
        ));
        assert!(refused(
            |c| c.mcp_resources = vec!["https://admin.example.com:9000/mcp".parse().unwrap()]
        ));
        // Apps no longer need to share a domain with tessera: each has its own cookie.
        assert!(!refused(|c| {
            c.apps = vec!["https://app.other.example".parse().unwrap()];
        }));
        assert!(refused(|c| c.listen = "0.0.0.0:7000".parse().unwrap()));
        assert!(refused(
            |c| c.verify_listen = "0.0.0.0:7001".parse().unwrap()
        ));
        assert!(refused(|c| c.admin_listen = "[::]:7002".parse().unwrap()));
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

    /// `tessera --dev serve` with nothing else set.
    fn dev_defaults() -> Config {
        use clap::Parser;
        let mut cli = Cli::try_parse_from(["tessera", "--dev", "serve"]).unwrap();
        cli.config.prepare().unwrap();
        cli.config
    }

    #[test]
    fn dev_defaults_pass_the_check() {
        let cfg = dev_defaults();
        cfg.check().unwrap();
        assert_eq!(cfg.rp_id, "tessera.localhost");
        assert_eq!(cfg.origin.as_str(), "http://tessera.localhost:7000/");
        assert_eq!(
            cfg.admin_origin.as_str(),
            "http://admin.tessera.localhost:7002/"
        );
        assert!(!cfg.secure_cookies());
        // The same names without --dev are refused: a server needs its own domain.
        let mut prod = cfg.clone();
        prod.dev = false;
        assert!(prod.check().is_err());
    }

    #[test]
    fn dev_checks_like_production() {
        let refused = |change: fn(&mut Config)| {
            let mut cfg = dev_defaults();
            change(&mut cfg);
            cfg.check().is_err()
        };
        // Browsers refuse passkeys for plain `localhost` on its sub-names.
        assert!(refused(|c| c.rp_id = "localhost".into()));
        assert!(refused(|c| c.rp_id = ".localhost".into()));
        // Plain http only on .localhost names, which browsers keep on this machine.
        assert!(refused(
            |c| c.origin = "http://127.0.0.1:7000".parse().unwrap()
        ));
        assert!(refused(
            |c| c.origin = "http://localhost:7000".parse().unwrap()
        ));
        assert!(refused(
            |c| c.apps = vec!["http://app.example.com:8080".parse().unwrap()]
        ));
        assert!(refused(
            |c| c.apps = vec!["http://localhost:8080".parse().unwrap()]
        ));
        assert!(refused(
            |c| c.mcp_resources = vec!["http://mcp.example.com".parse().unwrap()]
        ));
        // The checks --dev used to skip.
        assert!(refused(
            |c| c.admin_origin = "http://tessera.localhost:7002".parse().unwrap()
        ));
        assert!(refused(
            |c| c.apps = vec!["http://tessera.localhost:8080".parse().unwrap()]
        ));
        assert!(refused(
            |c| c.apps = vec!["http://slate.localhost:8080/x".parse().unwrap()]
        ));
        assert!(refused(|c| c.listen = "0.0.0.0:7000".parse().unwrap()));
        assert!(refused(|c| {
            c.oauth_redirects = vec!["http://a.example/cb".into()];
        }));
        assert!(refused(|c| c.admin_tailscale = Some(OnOff::On)));
        // Apps stay off tessera's name: over http there's no `__Host-` to stop them
        // setting cookies for it.
        assert!(refused(
            |c| c.apps = vec!["http://slate.tessera.localhost:7443".parse().unwrap()]
        ));
        assert!(refused(|c| {
            c.mcp_resources = vec!["http://mcp.tessera.localhost:7443/mcp".parse().unwrap()]
        }));
        // An app on its own .localhost name, over http, is fine.
        assert!(!refused(|c| {
            c.apps = vec!["http://slate.localhost:7443".parse().unwrap()];
            c.mcp_resources = vec!["http://slate.localhost:7443/mcp".parse().unwrap()];
        }));
    }

    #[test]
    fn production_refuses_localhost_names() {
        let mut cfg = Config::for_tests();
        cfg.rp_id = "tessera.localhost".into();
        cfg.origin = "https://tessera.localhost".parse().unwrap();
        cfg.admin_origin = "https://admin.tessera.localhost".parse().unwrap();
        assert!(cfg.check().is_err());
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

    /// systemd's `LoadCredential=` hands the key over with mode 0440.
    #[cfg(unix)]
    #[test]
    fn a_systemd_credential_may_be_group_readable() {
        let file = key_file(&"y".repeat(40), 0o440);
        let dir = file.0.parent().unwrap();
        assert!(read_secret_file_in(&file.0, Some(dir)).is_ok());
        assert!(read_secret_file_in(&file.0, Some(&dir.join("elsewhere"))).is_err());
        assert!(read_secret_file_in(&file.0, None).is_err());
        let open = key_file(&"y".repeat(40), 0o444);
        assert!(read_secret_file_in(&open.0, open.0.parent()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn proxy_key_file_must_be_private() {
        let file = key_file(&"y".repeat(40), 0o644);
        let err = proxy_key(None, Some(&file.0)).unwrap_err().to_string();
        assert!(err.contains("chmod 600"), "{err}");
    }
}
