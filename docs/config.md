# Configuration

tessera reads its settings from environment variables (each also has a `--flag` of
the same name, except secrets). The deploy example keeps them in
`/etc/tessera/tessera.env`; see [`deploy/`](../deploy/README.md).

## Sites and listeners

| Variable | Default | What it is |
|---|---|---|
| `TESSERA_ORIGIN` | `http://tessera.localhost:7000` | Public origin of the login site, e.g. `https://auth.example.com`. |
| `TESSERA_ADMIN_ORIGIN` | `http://admin.tessera.localhost:7002` | Public origin of the admin site, e.g. `https://admin.example.com`. Must differ from the login site. |
| `TESSERA_RP_ID` | `tessera.localhost` | WebAuthn relying-party ID: your domain, e.g. `example.com`. With `--dev`, a name under `.localhost` that the login and admin names sit under. Passkeys are bound to it, so changing it later makes every passkey stop working. |
| `TESSERA_LISTEN` | `127.0.0.1:7000` | Login site and OAuth endpoints. Caddy proxies the login site here. |
| `TESSERA_VERIFY_LISTEN` | `127.0.0.1:7001` | `/verify` and `/verify/mcp`, for Caddy's `forward_auth` only. Never proxy a public site here. |
| `TESSERA_ADMIN_LISTEN` | `127.0.0.1:7002` | Admin site. Caddy serves it on your Tailscale IP only. |
| `TESSERA_TRUSTED_PROXIES` | `127.0.0.0/8,::1/128` | Proxies whose `X-Forwarded-For` is believed, as addresses or CIDR ranges. Add a CDN's ranges only if it sits in front of Caddy and Caddy keeps its header. |

## Apps and agents

| Variable | Default | What it is |
|---|---|---|
| `TESSERA_APPS` | unset | Comma-separated origins, e.g. `https://notes.example.com,https://files.example.com`. The only sites a browser session opens, and the only places sign-in returns to. Each gets its own cookie, so they needn't share a domain. Agent tokens and MCP servers don't need to be listed. |
| `TESSERA_MCP_RESOURCES` | unset | Comma-separated origins of MCP servers that OAuth clients may get tokens for, e.g. `https://mcp.example.com`. Other sites never accept OAuth tokens. |
| `TESSERA_OAUTH_REDIRECTS` | Claude's and Google Antigravity's web callbacks | The only `https` redirect URIs an OAuth client may register. Any other could pose as a known agent on the consent page. Set your own comma-separated list, or an empty string to allow loopback clients only. This is where the admin site's "Allowed apps" starts: adding or removing an app there needs no restart and wins over this setting. |
| `TESSERA_OAUTH_LOOPBACK` | `true` | Let OAuth clients redirect to this computer (`http://127.0.0.1:<port>`, `localhost`, `[::1]`), as Claude Code, Codex and Cursor do. Set `false` if only web agents connect. |

## Admin site

| Variable | Default | What it is |
|---|---|---|
| `TESSERA_ADMIN_TAILSCALE` | `on` if `TESSERA_ADMIN_LOGIN` is set, else `off`; always `off` with `--dev` | `on`: only your Tailscale login's devices reach the admin site, as before. `off`: any device can open it, and it asks for one of your passkeys first. An admin sign-in lasts 10 minutes, and changing who can get in also needs a passkey used in the last 5. Restarting tessera, signing out of the login site, or "sign out everywhere" ends it. |
| `TESSERA_ADMIN_LOGIN` | unset | With Tailscale on: the Tailscale login allowed into the admin site, the `LoginName` that `tailscale whois <your device's IP>` shows. |
| `TESSERA_ADMIN_PROXY_KEY_FILE` | unset | With Tailscale on: file holding the key Caddy adds to every admin request as `X-Tessera-Admin-Key`: at least 32 random characters, `chmod 600` (tessera refuses a file others can read). A systemd credential is ideal. |
| `TESSERA_ADMIN_PROXY_KEY` | unset | The same key in the environment, instead of the file. Not both. There is no command-line flag for it, because every user on the server can read a process's arguments. |
| `TESSERA_TAILSCALE` | `/usr/bin/tailscale` | The `tailscale` binary, by absolute path so `PATH` can't swap it. If Tailscale isn't running, tessera still starts and your apps work; only the admin site stays closed until it is, and the log says so. |

## Other

| Variable | Default | What it is |
|---|---|---|
| `TESSERA_DB` | `tessera.db` | SQLite database file, e.g. `/var/lib/tessera/tessera.db`. Only `tessera serve` creates it; recovery commands refuse a missing file. |
| `TESSERA_USER_NAME` | `owner` | Your name, sent to apps as `X-Tessera-User` and shown in the passkey picker. Plain ASCII. |
| `TESSERA_DEV` | unset | `--dev`: one machine with no DNS names. The sites live on `.localhost` names over plain http, and every other check works as on a server: separate names for the login site, the admin site and each app, loopback listeners, https for OAuth redirects. Plain `localhost` and IP addresses are refused, because every site on them would share cookies. The admin site still asks for a passkey, the same as `TESSERA_ADMIN_TAILSCALE=off`, so a forwarded port on a shared machine opens nothing. Add your first passkey with `tessera --dev setup --name <device>`. |
| `RUST_LOG` | `tessera=info` | Log level, e.g. `tessera=debug`. tessera's own logs never hold secrets, cookies or tokens; keep other crates at `info`. |
| `TESSERA_COOKIE_DOMAIN` | unset | No longer used: every cookie is host-only. tessera warns if it's set. |

## What tessera refuses

Outside `--dev`, tessera won't start unless:

- `TESSERA_RP_ID` is set, and both origins are https and different sites;
- all three listen addresses are loopback (Caddy sits in front);
- with the admin site on Tailscale, `TESSERA_ADMIN_LOGIN` is set and the admin proxy
  key is at least 32 characters;
- every app is a bare https origin (no path) and isn't one of tessera's own sites;
- MCP resources and OAuth redirects are https (redirects with no `#fragment`);
- an MCP client has some way to connect, if MCP resources are listed;
- with the admin site on Tailscale, `TESSERA_TAILSCALE` is an absolute path.

The error names the setting to fix.

## Limits that aren't settings

- Agent tokens and OAuth grants last at most 365 days.
- OAuth access tokens last an hour; refresh tokens rotate on every use, and an OAuth
  grant unused for 90 days ends.
- A sign-in hand-off code lasts 60 seconds; an enroll link 15 minutes.
- Adding or removing a passkey, making a token and adding an allowed app need a passkey
  used in the last five minutes.
- At most 50 apps can be added under "Allowed apps", each address at most 512 characters.
