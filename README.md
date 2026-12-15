# tessera

Passkey-only login for your apps on `*.example.com`. Rust, single binary, SQLite.

## Run locally

```
cargo run -- --dev serve
```

- Admin site: http://localhost:7002. Add a passkey there (with `--dev`, this machine is trusted).
- Login site: http://localhost:7000/login. Sign in with that passkey.

## Settings

| Env var | Default | Production |
|---|---|---|
| `TESSERA_LISTEN` | `127.0.0.1:7000` | same |
| `TESSERA_VERIFY_LISTEN` | `127.0.0.1:7001` | same |
| `TESSERA_DB` | `tessera.db` | `/var/lib/tessera/tessera.db` |
| `TESSERA_RP_ID` | `localhost` | `example.com` |
| `TESSERA_ORIGIN` | `http://localhost:7000` | `https://auth.example.com` |
| `TESSERA_APPS` | unset | `https://notes.example.com` (comma-separated); the only sites a session opens; they needn't share a domain |
| `TESSERA_ADMIN_LISTEN` | `127.0.0.1:7002` | same |
| `TESSERA_ADMIN_ORIGIN` | `http://localhost:7002` | `https://admin.example.com` |
| `TESSERA_ADMIN_LOGIN` | unset | your Tailscale login (`tailscale whois`) |
| `TESSERA_ADMIN_PROXY_KEY` | unset | 32+ random characters, also given to Caddy |
| `TESSERA_ADMIN_PROXY_KEY_FILE` | unset | Or read the key from this file (`chmod 600`); never pass it as a flag |
| `TESSERA_MCP_RESOURCES` | unset | `https://mcp.example.com` (comma-separated) |
| `TESSERA_OAUTH_REDIRECTS` | Claude's and Antigravity's callbacks | same (empty for loopback clients only) |
| `TESSERA_OAUTH_LOOPBACK` | `true` | `true` (`false` if only web agents connect) |
| `TESSERA_TRUSTED_PROXIES` | `127.0.0.0/8,::1/128` | same; proxies whose `X-Forwarded-For` is believed |
| `TESSERA_DEV` | unset | unset (`--dev` for local development only) |
| `TESSERA_USER_NAME` | `owner` | your name (plain ASCII) |
| `TESSERA_TAILSCALE` | `/usr/bin/tailscale` | `command -v tailscale` |

In production tessera refuses to start unless all three listen addresses are loopback,
every app is a bare https origin, MCP resources and OAuth redirects are https, and
the admin key is set. The error names the setting.

## MCP servers (Claude connectors)

tessera is the OAuth server for MCP clients: discovery, client registration, PKCE,
and tokens bound to one MCP server. Each MCP host sends its OAuth metadata path to
tessera and checks every other request with `/verify/mcp`:

```
mcp.example.com {
	handle /.well-known/oauth-protected-resource* {
		reverse_proxy 127.0.0.1:7000
	}
	handle {
		route {
			# Drop any identity headers the client sent, then ask tessera.
			request_header -X-Tessera-*
			request_header -X_Tessera_*
			forward_auth 127.0.0.1:7001 {
				uri /verify/mcp
				copy_headers X-Tessera-User X-Tessera-Via X-Tessera-Token X-Tessera-Scope
			}
		}
		reverse_proxy 127.0.0.1:8100 {
			# The MCP server never needs the OAuth token itself.
			header_up -Authorization
		}
	}
}
```

List every MCP host in `TESSERA_MCP_RESOURCES`; OAuth tokens work on those hosts only.
Add `https://mcp.example.com/mcp` as a connector in Claude; it will send you to
tessera to sign in with your passkey and allow it. Approved apps are listed, and can be
disconnected, on the admin site.

Only click Allow on tessera's consent page right after you clicked Connect in Claude
yourself. A link someone sends you leads to the same real page, and allowing it would
connect *their* Claude account to your server.

## Admin site

Caddy serves the admin site on the Tailscale IP only,
and tessera checks with `tailscale whois` that the caller is `TESSERA_ADMIN_LOGIN`.
It refuses the server's own node and tagged devices.

Adding or removing a passkey and making a token also need a passkey, used within the
last five minutes, so a device that is merely on your tailnet can't grant access.

## First passkey, and losing every device

Run this on the server, as the user tessera runs as:

```sh
tessera enroll --name "Laptop"
```

It prints a one-time link, `https://auth.example.com/enroll#…`. Open it on the device
that will hold the passkey within 15 minutes. The link works once: opening it uses it
up, even if you cancel the passkey prompt, and making a new link cancels the last.
Being able to run the command on the server is the proof that the install is yours, so
the same command is the way back in after losing every device. To remove a lost
device's passkey, use `tessera passkeys list` and `tessera passkeys remove <id>`.

Sign-in doesn't ask for a user name, and the login page never lists your passkeys:
the browser offers whichever passkey it holds for this site. That needs a passkey the
device stores itself. Phone and laptop passkeys (iCloud Keychain, Google Password
Manager, Windows Hello, 1Password) always are; tessera asks hardware security keys to
store theirs too. A security key added before this, without storing one, can't sign
in: remove it and add it again.

Caddy proves a request came through it with a shared key; without it, any process on the
server could claim any client IP. Keep the key in root-only files (`chmod 600`) for both
Caddy and tessera:

```
admin.example.com {
	bind <tailscale IP>
	reverse_proxy 127.0.0.1:7002 {
		header_up X-Tessera-Admin-Key {env.TESSERA_ADMIN_PROXY_KEY}
	}
}
```

### Tailscale access rule

By default every device on the tailnet can reach every port on the server. Tag the
server (`tailscale up --advertise-tags=tag:server`) and limit it to your own devices, on
HTTPS (the admin site) and SSH only. In the Tailscale admin console, under Access
controls, merge this into the policy (keep any `ssh` section you already have, and add a
`tag:server` rule to it if you use Tailscale SSH there):

```
"tagOwners": {
	"tag:server": ["autogroup:admin"],
},
"acls": [
	// Your devices can still reach each other.
	{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]},
	// Only you can reach the server, and only on HTTPS and SSH.
	{"action": "accept", "src": ["autogroup:owner"], "dst": ["tag:server:443,22"]},
],
```

Tagging also means the server no longer counts as one of your devices, so `tailscale
whois` of the server itself answers `tagged-devices`.

## Put an app behind tessera (Caddy)

```
(tessera) {
	# `route` keeps this order: drop the client's own identity headers, then ask tessera.
	route {
		request_header -X-Tessera-*
		request_header -X_Tessera_*
		forward_auth 127.0.0.1:7001 {
			uri /verify
			copy_headers X-Tessera-User X-Tessera-Via X-Tessera-Token X-Tessera-Scope
		}
	}
}

app.example.com {
	# Listed in TESSERA_APPS.
	import tessera
	reverse_proxy 127.0.0.1:8001 {
		# tessera's cookie for this app; the app itself never needs it.
		header_up Cookie "(^|;\s*)__Host-tessera_app=[^;]*(;\s*)?" "$1"
	}
}
```

- Apps trust only the exact `X-Tessera-User` and `X-Tessera-Via` headers. Caddy drops
  any the client sent (including `X_Tessera_*`, which CGI and PHP read the same way), and
  tessera always sets all four, or refuses.
- An app must listen on `127.0.0.1` only. The headers prove nothing to a request that
  skips Caddy, so anything else on the server that can reach the app's port (another
  container, a process tricked into fetching a URL) could claim to be you.
- `/verify` and `/verify/mcp` answer only on `TESSERA_VERIFY_LISTEN` (port 7001), which
  no public site proxies to. The login site on 7000 doesn't have them, so nobody on the
  internet can ask tessera to judge a cookie or token. Never point a site's
  `reverse_proxy` at 7001.

- Each app gets its own cookie, `__Host-tessera_app`: host-only, `Secure`, `HttpOnly`,
  `SameSite=Lax`, so it never reaches another site, and one app can't use or plant
  another's. The login site keeps its own (`__Host-tessera_session`), which no app
  sees. The first time a signed-in browser opens an app, tessera sends it through
  the login site and back to `https://<app>/.tessera/callback?code=…`, which `/verify`
  answers itself: the one-time code (60 seconds) sets the app's cookie and the browser
  lands on the page it asked for. That path is tessera's on every app. Signing out, or
  removing the passkey, ends every app's cookie too.
- A session opens only the apps in `TESSERA_APPS`, and sign-in only ever returns to
  those. Any other site behind `import tessera` refuses browsers with `403`; agent
  tokens still work there, since each is made for one host.

Signed in: the request goes through with `X-Tessera-User` set. Signed out: browsers are
sent to the login page and come back afterwards; API clients get `401`.

Agents (n8n, scripts) send a token made on the admin site:

```
Authorization: Bearer tsr_…
```

A token works for one app only (its host name), is `read` (GET/HEAD/OPTIONS) or
`read-write`, and stops working the moment it is revoked.

## Server setup

- **Caddy admin API off.** By default any local process can rewrite Caddy's config on
  `localhost:2019`, and read the admin key from it. In the global options:

  ```
  {
  	admin off
  }
  ```

  (Reload then means restarting Caddy. Or use `admin unix//run/caddy/admin.sock|0600`.)
- **Files.** tessera runs as its own user. `/var/lib/tessera` is owned by it, `chmod 700`;
  the env file holding `TESSERA_ADMIN_PROXY_KEY` is `chmod 600`.
- **Recovery commands** (`tessera passkeys …`) run as that user with the same
  `TESSERA_DB` (`sudo -u tessera env TESSERA_DB=/var/lib/tessera/tessera.db tessera
  passkeys list`). They never create a database, and print which file they opened.
- **Passkey prompts.** Only approve one you just started. tessera asks for a passkey to
  sign in, to add a passkey, and to confirm changes on the admin site, and nowhere else.
- **First check after deploying:** sign in, add a second passkey on the admin site, make
  a token, connect Claude. If a step fails, `journalctl -u tessera` says why.

## Tests

```
cargo test
```
