# tessera

Passkey-only sign-in for the apps you host yourself. tessera sits behind Caddy's
`forward_auth`: every request to one of your apps is checked first, and a browser that
isn't signed in is sent to tessera's login page, where a passkey is the only way in.
No passwords, no email codes, nothing to phish or leak. It's one Rust binary with a
SQLite file.

It also lets agents in, on your terms:

- **Tokens** for scripts and tools like n8n, each made for one app, `read` or
  `read-write`, revocable at once.
- **An OAuth server for MCP** (discovery, client registration, PKCE), so Claude and
  other MCP clients can connect to your MCP servers after you sign in and allow them.

tessera is for **one owner**: you, and the devices that hold your passkeys. There are
no user accounts, sign-ups or invites. Adding people is a possible future change, not
something it does today.

## How it works

```mermaid
sequenceDiagram
    participant B as Browser
    participant C as Caddy
    participant T as tessera
    participant A as Your app
    B->>C: GET https://app.example.com/notes
    C->>T: forward_auth /verify (port 7001)
    T-->>C: 303 to the login site (no app cookie yet)
    C-->>B: 303
    B->>T: auth.example.com/login, passkey sign-in
    T-->>B: on to app.example.com/.tessera/callback?code=…
    B->>C: GET /.tessera/callback?code=…
    C->>T: forward_auth /verify
    T-->>B: 303 to /notes, Set-Cookie __Host-tessera_app (via Caddy)
    B->>C: GET /notes with the app's cookie
    C->>T: forward_auth /verify
    T-->>C: 200, X-Tessera-User: owner
    C->>A: request + X-Tessera-* headers
    A-->>B: the page
```

Three listeners, all on loopback:

| Port | What | Who reaches it |
|---|---|---|
| 7000 | Login site, OAuth endpoints | the internet, through Caddy |
| 7001 | `/verify`, `/verify/mcp` | Caddy's `forward_auth` only |
| 7002 | Admin site: passkeys, tokens, sessions, connected apps | your tailnet, through Caddy |

The headers an app gets on every allowed request (tessera always sets all four, and
Caddy drops any the client sent):

| Header | Value |
|---|---|
| `X-Tessera-User` | `TESSERA_USER_NAME` |
| `X-Tessera-Via` | `session` (a browser), `token` (an agent token) or `oauth` (an MCP client) |
| `X-Tessera-Token` | the token's name, or the name the MCP client gave itself; `-` for a browser. A label for logs, not an identity: names aren't unique, and any client can call itself "Claude" |
| `X-Tessera-Scope` | `read` or `read-write` |

tessera enforces `read` itself for apps: a read token only gets `GET`, `HEAD` and
`OPTIONS` through. MCP sends every call as a `POST`, so on an MCP server tessera can't
tell reads from writes: **an MCP server must refuse writes when `X-Tessera-Scope` is
`read`.**

## Run locally

```
cargo run -- --dev serve
```

- Admin site: http://localhost:7002. Add a passkey there (with `--dev`, this machine is trusted).
- Login site: http://localhost:7000/login. Sign in with that passkey.

## Settings

Everything is an environment variable; [`docs/config.md`](docs/config.md) lists them
all. A production install sets at least:

```
TESSERA_DB=/var/lib/tessera/tessera.db
TESSERA_RP_ID=example.com
TESSERA_ORIGIN=https://auth.example.com
TESSERA_APPS=https://notes.example.com
TESSERA_ADMIN_ORIGIN=https://admin.example.com
TESSERA_ADMIN_LOGIN=you@example.com        # your Tailscale login
TESSERA_ADMIN_PROXY_KEY_FILE=/run/credentials/tessera.service/admin-proxy-key
```

tessera refuses to start on unsafe settings (a public listener, plain http, a short
admin key) and the error names the setting.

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
			request_header -X-Tessera_*
			request_header -X_Tessera-*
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
tessera to sign in with your passkey and allow it. tessera asks for the passkey even if
you're already signed in, unless you signed in within the last ten minutes, so a stolen
session cookie can't approve a connection. Approved apps are listed, and can be
disconnected, on the admin site.

Only click Allow on tessera's consent page right after you clicked Connect in Claude
yourself. A link someone sends you leads to the same real page, and allowing it would
connect *their* Claude account to your server.

## Admin site

Caddy serves the admin site on the Tailscale IP only,
and tessera checks with `tailscale whois` that the caller is `TESSERA_ADMIN_LOGIN`.
It refuses the server's own node and tagged devices. Any other device signed in to
Tailscale as you counts as you, so keep that login for devices you trust.

Adding or removing a passkey and making a token also need a passkey, used within the
last five minutes, so a device that is merely on your tailnet can't grant access.

## First passkey, and losing every device

Run this on the server, as the user tessera runs as:

```sh
tessera enroll --name "Laptop"
```

It prints a one-time link, `https://auth.example.com/enroll#…`. Open it on the device
that will hold the passkey within 15 minutes. The link works once: pressing the button
on its page uses it up, even if you cancel the passkey prompt, and making a new link
cancels the last. Anyone who gets the link first can add their own passkey, so open it
yourself and don't paste it anywhere else.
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

A complete example, with the login, admin and MCP sites, a systemd unit and setup
steps, is in [`deploy/`](deploy/README.md).

```
(tessera) {
	# `route` keeps this order: drop the client's own identity headers, then ask tessera.
	route {
		request_header -X-Tessera-*
		request_header -X_Tessera_*
		request_header -X-Tessera_*
		request_header -X_Tessera-*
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
		# tessera's cookie for this app, and an agent's tessera token: the app never needs them.
		header_up Cookie "(^|;\s*)__Host-tessera_app=[^;]*(;\s*)?" "$1"
		header_up -Authorization
	}
}
```

- Apps trust only the exact `X-Tessera-User` and `X-Tessera-Via` headers. Caddy drops
  any the client sent, in every mix of `-` and `_` (CGI, PHP and WSGI read them the same
  way), and tessera always sets all four, or refuses a request that still carries one.
- An app that takes its own `Authorization` header can keep it by leaving out
  `header_up -Authorization`; otherwise drop it, so agent tokens never reach the app.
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

## Licence

[AGPL-3.0](LICENSE). You can run, change and share tessera freely. If you run a
changed version that other people use over a network, the AGPL asks you to offer them
your changed source.
