# Changelog

## Unreleased

### Added

- `tessera setup` prints the one-time passkey link and a QR code of it, so you can open
  it on the same device or scan it with a phone. `tessera enroll` still works as
  another name for it.
- `TESSERA_ADMIN_TAILSCALE=off` opens the admin site to any device, behind a passkey
  sign-in that lasts 10 minutes. Tailscale is then not needed at all. Unset, it is `on`
  whenever `TESSERA_ADMIN_LOGIN` is set, so an upgrade changes nothing.
- Signing out of the login site, or "sign out everywhere" on the admin site, also ends
  admin-site sign-ins.
- The admin page asks for a passkey when the admin site isn't on Tailscale, shows which
  passkey you signed in with, and has a Sign out button. When the 10 minutes run out,
  it asks again.
- When a sign-in link from an app fails, a browser now gets a page that says what
  happened and what to do, not raw JSON. That covers a bad or expired link, a sign-in
  that is too old and too many tries. Programs still get the same JSON.
- A guide for running tessera on one machine with no DNS names:
  [docs/one-machine.md](docs/one-machine.md).
- When an app asks for a return address tessera doesn't allow, `journalctl -u tessera`
  now shows the address, so you can see what to add under "Allowed apps".
- The admin page lists the AI apps on the web that may connect, under "Allowed apps". You
  add one with its name, its exact return address and your passkey, or remove one, with no
  restart. The addresses in `TESSERA_OAUTH_REDIRECTS` are in the list too, and removing one
  there wins over the setting. An app you remove keeps its connections until you end them
  under "Connected apps".
- Releases on GitHub have a ready-made program for x86_64 Linux, with its SHA-256, so you
  can install tessera without Rust.

### Changed

- `/healthz` answers `{"ok":true}` as JSON, not the word `ok`. Change any check of yours
  that compares the whole answer.
- Every page (sign-in, home, consent, passkey setup, sign-out, admin) now uses mica
  0.23.12's Material 3 colors and fonts (Google Sans Flex, and Roboto Flex on phones)
  and follows the system's light or dark setting. The pages work the same; only the look
  changed. mica's files are a pinned copy under `static/mica`, served from
  `/static/mica/0.23.12/`.
- The sign-in, home, consent, passkey setup and sign-out pages have mica's Material 3
  layout and buttons. On the consent page, the warnings about who is asking now come
  before the Allow and Deny buttons.
- tessera has a new logo, a green and orange padlock, in the browser tab and on every
  page. On an iPhone's home screen it is a white padlock on a green tile.
- The admin page has mica's Material 3 sections and rounded lists, and on a phone its top
  bar and long rows fit the screen.
- The admin forms use mica's text fields, with the label inside, and segmented buttons,
  and the field for a passkey's name has a label.
- The admin page asks before removing or signing out in its own dialog, not the browser's
  pop-up.
- Messages on the admin page, such as "Passkey added.", show at the bottom of the screen,
  so you see them wherever you've scrolled.
- Browsers keep mica's fonts and tokens instead of downloading them on every page. Their
  address holds mica's version, so an upgrade still brings the new ones.
- `--dev` now runs on `.localhost` names: the login site at
  `http://tessera.localhost:7000`, the admin site at `http://admin.tessera.localhost:7002`
  and passkeys for `tessera.localhost`. Each site and app has its own name, so their
  cookies stay apart the way they do on a server. `--dev` also runs every check a
  server does: separate names, loopback listeners, apps and MCP servers on their own
  names, https OAuth redirects. Plain http is allowed only on `.localhost` names, and
  `TESSERA_RP_ID=localhost` is refused, because browsers won't use a `localhost`
  passkey on its sub-names.
- With `--dev`, apps and MCP servers can't be under tessera's passkey name (for
  example `slate.tessera.localhost`): give each its own name, such as
  `http://slate.localhost:7443`. Over plain http tessera's cookies can't use the
  `__Host-` prefix, so a site under that name could set cookies tessera's sites read.

- `--dev` no longer lets anything on the machine into the admin site. It asks for a
  passkey, as with `TESSERA_ADMIN_TAILSCALE=off`, so a program on the machine or a
  port forwarded in from elsewhere can't use it without you. `--dev` with
  `TESSERA_ADMIN_TAILSCALE=on` is refused.

- An agent token is now for one app's full address, port included:
  `https://app.example.com` and `https://app.example.com:8443` are different apps, and
  so are `http` and `https`. On the admin site, `app.example.com` still works and means
  `https://app.example.com`. Tokens made before this are for `https://<their host>` on
  the default port only.

### Removed

- The Inter font and `/static/inter.woff2`; pages use mica's fonts instead.
- The warning about `TESSERA_COOKIE_DOMAIN`, a setting without effect since the first
  public version. If you still have it, you can delete the line.

### Fixed

- Gemini can register. It sends six return addresses at once, and tessera took five at
  most and only if all were allowed. tessera now takes up to ten, registers those that
  are allowed and leaves out the rest. If none is allowed, it still refuses.
- Allow and Deny now work for apps whose return address sends the browser on to another
  site. Chrome stopped those at the approval page, so the buttons did nothing. tessera
  now answers with a short page of its own that goes back to the app.
- Signing out from an app now works. Apps send the browser to the login site's
  `/logout` with a plain link, and tessera only took a form post there, so the session
  stayed and the app signed you straight back in. `GET /logout` now shows a "Sign out
  of every app?" page whose button ends the login session and every app's cookie. An
  optional `next` (one of `TESSERA_APPS`) brings the browser back to that app's sign-in.
- Signing out now ends every app, also when you had used your passkey again in the same
  browser, as approving an app often asks. The earlier sign-in used to stay behind with
  the apps it had opened. Press "Sign out all" on the admin page once after upgrading, to
  end any left from before.
- With the admin site on Tailscale, tessera now starts when Tailscale is down or logged
  out. Before, it refused to start at all, and then you couldn't sign in to any app. Only
  the admin site stays closed until Tailscale answers.
- With `TESSERA_ADMIN_TAILSCALE=off`, the admin site's sign-in works like the login
  site's: it says nothing about your passkeys, and other people's requests can't interrupt
  yours. A security key that can't sign in on the login site can't sign in here either.
- Removing a passkey ends what it was signed in to on the admin site for good, also when
  you add another passkey straight away.
- "Activity" on the admin page always has room for your own sign-ins and changes. Failed
  tries by others take at most ten of its lines. Failed admin sign-ins now also count
  towards the 1,000 failures tessera keeps.
- The example Caddy setup sets tessera's headers again just before a request leaves for
  your app, so an app always gets all four. Needs an edit to your Caddyfile, see below.
- You can go back to an older tessera after an upgrade that changed the database. This
  works from this version on; older ones still refuse to start and need the backup.
- An AI app's connection now ends when any refresh token it has already swapped is used
  again. Before, only the latest one counted.
- Connecting an AI app again replaces its old connection in one step, so an error halfway
  no longer leaves it with none.
- tessera forgets an AI app without a connection after a day, not after ten minutes, so
  an app you were slow to allow can still connect.
- tessera accepts the admin proxy key the way some systemd versions hand it over, readable
  by the service's group, and `tessera.service` says which lines to remove without a key.
- An IPv4 address written as IPv6 (`::ffff:203.0.113.5`) counts as that IPv4 address.
  Before, all of them counted as one visitor and shared its limits.

### Upgrading

- No setting changes needed: with `TESSERA_ADMIN_LOGIN` set, the admin site stays on
  Tailscale exactly as before.
- To open the admin site to any device behind a passkey instead: set
  `TESSERA_ADMIN_TAILSCALE=off` and restart tessera; in the Caddyfile's admin site,
  remove the `bind <tailscale IP>` line and the `header_up X-Tessera-Admin-Key` line
  and restart Caddy; point the admin site's DNS record at the server's public IP. You
  can then remove `TESSERA_ADMIN_LOGIN` and the admin proxy key.
- With `--dev` on the old `localhost` defaults: the new defaults need no settings. If
  you set `TESSERA_ORIGIN`, `TESSERA_ADMIN_ORIGIN`, `TESSERA_RP_ID` or `TESSERA_APPS`
  to `localhost` addresses, change them to `.localhost` names (for example
  `http://slate.localhost:7443`). Passkeys made for `localhost` stop working:
  add a new one with `tessera --dev setup --name <device>`, and remove the old one on
  the admin site. In Safari, add the names to `/etc/hosts` first (see
  docs/one-machine.md).
- With `--dev`: add your first passkey with `tessera --dev setup --name <device>` and
  open the link; the admin site then asks for it. Unset `TESSERA_ADMIN_TAILSCALE` if
  you had set it to `on`.
- Agent tokens: nothing to do if your apps are on https at the default port, which is
  how Caddy serves them. A token used on another port or over plain http stops working;
  make a new one on the admin site with the app's full address (for example
  `https://app.example.com:8443`). No database migration.
- Point an app's sign-out link at `https://<login site>/logout`,
  for slate `SLATE_SIGN_OUT_URL=https://<login site>/logout?next=https://<slate>/`.
- In your Caddyfile, add the `(tessera_headers)` block from `deploy/Caddyfile`, put
  `import tessera_headers` first in the `reverse_proxy` of every app and MCP server that
  tessera guards, then run `caddy validate` and restart Caddy.

## 2e84603 (Dec 15, 2026)

The first public version. If you ran tessera before this, read "Upgrading" below.

### Added

- `tessera enroll`: a one-time, 15-minute link from the server adds a passkey, for the
  first passkey and for getting back in after losing every device.
- Each app in `TESSERA_APPS` gets its own host-only cookie through a one-time hand-off;
  apps no longer need to share a domain.
- Discoverable sign-in: no user name, and the login page never lists passkeys.
- OAuth connections have a scope, `read` or `read-write`, like agent tokens.
- Google Antigravity's OAuth callbacks are allowed by default, next to Claude's.
- Rate limits on sign-in and OAuth endpoints; caps on tokens and OAuth approvals (one
  year).
- `deploy/` examples, a configuration reference, a threat model, and a security policy.

### Changed

- `/verify` and `/verify/mcp` moved to their own loopback listener,
  `TESSERA_VERIFY_LISTEN` (default `127.0.0.1:7001`).
- `X-Forwarded-For` is read only from `TESSERA_TRUSTED_PROXIES`, right to left.
- The admin proxy key is read from the environment or a file only, never a flag.
- tessera refuses to start without Tailscale or with unsafe settings.
- `/verify` refuses a request that carries its own `X-Tessera-*` header in any mix of
  `-` and `_`.
- Allowing an OAuth connection needs a passkey used in the last ten minutes; the login
  page asks for it again if your sign-in is older.
- Another site, even a sibling subdomain, can link to an app but can no longer frame,
  embed or fetch it with your session (browsers that send Fetch Metadata).
- An OAuth code used twice ends its connection only within ten minutes of the approval;
  later it is just refused, so an old code found in a log can't cut you off.
- Licensed under AGPL-3.0-only.

### Removed

- `TESSERA_COOKIE_DOMAIN`: every cookie is host-only now.

### Upgrading

1. Back up the database.
2. Point Caddy's `forward_auth` at `127.0.0.1:7001` instead of 7000.
3. List every app in `TESSERA_APPS`, remove `TESSERA_COOKIE_DOMAIN`, and change each
   app's cookie strip line to the one in [`deploy/Caddyfile`](deploy/Caddyfile). Copy
   its two new `request_header` lines (`-X-Tessera_*`, `-X_Tessera-*`) and
   `header_up -Authorization` too.
4. Restart. Everyone is signed out once.
5. A hardware security key added before this release may not sign in on its own:
   remove it on the admin site and add it again. Phone and laptop passkeys keep working.
