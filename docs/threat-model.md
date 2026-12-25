# Threat model

What tessera protects, from whom, and what it relies on. tessera is for one owner:
one person, the devices that hold their passkeys, and the agents they allow.

## What it protects

- **Your apps**, behind Caddy's `forward_auth`: only you, or an agent you allowed,
  gets a request through, and the app learns which by the `X-Tessera-*` headers.
- **The ways in**: passkeys, browser sessions, agent tokens and OAuth grants, all
  managed on the admin site.

## Who it defends against

| Attacker | Can | tessera's answer |
|---|---|---|
| Anyone on the internet | Reach the login site, the OAuth endpoints and your apps through Caddy | Passkeys only: no password to guess, phish or reuse. WebAuthn checks the origin, so a look-alike site can't relay a sign-in. Unauthenticated routes are rate-limited per client (30 a minute) and pending ceremonies are capped. `/verify` isn't on any public site. |
| A phishing page | Get you to open links or click buttons | Sign-in is bound to your domain by WebAuthn. Sign-in only returns to the login site or an app in `TESSERA_APPS`. The OAuth consent page names the client and its redirect, redirects are limited to loopback or a list of exact addresses (Claude's and Antigravity's by default), which only you can add to, with a passkey, and the page can't be framed. |
| Another site under your domain | Read or set cookies for the parent domain | Every cookie is host-only (`__Host-`): the login site's, and one per app. A cookie for one app doesn't open another. Cross-site and same-site writes from other sites are refused. |
| Someone with a stolen token | Call one app with it | Tokens work for one app origin (scheme, host and port), `read` or `read-write`, at most 365 days, and are stored only as SHA-256 hashes. Revoking is instant. Any OAuth refresh token used again more than 30 seconds after it was swapped revokes the whole connection (a second use within 30 seconds is two racing refreshes and is only refused). |
| Someone with a stolen session cookie | Approve an OAuth connection for their own client | Allowing a connection needs a passkey used in the last ten minutes, not just a session. |
| Anyone on the internet, admin site without Tailscale | Reach the admin site | Every request behind the page needs a passkey sign-in from the last 10 minutes (`HttpOnly`, `SameSite=Strict`, `__Host-` cookie, kept only in memory and checked against the passkey table each time). Sign-in is rate-limited. Changes need the `Origin` of the admin site. Signing out anywhere ends it. |
| A device on your tailnet that isn't you, admin site on Tailscale | Reach the admin site | tessera asks `tailscale whois` who's calling and admits only `TESSERA_ADMIN_LOGIN`, never tagged devices or the server itself. Adding or removing a passkey, making a token and adding an allowed app need a passkey used in the last five minutes; revoking a token, removing an allowed app, ending a session and ending a connection don't, so you can always cut access quickly. |
| Another process on the server, not root | Talk to loopback ports | On Tailscale, the admin site needs the proxy key that only Caddy sends; without it, a passkey sign-in, the same as from outside. Apps must check the headers came through Caddy by listening on `127.0.0.1` only; see "Assumptions". |

## Assumptions

tessera is only as safe as these:

- **Caddy is configured as in [`deploy/Caddyfile`](../deploy/Caddyfile).** It strips the
  client's own `X-Tessera-*` headers before asking tessera, never proxies a public site to
  `/verify` (port 7001), and has its admin API off.
- **Apps listen on `127.0.0.1` only and trust only Caddy.** The headers prove nothing to
  a request that reaches the app directly.
- **MCP servers honour `X-Tessera-Scope: read`.** MCP sends every call as a `POST`, so
  tessera can't tell reads from writes there.
- **Root on the server is yours.** Root can read the database, the proxy key and every
  app. Running `tessera setup` on the server is the proof of ownership, by design.
- **Tailscale is trustworthy**, when the admin site is on it. Its identity answers
  decide who reaches the admin site.
- **Your passkey devices are yours.** Anyone who can unlock one can sign in.

## What tessera stores

SQLite, in one file the `tessera` user owns (mode 0700 directory). Passkey public keys,
never private keys. Sessions, tokens, OAuth codes and grants, enroll links and sign-in
hand-off codes only as SHA-256 hashes. An audit log of sign-ins, changes and refusals,
with client IPs. Back the file up like any credential store.

## Known limits

- **A web app you allow is trusted with its address.** Whoever controls that return
  address gets the code when you press Allow, so add only an address you copied from the
  app itself. Addresses match exactly, with no wildcards: a shared host such as Google's
  would otherwise let any of its users' apps in.
- **One owner.** There are no accounts, so any passkey on the install is you.
- **Sign-in hand-off codes** travel in a URL to `/.tessera/callback` and may land in
  Caddy's access log. Each works once, for one app, for 60 seconds, and only while the
  session that made it lasts.
- **`SameSite=Lax` cookies** are sent on top-level `GET` navigations from other sites.
  Apps should keep `GET` free of side effects; tessera refuses cross-site writes, and
  refuses frames, embeds and fetches from other sites (sibling subdomains included)
  when the browser sends Fetch Metadata. Old browsers that don't are protected only by
  the app's own `frame-ancestors`.
- **No recovery codes**, by choice. Losing every device means running `tessera setup`
  on the server.
- **An admin sign-in can't be ended early from another device** except by signing out
  of the login site, "Sign out everywhere", or restarting tessera. It lasts 10 minutes
  at most.
