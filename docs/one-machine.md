# One machine, no DNS names

tessera is built for a server with its own domain: a login site, an admin site and
each app on a name of its own, with HTTPS. This page is for the other case: one
computer you use, perhaps reached from a laptop over SSH, with no names you control
and no certificates. It covers how `--dev` does that, what still differs from a
server, and why tessera refuses the setup that looks easiest: everything on one
shared name.

## Why `.localhost` names

A passkey is tied to a domain (`TESSERA_RP_ID`), and browsers only let a page use
passkeys from a secure origin. Without a domain and a certificate, that leaves names
ending in `.localhost`: browsers keep them on this machine and treat them as secure
even over plain http. An IP address can't hold a passkey, and any other name needs
HTTPS with a certificate the browser trusts.

Plain `localhost` would work for one site, but not for several: browsers keep
cookies by name, not port, so every site on `localhost` would share them. And
browsers won't let a page on `admin.localhost` use a passkey made for `localhost`.
So `--dev` puts everything under one name of its own, `tessera.localhost`:

| Site | Address |
| --- | --- |
| Login | http://tessera.localhost:7000 |
| Admin | http://admin.tessera.localhost:7002 |
| Passkeys | made for `tessera.localhost` |

Start it, then add your first passkey from a second terminal and open the link it
prints:

```sh
tessera --dev serve
tessera --dev setup --name laptop
```

The admin site asks for that passkey, with the same 10-minute sign-in as on a server.

## Safari needs the names in /etc/hosts

Chrome, Edge and Firefox find any `.localhost` name on their own. Safari doesn't: add
every name you use, one per line or several on one line (no wildcards), then clear the
DNS cache:

```sh
echo '127.0.0.1 tessera.localhost admin.tessera.localhost slate.localhost' | sudo tee -a /etc/hosts
sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
```

Add each app's name to that line too.

## Apps

Give each app its own `.localhost` name and port, and list it in `TESSERA_APPS`:

```sh
TESSERA_APPS=http://slate.localhost:7443 tessera --dev serve
```

Keep apps off `tessera.localhost` and its sub-names: `--dev` refuses
`slate.tessera.localhost`. Over plain http tessera's cookies can't use the `__Host-`
prefix that stops a sibling site from setting cookies for them, so apps live under a
different name instead.

## From a laptop over SSH

Forward the ports, keeping their numbers, then open http://tessera.localhost:7000 on
the laptop:

```sh
ssh -L 7000:127.0.0.1:7000 -L 7002:127.0.0.1:7002 -L 7443:127.0.0.1:7443 desk.example.com
```

The laptop's browser resolves the `.localhost` names to itself, and SSH carries them
to the desk. tessera checks the full address, port included, so the numbers must
match. Safari on the laptop needs the /etc/hosts line there.

## Cookies

Each site's cookies are host-only: the login site's go back to `tessera.localhost`
only, the admin site's to `admin.tessera.localhost` only. Other ports you open on
plain `localhost`, or on other names, never get them, so a port forwarded in from
another machine (a remote dev box, a container host) can't read your session.

One rule follows from cookies ignoring ports: open nothing but tessera on
`tessera.localhost` and `admin.tessera.localhost`, on any port. Whatever answered
there would get tessera's cookies.

## Agents on other machines

Agents (scripts, n8n, coding agents on other hosts) never need a passkey or a
cookie. Make each one a token on the admin site and have it send:

```
Authorization: Bearer tsr_…
```

to the app, through the Caddy `forward_auth` setup in
[how it works](how-it-works.md#put-an-app-behind-tessera). A token is for one app's
full address, port included: a token for `http://slate.localhost:7443` works nowhere
else. Make it `read` where you can, and revoke it on the admin site when the agent is
done.

## What still differs from a server

`--dev` runs every check a server does: separate names for the login site, the admin
site and each app, apps and MCP servers off tessera's names, loopback listeners,
https-only OAuth redirects, the admin site's passkey sign-in. What's left is what
plain http forces:

| | Server | `--dev` |
| --- | --- | --- |
| Scheme | https only | http too, but only on `.localhost` names |
| Passkey name | your domain; `.localhost` refused | a name under `.localhost` |
| Cookies | `__Host-` names with `Secure` | plain names, no `Secure` (browsers refuse both on http) |
| HSTS | sent | not sent (it means nothing over http) |
| Apps under tessera's name | allowed (`__Host-` protects tessera's cookies) | refused |
| Admin site on Tailscale | optional | off: always the passkey sign-in |

## Why one shared name for everything is refused

It's tempting to put the login site, the admin site and the apps on one name, one
port each: `desk.example.com:7000`, `:7002`, `:8080`. tessera refuses to start that
way, with errors like:

- `TESSERA_ORIGIN and TESSERA_ADMIN_ORIGIN must be different hosts`
- `TESSERA_APPS: … is on tessera's own host, so it would get tessera's cookies`

Cookies ignore ports, so every app on that name would receive your login session and
admin session, and one compromised or careless app could act as you on all the others
and on the admin site. Separate names keep each app's cookie to itself.

## Moving to real names later

Get a domain, give the login site, the admin site and each app a name of its own, and
follow [Put it on a server](../README.md#put-it-on-a-server). Passkeys are tied to
`TESSERA_RP_ID`, so the ones made for `tessera.localhost` won't work there: add new
ones with `tessera setup --name <device>` on the server, and make new agent tokens for
the apps' new addresses.
