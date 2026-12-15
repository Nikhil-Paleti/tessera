# One machine, no DNS names

tessera is built for a server with its own domain: a login site, an admin site and
each app on a name of its own, with HTTPS. This page is for the other case: one
computer you use, perhaps reached from a laptop over SSH, with no names you control
and no certificates. It covers what works, what to watch for, and why tessera
refuses the setup that looks easiest: everything on one shared name.

## Why localhost

A passkey is tied to a domain (`TESSERA_RP_ID`), and browsers only let a page use
passkeys from a secure origin. Without a domain and a certificate, that leaves one
choice: `localhost`, which browsers treat as secure even over plain http. An IP
address can't hold a passkey, and any other name needs HTTPS with a certificate the
browser trusts.

So run tessera in local mode:

```sh
tessera --dev serve
```

The login site is http://localhost:7000 and the admin site http://localhost:7002.
Add your first passkey from a second terminal, then open the link it prints:

```sh
tessera --dev setup --name laptop
```

The admin site asks for that passkey, with the same 10-minute sign-in as on a server,
so a program on the machine, or a port forwarded in from somewhere else, can't use it
without you.

## From a laptop over SSH

Forward both ports, then open http://localhost:7000 on the laptop:

```sh
ssh -L 7000:localhost:7000 -L 7002:localhost:7002 desk.example.com
```

The browser sees `localhost`, so passkeys work. tessera checks the full origin, port
included, so the forwarded ports must keep the same numbers.

## Cookies on localhost are shared across ports

Browsers keep cookies by host name, not by port. On `localhost` that means the login
site, the admin site and every other page you open at `http://localhost:<any port>`
in that browser get each other's cookies. tessera's cookies are `HttpOnly`, so a
page's scripts can't read them, but the program behind any localhost port you open
receives them, including your login session and, for 10 minutes after you sign in,
your admin session.

On a server, tessera refuses this setup (see below). On localhost it can't, because
every local site is on the same name. So:

- Use a separate browser profile for tessera, and open nothing else on localhost in it.
- In that profile, never open a port forwarded from another machine, such as a
  remote dev box or a container host: whatever runs there would get your cookies.

## Agents on other machines

Agents (scripts, n8n, coding agents on other hosts) never need a passkey or a
cookie. Make each one a token on the admin site and have it send:

```
Authorization: Bearer tsr_…
```

to the app, through the Caddy `forward_auth` setup in
[how it works](how-it-works.md#put-an-app-behind-tessera). Make it `read` where you
can, and revoke it on the admin site when the agent is done.

A token is tied to the app's host name, without the port. If several apps are served
on one shared name, for example a company-issued `desk.example.com` on different
ports, a token made for one of them works on all of them. Give each agent only what
it needs, and expect that limit.

## Why one shared name for everything is refused

It's tempting to put the login site, the admin site and the apps on one name, one
port each: `desk.example.com:7000`, `:7002`, `:8080`. tessera refuses to start that
way outside `--dev`, with errors like:

- `TESSERA_ORIGIN and TESSERA_ADMIN_ORIGIN must be different hosts`
- `TESSERA_APPS: … is on tessera's own host, so it would get tessera's cookies`

The reason is the same as on localhost: cookies ignore ports. Every app on that name
would receive your login session and admin session, so one compromised or careless
app could act as you on all the others and on the admin site. Separate names are
what keep each app's cookie to itself.

## Moving to real names later

Get a domain, give the login site, the admin site and each app a name of its own, and
follow [Put it on a server](../README.md#put-it-on-a-server). Passkeys are tied to
`TESSERA_RP_ID`, so the ones made for `localhost` won't work there: add new ones with
`tessera setup --name <device>` on the server.
