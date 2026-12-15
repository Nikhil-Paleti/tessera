# Security policy

tessera guards access to other people's servers, so security reports come first.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this
repository (<https://github.com/Nikhil-Paleti/tessera/security/advisories/new>). Don't
open a public issue for anything that could be exploited.

Include what you found, how to reproduce it, and what an attacker gains. You'll get an
answer within a week. Once a fix is out, the advisory is published with credit to you
unless you'd rather stay anonymous.

## Supported versions

Only the latest release gets security fixes. tessera is single-owner software you run
yourself; upgrade by installing the new binary and restarting (see
[`deploy/`](deploy/README.md)).

## Scope

In scope: anything in this repository, including the example Caddyfile and systemd
unit, where following them as written leaves an install open.

Out of scope: a server whose root account is already compromised; apps that listen on
a public interface or skip Caddy; Caddy, Tailscale or browser bugs themselves (report
those upstream, though we'd like to hear if tessera should guard against one).

[`docs/threat-model.md`](docs/threat-model.md) explains what tessera defends against
and what it assumes.
