# tessera

**Passkey-only sign-in for the apps you host yourself.**<br />
One Rust binary and a SQLite file that sit behind Caddy. No passwords, no email codes, nothing to phish.

```mermaid
flowchart LR
    B[Browser or agent] --> C[Caddy]
    C -- "signed in?" --> T[tessera]
    T -- "yes" --> C
    C --> A[Your app]
```

## Why tessera

- **Passkeys only.** Your phone or laptop signs you in. There is no password to guess or leak.
- **One login for all your apps.** Put any app behind Caddy's `forward_auth` and it's protected.
- **Agents on your terms.** Give scripts a token for one app, `read` or `read-write`, and revoke it at any time.
- **MCP ready.** Claude, Codex and other MCP clients can connect to your MCP servers after you sign in and allow them.
- **Admin behind a passkey.** Passkeys, tokens and connected apps are managed on an admin site that asks for a passkey, or that only your Tailscale devices can reach.
- **For one owner.** You and your devices. There are no accounts or sign-ups.

## Try it locally

You need Rust 1.94 or newer.

```sh
git clone https://github.com/Nikhil-Paleti/tessera.git && cd tessera
cargo run -- --dev serve
```

1. In a second terminal, run `cargo run -- --dev setup --name laptop` and open the link it prints.
2. Add a passkey, then sign in with it at http://tessera.localhost:7000/login.
3. The admin site is at http://admin.tessera.localhost:7002 and asks for the same passkey.

Chrome, Edge and Firefox find `.localhost` names on their own. Safari needs them in
`/etc/hosts`: see [docs/one-machine.md](docs/one-machine.md).

## Put it on a server

tessera runs behind Caddy. Settings are environment variables. The minimum, with the login site on `auth`, the admin site on `admin` and your app on `notes`:

```sh
TESSERA_DB=/var/lib/tessera/tessera.db
TESSERA_RP_ID=example.com
TESSERA_ORIGIN=https://auth.example.com
TESSERA_APPS=https://notes.example.com
TESSERA_ADMIN_ORIGIN=https://admin.example.com
TESSERA_ADMIN_TAILSCALE=off
```

The admin site then asks for a passkey. To keep it on your tailnet instead, set `TESSERA_ADMIN_LOGIN` to your Tailscale login and an admin proxy key; see [how it works](docs/how-it-works.md#admin-site).

Then protect an app in your Caddyfile, using the snippets from [`deploy/Caddyfile`](deploy/Caddyfile):

```
notes.example.com {
	import tessera
	reverse_proxy 127.0.0.1:8001 {
		import tessera_headers
		header_up Cookie "(^|;\s*)__Host-tessera_app=[^;]*(;\s*)?" "$1"
		header_up -Authorization
	}
}
```

Add your first passkey on the server:

```sh
tessera setup --name "Laptop"
```

It prints a one-time link and a QR code of it. Open the link on the device that will hold the passkey, or scan the code with your phone, within 15 minutes. If you ever lose every device, run it again.

tessera won't start with unsafe settings, and the error names the one to fix. The [deploy guide](deploy/README.md) has every step, the full Caddyfile and a systemd unit.

## Docs

- [How it works](docs/how-it-works.md): ports, the headers your apps get, cookies, agent tokens, MCP, the admin site and recovery.
- [Settings](docs/config.md): every environment variable.
- [One machine, no DNS names](docs/one-machine.md): `.localhost` names, Safari, SSH from a laptop, agents on other hosts, what still differs from a server, and why one shared name is refused.
- [Deploying](deploy/README.md): a full server setup with Caddy, Tailscale and systemd.
- [Threat model](docs/threat-model.md): what tessera protects, from whom, and what it relies on.
- [Changelog](CHANGELOG.md), with upgrade steps.

## Contributing

Run `cargo test` before a pull request. [CONTRIBUTING.md](CONTRIBUTING.md) has the checks CI runs. Report security problems through [SECURITY.md](SECURITY.md), never in a public issue.

## Licence

[AGPL-3.0](LICENSE). Run, change and share tessera freely. If you run a changed version that other people use over a network, share your changes with them.
