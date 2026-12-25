# Deploying tessera

Examples for one Linux server running Caddy and Tailscale. Replace `example.com`
with your domain throughout.

| File | Goes to |
|---|---|
| `tessera.service` | `/etc/systemd/system/tessera.service` |
| `tessera.env.example` | `/etc/tessera/tessera.env` |
| `Caddyfile` | `/etc/caddy/Caddyfile` |
| `caddy.conf` | `/etc/systemd/system/caddy.service.d/tessera.conf` |

## Steps

1. Build and install the binary:

   ```sh
   cargo build --release --locked
   sudo install -m 755 target/release/tessera /usr/local/bin/tessera
   ```

   Or download `tessera-x86_64-linux-musl` and its `.sha256` from
   [Releases](https://github.com/Nikhil-Paleti/tessera/releases), check it with
   `sha256sum -c tessera-x86_64-linux-musl.sha256` and install that.

2. Make a system user for it:

   ```sh
   sudo useradd --system --home-dir /var/lib/tessera --shell /usr/sbin/nologin tessera
   ```

3. Make the admin proxy key, once, and give the same key to Caddy:

   ```sh
   sudo install -d -m 700 /etc/tessera
   key=$(openssl rand -hex 32)
   printf '%s\n' "$key" | sudo tee /etc/tessera/admin-proxy-key >/dev/null
   printf 'TESSERA_ADMIN_PROXY_KEY=%s\n' "$key" | sudo tee /etc/caddy/tessera.env >/dev/null
   sudo chmod 600 /etc/tessera/admin-proxy-key /etc/caddy/tessera.env
   unset key
   ```

4. Copy the env file and fill it in: `sudo install -m 600 tessera.env.example
   /etc/tessera/tessera.env`, then edit it.

5. Copy the unit and the Caddy drop-in, then start tessera:

   ```sh
   sudo install -m 644 tessera.service /etc/systemd/system/
   sudo install -d /etc/systemd/system/caddy.service.d
   sudo install -m 644 caddy.conf /etc/systemd/system/caddy.service.d/tessera.conf
   sudo systemctl daemon-reload
   sudo systemctl enable --now tessera
   ```

   tessera refuses to start on unsafe settings and says which one: `journalctl -u
   tessera`.

6. Edit the Caddyfile (your domain, your server's `tailscale ip -4`, your apps'
   ports), check it and restart Caddy (its admin API is off, so `reload` won't work):

   ```sh
   caddy validate --adapter caddyfile --config /etc/caddy/Caddyfile
   sudo systemctl restart caddy
   ```

7. Add your first passkey. On the server:

   ```sh
   sudo sh -c 'set -a; . /etc/tessera/tessera.env; exec runuser -u tessera -- tessera setup --name Laptop'
   ```

   (The env file is root-only, so root reads it and runs tessera as its own user. The
   same form runs `tessera passkeys list` and `tessera passkeys remove <id>`.)

   Open the link it prints, on the device that will hold the passkey, within 15
   minutes.

8. Check it all: sign in at `https://notes.example.com`, add a second passkey on the
   admin site, make a token, connect an MCP client.

## Tailscale

Only if the admin site stays on your tailnet (`TESSERA_ADMIN_LOGIN` set, or
`TESSERA_ADMIN_TAILSCALE=on`). With `TESSERA_ADMIN_TAILSCALE=off` the admin site asks
for a passkey instead, and you can skip this, the admin proxy key, and the `bind` line
in the Caddyfile; see [how it works](../docs/how-it-works.md#admin-site).

The admin site is reachable only over your tailnet, and tessera asks `tailscale
whois` who is calling. Limit the server to your own devices with the access rule in
[how it works](../docs/how-it-works.md#tailscale-access-rule).

## Upgrading

Back up `/var/lib/tessera/tessera.db` first (`sqlite3 tessera.db ".backup
tessera.db.bak"` while it runs is safe), install the new binary, restart tessera.
Database changes run on start. Read the CHANGELOG for any step a release needs.

To go back, put the old binary in place and restart tessera: it works with the newer
database. Versions from before Dec 25, 2026 don't, if an upgrade since then changed the
database; for those, stop tessera and restore the backup as well.
