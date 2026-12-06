# tessera

Passkey-only login for my apps on `*.nikhilpaleti.com`. Rust, single binary, SQLite.

## Run locally

```
cargo run -- serve              # http://localhost:7000
cargo run -- enroll             # prints a one-time link to add a passkey (dev only)
```

Open the enroll link in the browser, create a passkey, then sign in at http://localhost:7000/login.

## Settings

| Env var | Default | Production |
|---|---|---|
| `TESSERA_LISTEN` | `127.0.0.1:7000` | same |
| `TESSERA_DB` | `tessera.db` | `/var/lib/tessera/tessera.db` |
| `TESSERA_RP_ID` | `localhost` | `nikhilpaleti.com` |
| `TESSERA_ORIGIN` | `http://localhost:7000` | `https://tessera.nikhilpaleti.com` |
| `TESSERA_COOKIE_DOMAIN` | unset | `nikhilpaleti.com` |
| `TESSERA_USER_NAME` | `owner` | your name |

`tessera enroll` and `/enroll` only exist when the RP ID is `localhost`.

## Put an app behind tessera (Caddy)

```
(tessera) {
	forward_auth 127.0.0.1:7000 {
		uri /verify
		copy_headers X-Tessera-User X-Tessera-Via
	}
}

slate.nikhilpaleti.com {
	import tessera
	reverse_proxy 127.0.0.1:8001
}
```

Signed in: the request goes through with `X-Tessera-User` set. Signed out: browsers are
sent to the login page and come back afterwards; API clients get `401`.

## Tests

```
cargo test
```
