# Contributing

Thanks for looking. tessera guards the front door of people's servers, so changes are
kept small and careful.

## Before you start

- **Security problems** go through [SECURITY.md](SECURITY.md), never a public issue.
- **Bigger changes** (a new sign-in method, more than one user, a new kind of token):
  open an issue first so we can agree on the design before you write it.
- tessera is **single-owner** on purpose for now. Multi-user support would be a large
  design change; please discuss it in an issue rather than sending code.

## Setting up

Rust 1.94 or newer.

```sh
cargo run -- --dev serve     # admin on :7002, login on :7000
```

Add a passkey on the admin site, then sign in on the login site.

## Before you open a pull request

Run what CI runs:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny --locked check    # cargo install cargo-deny --locked
```

The tests sign in with a software passkey and drive every site end to end, so most
behaviour can be tested without a browser. Add a test for every change in behaviour.

## Rules that keep installs safe

- **Never edit a file in `migrations/`.** sqlx records a checksum of each one, and a
  changed file stops every existing install from starting. Add a new numbered file.
- **A migration only adds.** The version before must still work on the new database, so
  that going back to the old binary is always possible: no dropped or renamed tables or
  columns, and a new column has a default.
- **Secrets come from the environment or a file**, never a command-line flag (any user
  on the server can read a process's arguments), and never reach `Debug` output or logs.
- **Every secret is stored hashed.** Tokens, codes and session ids are SHA-256 hashed
  before they touch the database.
- **Fail closed.** Unsafe or missing settings stop tessera at start with a message that
  names the setting.
- **No new dependency without a reason** in the pull request. `deny.toml` lists the
  licences that may ship inside an AGPL program.
- **GitHub Actions are pinned to a commit**, with the version in a comment, because the
  release job can publish what people install.
- **Use `example.com`** in docs, tests and comments, never a real domain.

## Pull requests

One change per pull request, small enough to review in one sitting. Say what a user
would notice before and after, and whether an existing install needs a step to
upgrade. Add a line to [CHANGELOG.md](CHANGELOG.md) under "Unreleased".

## Releases

A merge builds nothing. To release main, start the **Release** workflow under Actions, or
run `gh workflow run release.yml`. It runs the checks, then publishes `main-<commit>` with
a static x86_64 Linux binary and its SHA-256.

By contributing you agree your work is licensed under the [AGPL-3.0](LICENSE).
