# mica, pinned

tessera's pages use [mica](https://github.com/Nikhil-Paleti/mica)'s design tokens and
fonts. These files are an unchanged copy from mica **0.15.1** (tag `v0.15.1`, commit
`ad55c89`), served by tessera itself from `/static/mica/0.15.1/`, so the pages load
nothing from outside and need no npm. The version is in the address so browsers can keep
the files:

| File | From mica |
|---|---|
| `tokens.css` | `src/tokens.css` |
| `fonts.css` | `src/fonts.css` |
| `fonts/*.woff2`, `fonts/*-OFL.txt` | `src/fonts/` |
| `LICENSE` | `LICENSE` |

mica is MIT licensed (`LICENSE` here). Geist and Geist Mono are under the SIL Open Font
License 1.1 (`fonts/Geist-OFL.txt`, `fonts/GeistMono-OFL.txt`), Copyright 2024 The Geist
Project Authors.

Don't edit these files: tessera's own styles go in `static/tessera.css` and
`static/admin.css`, which use the `--mica-*` variables. A test checks every file
against the SHA-256 pinned in `src/web/mica.rs`.

## Updating

1. Read mica's CHANGELOG for the new version, especially any renamed tokens.
2. Copy the files in the table above from that version's tag.
3. Put the new SHA-256s (`sha256sum tokens.css fonts.css fonts/*.woff2`) in
   `src/web/mica.rs`, and the version and commit in this file.
4. Put the new version in `ROUTE` in `src/web/mica.rs` and in the links in
   `static/*.html`.
5. Run the tests, and look at every page in light and dark.
