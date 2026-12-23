# mica, pinned

tessera's pages use [mica](https://github.com/Nikhil-Paleti/mica)'s design tokens and
fonts. These files are an unchanged copy from mica **0.23.12** (tag `v0.23.12`, commit
`3568101`), served by tessera itself from `/static/mica/0.23.12/`, so the pages load
nothing from outside and need no npm. The version is in the address so browsers can keep
the files:

| File | From mica |
|---|---|
| `tokens.css` | `src/tokens.css` |
| `fonts.css` | `src/fonts.css` |
| `fonts/*.woff2`, `fonts/*-OFL.txt` | `src/fonts/` |
| `LICENSE` | `LICENSE` |

mica is MIT licensed (`LICENSE` here). The fonts are under the SIL Open Font License 1.1:

- Google Sans Flex, for wide screens: Copyright 2015 The Google Sans Flex Authors
  (`fonts/GoogleSansFlex-OFL.txt`)
- Roboto Flex, for phones: Copyright 2017 The Roboto Flex Project Authors
  (`fonts/RobotoFlex-OFL.txt`)
- Google Sans Code, for code: Copyright 2025 The Google Sans Code Project Authors
  (`fonts/GoogleSansCode-OFL.txt`)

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
