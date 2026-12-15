### Before

### After

### Existing installs
<!-- Does anyone running tessera need to do anything when they upgrade? -->

### Checks
- [ ] `cargo fmt --check`
- [ ] `cargo clippy --locked --all-targets -- -D warnings`
- [ ] `cargo test --locked`
- [ ] `cargo deny --locked check`
- [ ] No file in `migrations/` changed
- [ ] A line in CHANGELOG.md under "Unreleased"
