//! The example Caddy setups must hand tessera's headers to every app they guard.

#[test]
fn every_guarded_app_gets_tesseras_headers() {
    for (name, text) in [
        ("deploy/Caddyfile", include_str!("../deploy/Caddyfile")),
        ("README.md", include_str!("../README.md")),
        (
            "docs/how-it-works.md",
            include_str!("../docs/how-it-works.md"),
        ),
    ] {
        // Only an app's or MCP server's proxy drops the agent's token.
        let guarded = text
            .split("reverse_proxy ")
            .skip(1)
            .filter(|proxy| proxy.contains("\t\theader_up -Authorization"));
        let mut found = 0;
        for proxy in guarded {
            let body = proxy.split_once('{').unwrap().1;
            assert!(
                body.trim_start().starts_with("import tessera_headers"),
                "{name}: {proxy}"
            );
            found += 1;
        }
        assert!(found > 0, "{name}");
    }
}
