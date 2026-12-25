//! The real program, started with Tailscale logged out.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const KEY: &str = "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk";

/// tessera and its folder, both gone when the test ends.
struct Running {
    child: Child,
    dir: PathBuf,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A port nothing listens on right now.
fn free_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

/// A stand-in for `tailscale`: logged out until the file `up` exists beside it.
fn fake_tailscale(dir: &Path) -> PathBuf {
    let path = dir.join("tailscale");
    let script = r#"#!/bin/sh
if [ ! -e "$(dirname "$0")/up" ]; then
  echo '{"BackendState":"NeedsLogin","Self":{"TailscaleIPs":[]}}'
elif [ "$1" = status ]; then
  echo '{"BackendState":"Running","Self":{"TailscaleIPs":["100.64.0.1"]}}'
else
  echo '{"Node":{},"UserProfile":{"LoginName":"owner@example.com"}}'
fi
"#;
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

/// The status line's code for a `GET`, or `None` while nothing answers.
fn status(addr: SocketAddr, path: &str, headers: &str) -> Option<u16> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n"
    )
    .ok()?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).ok()?;
    reply.split(' ').nth(1)?.parse().ok()
}

/// Ask until the answer is `want`, for at most ten seconds.
fn eventually(want: u16, ask: impl Fn() -> Option<u16>) {
    let start = Instant::now();
    loop {
        let got = ask();
        if got == Some(want) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "wanted {want}, got {got:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn only_the_admin_site_waits_for_tailscale() {
    let dir = std::env::temp_dir().join(format!("tessera-start-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let (login, verify, admin) = (free_port(), free_port(), free_port());
    let child = Command::new(env!("CARGO_BIN_EXE_tessera"))
        .arg("serve")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TESSERA_DB", dir.join("t.db"))
        .env("TESSERA_RP_ID", "example.com")
        .env("TESSERA_ORIGIN", "https://auth.example.com")
        .env("TESSERA_ADMIN_ORIGIN", "https://admin.example.com")
        .env("TESSERA_ADMIN_LOGIN", "owner@example.com")
        .env("TESSERA_ADMIN_PROXY_KEY", KEY)
        .env("TESSERA_TAILSCALE", fake_tailscale(&dir))
        .env("TESSERA_LISTEN", login.to_string())
        .env("TESSERA_VERIFY_LISTEN", verify.to_string())
        .env("TESSERA_ADMIN_LISTEN", admin.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let running = Running { child, dir };

    // As Caddy sends it for one of the owner's devices.
    let owner = format!(
        "Host: admin.example.com\r\nX-Tessera-Admin-Key: {KEY}\r\nX-Forwarded-For: 100.64.0.7\r\n"
    );
    let ask_admin = || status(admin, "/api/overview", &owner);

    eventually(200, || status(login, "/healthz", "Host: x\r\n"));
    eventually(200, || status(verify, "/healthz", "Host: x\r\n"));
    eventually(403, ask_admin);

    std::fs::write(running.dir.join("up"), "").unwrap();
    eventually(200, ask_admin);
}
