//! Test helpers: a full tessera on a temporary database, requests sent straight to
//! its routers, and a software passkey that signs like a real authenticator.

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use tower::ServiceExt;
use webauthn_rs::prelude::{Passkey, RegisterPublicKeyCredential, Uuid, Webauthn};

use crate::config::Config;
use crate::crypto::{b64url, random_token};
use crate::web::{AppState, SharedState};

/// A running-in-memory tessera. The database file is removed when this is dropped.
pub struct TestApp {
    pub state: SharedState,
    pub login: Router,
    pub verify: Router,
    pub admin: Router,
    dir: PathBuf,
}

impl TestApp {
    pub async fn new() -> Self {
        Self::with(Config::for_tests()).await
    }

    /// A tessera with these settings, except that `tailscale` is always the stand-in
    /// from [`fake_tailscale`].
    pub async fn with(mut cfg: Config) -> Self {
        cfg.tailscale = fake_tailscale().to_owned();
        let dir = std::env::temp_dir().join(format!(
            "tessera-test-{}-{}",
            std::process::id(),
            random_token()
        ));
        std::fs::create_dir(&dir).unwrap();
        let db = crate::db::open(&dir.join("t.db"), true).await.unwrap();
        let state = AppState::new(cfg, db).unwrap();
        Self {
            login: crate::web::router(state.clone()),
            verify: crate::web::verify_router(state.clone()),
            admin: crate::admin::router(state.clone()),
            state,
            dir,
        }
    }

    /// A second tessera on `db`, another app's database, e.g. to change a setting
    /// and see what happens to what is already stored. Leaves the database's files to
    /// the app that made them.
    pub async fn with_db(mut cfg: Config, db: SqlitePool) -> Self {
        cfg.tailscale = fake_tailscale().to_owned();
        let state = AppState::new(cfg, db).unwrap();
        Self {
            login: crate::web::router(state.clone()),
            verify: crate::web::verify_router(state.clone()),
            admin: crate::admin::router(state.clone()),
            state,
            dir: PathBuf::new(),
        }
    }

    pub fn db(&self) -> &SqlitePool {
        &self.state.db
    }
}

impl Drop for TestApp {
    fn drop(&mut self) {
        if self.dir.as_os_str().is_empty() {
            return;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// This server's own tailnet address, as the stand-in `tailscale status` reports it.
pub const SERVER_IP: &str = "100.64.0.1";
/// A device of the owner's (`owner@example.com`, the admin login in the test settings).
pub const OWNER_IP: &str = "100.64.0.7";
/// A device of someone else on the tailnet.
pub const OTHER_IP: &str = "100.64.0.8";
/// A tagged device (a server or CI runner) that was set up by the owner's login.
pub const TAGGED_IP: &str = "100.64.0.9";

/// A stand-in for the `tailscale` binary that knows the addresses above, written once
/// per test run. Written once because executing a file that another thread still has
/// open for writing fails with "text file busy".
pub fn fake_tailscale() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let path =
            std::env::temp_dir().join(format!("tessera-fake-tailscale-{}", std::process::id()));
        let script = format!(
            r#"#!/bin/sh
profile() {{ printf '{{"Node":{{%s}},"UserProfile":{{"LoginName":"%s"}}}}\n' "$1" "$2"; }}
case "$1 $3" in
  "status "*) echo '{{"BackendState":"Running","Self":{{"TailscaleIPs":["{SERVER_IP}"]}}}}' ;;
  "whois {SERVER_IP}") profile '' owner@example.com ;;
  "whois {OWNER_IP}") profile '' owner@example.com ;;
  "whois {OTHER_IP}") profile '' someone@example.com ;;
  "whois {TAGGED_IP}") profile '"Tags":["tag:ci"]' owner@example.com ;;
  *) echo "no such peer" >&2; exit 1 ;;
esac
"#
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    })
}

/// What came back from a request.
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&self.body)))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// `name=value` from a `Set-Cookie` header, ready for a `Cookie` header.
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next())
            .find(|pair| pair.split_once('=').is_some_and(|(n, _)| n == name))
            .map(str::to_owned)
    }
}

/// Send `req` to `router` as if from Caddy on this machine.
pub async fn send(router: &Router, req: Request<Body>) -> Reply {
    send_from(router, req, "127.0.0.1:40000".parse().unwrap()).await
}

pub async fn send_from(router: &Router, mut req: Request<Body>, peer: SocketAddr) -> Reply {
    req.extensions_mut().insert(ConnectInfo(peer));
    let res = router.clone().oneshot(req).await.unwrap();
    let (parts, body) = res.into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes().to_vec(),
    }
}

/// A `GET` with these headers.
pub fn get(uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut req = Request::get(uri);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    req.body(Body::empty()).unwrap()
}

/// A `POST` with a JSON body and these headers.
pub fn post_json(uri: &str, body: &Value, headers: &[(&str, &str)]) -> Request<Body> {
    let mut req = Request::post(uri).header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    req.body(Body::from(body.to_string())).unwrap()
}

/// A form `POST` (`application/x-www-form-urlencoded`) with these headers.
pub fn post_form(uri: &str, fields: &[(&str, &str)], headers: &[(&str, &str)]) -> Request<Body> {
    let mut encoder = webauthn_rs::prelude::Url::parse("http://form/").unwrap();
    encoder.query_pairs_mut().extend_pairs(fields);
    let body = encoder.query().unwrap_or("").to_owned();
    let mut req =
        Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    req.body(Body::from(body)).unwrap()
}

/// A request to the admin site as Caddy forwards it from the tailnet address `from`:
/// the admin host name, the proxy key and, for anything but `GET`, the admin page's
/// `Origin`. `body` is sent as JSON.
pub fn admin_request(
    method: &str,
    uri: &str,
    body: Option<&Value>,
    from: &str,
    headers: &[(&str, &str)],
) -> Request<Body> {
    let key = "k".repeat(32);
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "admin.example.com")
        .header("x-tessera-admin-key", key)
        .header("x-forwarded-for", from);
    if method != "GET" {
        req = req.header(header::ORIGIN, "https://admin.example.com");
    }
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    match body {
        Some(body) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap()
}

/// Confirm on the admin site with `key`, as its page does before a change. Returns the
/// confirmation cookie (`__Host-tessera_admin_ok=…`).
pub async fn confirm(app: &TestApp, key: &mut SoftPasskey) -> Option<String> {
    let start = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/confirm/start",
            Some(&json!({})),
            OWNER_IP,
            &[],
        ),
    )
    .await;
    assert_eq!(start.status, StatusCode::OK);
    let start = start.json();
    let credential = key.get(&start["options"], "https://admin.example.com");
    let finish = send(
        &app.admin,
        admin_request(
            "POST",
            "/api/confirm/finish",
            Some(&json!({ "id": start["id"], "credential": credential })),
            OWNER_IP,
            &[],
        ),
    )
    .await;
    finish.cookie("__Host-tessera_admin_ok")
}

/// A P-256 passkey held in memory, answering WebAuthn ceremonies the way a platform
/// authenticator does (attestation "none", user verified).
pub struct SoftPasskey {
    key: SigningKey,
    pub cred_id: Vec<u8>,
    rp_id: String,
    counter: u32,
    /// The WebAuthn user handle it was registered under (base64url), as sent back on
    /// sign-in.
    user_handle: Option<String>,
    /// False: a hardware security key that didn't store the passkey, so it can't name
    /// the user on sign-in.
    pub discoverable: bool,
}

impl SoftPasskey {
    pub fn new(rp_id: &str) -> Self {
        let key = loop {
            let mut bytes = [0u8; 32];
            getrandom::fill(&mut bytes).unwrap();
            if let Ok(key) = SigningKey::from_slice(&bytes) {
                break key;
            }
        };
        let mut cred_id = vec![0u8; 16];
        getrandom::fill(&mut cred_id).unwrap();
        Self {
            key,
            cred_id,
            rp_id: rp_id.to_owned(),
            counter: 0,
            user_handle: None,
            discoverable: true,
        }
    }

    /// Register with `webauthn` under `handle`, the way the admin site does, and return
    /// the stored form.
    pub fn register(&mut self, webauthn: &Webauthn, origin: &str, handle: Uuid) -> Passkey {
        let (options, state) = webauthn
            .start_passkey_registration(handle, "owner", "owner", None)
            .unwrap();
        let options = serde_json::to_value(options).unwrap();
        let credential: RegisterPublicKeyCredential =
            serde_json::from_value(self.create(&options, origin)).unwrap();
        webauthn
            .finish_passkey_registration(&credential, &state)
            .unwrap()
    }

    /// Answer `navigator.credentials.create()` options with a new credential.
    pub fn create(&mut self, options: &Value, origin: &str) -> Value {
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        let client_data = client_data("webauthn.create", challenge, origin);
        self.user_handle = options["publicKey"]["user"]["id"].as_str().map(Into::into);
        let point = self.key.verifying_key().to_sec1_point(false);
        let xy = &point.as_bytes()[1..];
        let cose = cbor_map(vec![
            (cbor_int(1), cbor_int(2)),  // kty: EC2
            (cbor_int(3), cbor_int(-7)), // alg: ES256
            (cbor_int(-1), cbor_int(1)), // crv: P-256
            (cbor_int(-2), cbor_bytes(&xy[..32])),
            (cbor_int(-3), cbor_bytes(&xy[32..])),
        ]);
        let mut auth_data = self.auth_data(0x45); // user present, verified, attested data
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&u16::try_from(self.cred_id.len()).unwrap().to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&serde_cbor_2::to_vec(&cose).unwrap());
        let attestation = cbor_map(vec![
            (cbor_text("fmt"), cbor_text("none")),
            (cbor_text("attStmt"), cbor_map(vec![])),
            (cbor_text("authData"), cbor_bytes(&auth_data)),
        ]);
        json!({
            "id": b64url(&self.cred_id),
            "rawId": b64url(&self.cred_id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "attestationObject": b64url(&serde_cbor_2::to_vec(&attestation).unwrap()),
                "clientDataJSON": b64url(&client_data),
            },
        })
    }

    /// Answer `navigator.credentials.get()` options by signing the challenge.
    pub fn get(&mut self, options: &Value, origin: &str) -> Value {
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        let client_data = client_data("webauthn.get", challenge, origin);
        let auth_data = self.auth_data(0x05); // user present and verified
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature: DerSignature = self.key.sign(&signed);
        json!({
            "id": b64url(&self.cred_id),
            "rawId": b64url(&self.cred_id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "authenticatorData": b64url(&auth_data),
                "clientDataJSON": b64url(&client_data),
                "signature": b64url(signature.as_bytes()),
                "userHandle": if self.discoverable { self.user_handle.clone() } else { None },
            },
        })
    }

    fn auth_data(&mut self, flags: u8) -> Vec<u8> {
        self.counter += 1;
        let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&self.counter.to_be_bytes());
        data
    }
}

/// Add a software passkey for the login site straight to the database, as if it had
/// been registered on the admin site.
pub async fn add_passkey(app: &TestApp, name: &str) -> SoftPasskey {
    let cfg = &app.state.cfg;
    let mut key = SoftPasskey::new(&cfg.rp_id);
    let handle = crate::db::user_handle(app.db()).await.unwrap();
    let passkey = key.register(
        &app.state.webauthn,
        cfg.origin.as_str().trim_end_matches('/'),
        handle,
    );
    crate::db::insert_passkey(app.db(), name, &passkey)
        .await
        .unwrap();
    key
}

/// Sign in on the login site with `key`, as the login page's script does. Returns the
/// finish reply and the login site's session cookie (`__Host-tessera_session=…`), if
/// one was set.
pub async fn sign_in(
    app: &TestApp,
    key: &mut SoftPasskey,
    next: Option<&str>,
) -> (Reply, Option<String>) {
    sign_in_with(app, key, next, &[]).await
}

/// [`sign_in`] with these headers, e.g. the cookie of a browser that is already signed in.
pub async fn sign_in_with(
    app: &TestApp,
    key: &mut SoftPasskey,
    next: Option<&str>,
    headers: &[(&str, &str)],
) -> (Reply, Option<String>) {
    let start = send(&app.login, post_json("/login/start", &json!({}), headers)).await;
    assert_eq!(start.status, StatusCode::OK);
    let start = start.json();
    let origin = app.state.cfg.origin.origin().ascii_serialization();
    let credential = key.get(&start["options"], &origin);
    let finish = send(
        &app.login,
        post_json(
            "/login/finish",
            &json!({ "id": start["id"], "credential": credential, "next": next }),
            headers,
        ),
    )
    .await;
    let cookie = finish.cookie("__Host-tessera_session");
    (finish, cookie)
}

/// Follow a hand-off link (`https://app.example.com/.tessera/callback?code=…`) the way
/// the browser and Caddy do: Caddy asks `/verify` about it.
pub async fn follow_callback(app: &TestApp, link: &str) -> Reply {
    let url = webauthn_rs::prelude::Url::parse(link).unwrap();
    let host = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap()),
        None => url.host_str().unwrap().to_owned(),
    };
    let uri = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    let headers = [
        ("x-forwarded-proto", url.scheme()),
        ("x-forwarded-host", host.as_str()),
        ("x-forwarded-uri", uri.as_str()),
        ("x-forwarded-method", "GET"),
    ];
    send(&app.verify, get("/verify", &headers)).await
}

/// Open `page` on an app with the login site's session `login_cookie`, as a browser
/// does on its first visit: the login site hands it on to the app, which gets its own
/// cookie. Returns that cookie (`__Host-tessera_app=…`).
pub async fn open_app(app: &TestApp, login_cookie: &str, page: &str) -> Option<String> {
    let mut login = webauthn_rs::prelude::Url::parse("https://auth.example.com/login").unwrap();
    login.query_pairs_mut().append_pair("next", page);
    let uri = format!("/login?{}", login.query().unwrap());
    let res = send(&app.login, get(&uri, &[("cookie", login_cookie)])).await;
    let link = res.header("location")?.to_owned();
    follow_callback(app, &link)
        .await
        .cookie("__Host-tessera_app")
}

/// Sign in with `key` and open `https://app.example.com/`: the app's cookie.
pub async fn sign_in_to_app(app: &TestApp, key: &mut SoftPasskey) -> String {
    let (_, cookie) = sign_in(app, key, None).await;
    open_app(app, &cookie.unwrap(), "https://app.example.com/")
        .await
        .expect("app cookie")
}

fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
    json!({ "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false })
        .to_string()
        .into_bytes()
}

type Cbor = serde_cbor_2::Value;

fn cbor_int(n: i64) -> Cbor {
    Cbor::Integer(n.into())
}

fn cbor_text(s: &str) -> Cbor {
    Cbor::Text(s.to_owned())
}

fn cbor_bytes(b: &[u8]) -> Cbor {
    Cbor::Bytes(b.to_vec())
}

fn cbor_map(entries: Vec<(Cbor, Cbor)>) -> Cbor {
    Cbor::Map(entries.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn soft_passkey_registers_and_signs_in() {
        let app = TestApp::new().await;
        let mut key = add_passkey(&app, "laptop").await;
        let (finish, cookie) = sign_in(&app, &mut key, None).await;
        assert_eq!(finish.status, StatusCode::OK);
        assert!(cookie.is_some());
    }
}
