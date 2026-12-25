"use strict";

// Admin page. Uses helpers from tessera.js. Data is only ever written as text, never as HTML.

const $ = (id) => document.getElementById(id);
const relFmt = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

// "Dec 6", or "Dec 6, 2025" outside this year.
function date(secs) {
  const d = new Date(secs * 1000);
  const year = d.getFullYear() === new Date().getFullYear() ? undefined : "numeric";
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short", year });
}

// "5 minutes ago", "yesterday", "in 3 months".
function ago(secs) {
  const diff = secs - Date.now() / 1000;
  const units = [["year", 31536000], ["month", 2592000], ["week", 604800], ["day", 86400], ["hour", 3600], ["minute", 60]];
  for (const [unit, size] of units) {
    if (Math.abs(diff) >= size) return relFmt.format(Math.round(diff / size), unit);
  }
  return "just now";
}

// "Chrome on Windows" from a user-agent string.
function device(ua) {
  if (!ua) return "Unknown browser";
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "Mac" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}

const EVENTS = {
  login: "Signed in",
  login_failed: "Sign-in failed",
  logout: "Signed out",
  signed_out: "Signed out",
  passkey_added: "Passkey added",
  passkey_removed: "Passkey removed",
  token_created: "Token made",
  token_revoked: "Token revoked",
  app_allowed: "App allowed",
  app_removed: "App removed",
  connection_allowed: "App connected",
  connection_revoked: "App disconnected",
  admin_confirmed: "Confirmed with passkey",
  admin_signed_in: "Signed in to the admin site",
  admin_sign_in_failed: "Admin sign-in failed",
  admin_signed_out: "Signed out of the admin site",
  confirm_failed: "Passkey confirmation failed",
  enroll_link_made: "Passkey link made on the server",
  enroll_link_claimed: "Passkey link opened",
  enroll_link_refused: "Used or expired passkey link tried",
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// A card row: title, grey line under it, action on the right.
function row(title, sub, action) {
  const text = el("div", "grow");
  text.append(el("div", "t", title), el("div", "s", sub));
  const node = el("div", "row");
  node.append(text);
  if (action) node.append(action);
  return node;
}

function fill(id, rows, empty) {
  $(id).replaceChildren(...(rows.length || !empty ? rows : [el("div", "empty", empty)]));
}

async function send(method, url) {
  const res = await fetch(url, { method, credentials: "same-origin" });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `error ${res.status}`);
  return res.status === 204 ? null : res.json();
}

// Ask in the page's own dialog. True if the person pressed the button named `verb`;
// Cancel and Escape are a no.
function ask(title, text, verb) {
  const dialog = $("ask");
  $("ask-title").textContent = title;
  $("ask-text").textContent = text;
  $("ask-yes").textContent = verb;
  dialog.returnValue = "no";
  dialog.showModal();
  return new Promise((answer) => {
    dialog.addEventListener("close", () => answer(dialog.returnValue === "yes"), { once: true });
  });
}

// A quiet button that asks first, runs `action`, then reloads.
function quiet(label, title, text, action) {
  const button = el("button", "btn ghost", label);
  button.type = "button";
  button.addEventListener("click", () => confirmThen(title, text, label, action));
  return button;
}

async function confirmThen(title, text, verb, action) {
  if (!(await ask(title, text, verb))) return;
  try {
    await action();
    await refresh();
  } catch (err) {
    failed(err);
  }
}

// Without Tailscale, the admin site needs a passkey sign-in, which lasts 10 minutes.
// When it runs out, any request says so, and the page asks to sign in again.
function showSignIn(asked) {
  $("content").hidden = true;
  $("me").hidden = true;
  $("signin").hidden = false;
  setStatus(asked ? "" : "Your admin sign-in ran out. Sign in again to carry on.");
}

function failed(err) {
  if (err && err.message === "sign_in_required") showSignIn(false);
  else setStatus(explain(err), true);
}

async function signIn() {
  requirePasskeys();
  setStatus("Waiting for your passkey…");
  const { id, options } = await postJSON("/api/signin/start", {});
  const pk = options.publicKey;
  pk.challenge = b64url.decode(pk.challenge);
  decodeCredentialList(pk.allowCredentials);
  const cred = await navigator.credentials.get({ publicKey: pk });
  await postJSON("/api/signin/finish", { id, credential: credentialToJSON(cred) });
  setStatus("");
  await refresh();
}

async function signOut() {
  await postJSON("/api/signout", {});
  showSignIn(true);
  setStatus("Signed out of the admin site.", false, 6);
}

async function refresh() {
  const data = await send("GET", "/api/overview");
  $("signin").hidden = true;
  $("content").hidden = false;
  $("me").hidden = false;
  $("me").title = `Signed in as ${data.me}`;
  if (data.via === "tailscale") $("me-text").textContent = "On your tailnet";
  else $("me-name").textContent = data.me.replace(/^passkey /, "");
  $("signout").hidden = data.via === "tailscale";

  fill("passkeys", data.passkeys.map((p) =>
    row(
      p.name,
      `Added ${date(p.created_at)} · ${p.last_used_at ? `used ${ago(p.last_used_at)}` : "never used"}`,
      quiet("Remove", `Remove "${p.name}"?`, "Browsers signed in with it are signed out.", () => confirmed(() => send("DELETE", `/api/passkeys/${p.id}`))),
    )), "No passkeys yet. Run tessera setup --name Laptop on the server and open the link it prints.");

  fill("sessions", data.sessions.map((s) =>
    row(
      device(s.user_agent),
      `${s.passkey} · active ${ago(s.last_seen_at)}`,
      quiet("Sign out", `Sign out ${device(s.user_agent)}?`, "It needs a passkey to get back in.", () => send("DELETE", `/api/sessions/${s.id}`)),
    )), "No browsers are signed in.");

  fill("tokens", data.tokens.map((t) =>
    row(
      t.name,
      `${t.app} · ${t.scope === "read" ? "read only" : "read & write"} · ${t.expires_at ? `expires ${date(t.expires_at)}` : "never expires"} · ${t.last_used_at ? `used ${ago(t.last_used_at)}` : "not used yet"}`,
      quiet("Revoke", `Revoke "${t.name}"?`, "It stops working immediately.", () => send("DELETE", `/api/tokens/${t.id}`)),
    )));
  $("token-prompt-text").textContent = data.tokens.length ? "Make another for a different agent or app." : "No tokens yet.";

  $("local-apps").hidden = !data.local_apps;
  fill("apps", data.apps.map((a) =>
    row(
      a.name,
      a.uri.replace(/^https:\/\//, ""),
      quiet("Remove", `Remove "${a.name}"?`, "It can't make new connections. To end one it has now, use Connected apps.", () => postJSON("/api/apps/remove", { uri: a.uri })),
    )), "No apps yet, so none on the web can connect.");

  fill("connections", data.connections.map((c) =>
    row(
      c.client,
      `${c.resource.replace(/^https?:\/\//, "")} · ${c.scope === "read" ? "read only" : "read & write"} · approved ${date(c.created_at)} · used ${ago(c.last_used_at)}`,
      quiet("Disconnect", `Disconnect "${c.client}"?`, `It can't use ${c.resource} until you allow it again.`, () => send("DELETE", `/api/connections/${c.id}`)),
    )), "Nothing connected yet.");

  fill("audit", data.audit.map((a) => {
    const name = EVENTS[a.event] ?? a.event;
    const node = el("div", "act");
    const when = el("span", "", ago(a.at));
    when.title = `${new Date(a.at * 1000).toLocaleString()} · ${a.ip ?? "unknown IP"}`;
    node.append(el("span", "", a.detail ? `${name}: ${a.detail}` : name), when);
    return node;
  }), "Nothing yet.");
}

// Changes to who can get in need a passkey used in the last five minutes.
async function confirmWithPasskey() {
  requirePasskeys();
  setStatus("Confirm it's you with a passkey…");
  const { id, options } = await postJSON("/api/confirm/start", {});
  const pk = options.publicKey;
  pk.challenge = b64url.decode(pk.challenge);
  decodeCredentialList(pk.allowCredentials);
  const cred = await navigator.credentials.get({ publicKey: pk });
  await postJSON("/api/confirm/finish", { id, credential: credentialToJSON(cred) });
  setStatus("");
}

// Run `action`; if the server wants a passkey first, ask for one and try again.
async function confirmed(action) {
  try {
    return await action();
  } catch (err) {
    if (err.message !== "confirm_required") throw err;
    await confirmWithPasskey();
    return action();
  }
}

// Show `form` in place of `prompt`, or put the prompt back.
function toggle(prompt, form, open) {
  $(prompt).hidden = open;
  $(form).hidden = !open;
  if (open) $(form).querySelector("input").focus();
}

// Segmented control: one pressed button per group.
function segmented(id) {
  const group = $(id);
  for (const button of group.querySelectorAll("button")) {
    button.addEventListener("click", () => {
      for (const b of group.querySelectorAll("button")) b.setAttribute("aria-pressed", String(b === button));
    });
  }
  return () => group.querySelector('[aria-pressed="true"]').dataset.value;
}
const tokenScope = segmented("token-scope");
const tokenExpiry = segmented("token-expiry");

async function addPasskey() {
  requirePasskeys();
  setStatus("Waiting for your device…");
  const { id, options } = await confirmed(() => postJSON("/api/passkeys/start", { name: $("name").value }));
  const pk = options.publicKey;
  pk.challenge = b64url.decode(pk.challenge);
  pk.user.id = b64url.decode(pk.user.id);
  decodeCredentialList(pk.excludeCredentials);
  const cred = await navigator.credentials.create({ publicKey: pk });
  setStatus("Saving…");
  await postJSON("/api/passkeys/finish", { id, credential: credentialToJSON(cred) });
  $("name").value = "";
  toggle("passkey-prompt", "passkey-form", false);
  setStatus("Passkey added.", false, 6);
  await refresh();
}

async function createToken() {
  const days = tokenExpiry();
  const { token } = await confirmed(() => postJSON("/api/tokens", {
    name: $("token-name").value,
    app: $("token-app").value,
    scope: tokenScope(),
    expires_in_days: Number(days),
  }));
  $("token-form").reset();
  toggle("token-prompt", "token-form", false);
  $("new-token-value").textContent = token;
  $("new-token-copy").textContent = "Copy";
  $("new-token").hidden = false;
  setStatus("");
  await refresh();
}

async function addApp() {
  const name = $("app-name").value;
  await confirmed(() => postJSON("/api/apps", { name, uri: $("app-uri").value }));
  $("app-form").reset();
  toggle("app-prompt", "app-form", false);
  setStatus(`${name} can connect now.`, false, 6);
  await refresh();
}

$("passkey-open").addEventListener("click", () => toggle("passkey-prompt", "passkey-form", true));
$("passkey-cancel").addEventListener("click", () => toggle("passkey-prompt", "passkey-form", false));
$("token-open").addEventListener("click", () => {
  $("new-token").hidden = true;
  toggle("token-prompt", "token-form", true);
});
$("token-cancel").addEventListener("click", () => toggle("token-prompt", "token-form", false));
$("new-token-copy").addEventListener("click", async (event) => {
  await navigator.clipboard.writeText($("new-token-value").textContent);
  event.target.textContent = "Copied";
});
$("app-open").addEventListener("click", () => toggle("app-prompt", "app-form", true));
$("app-cancel").addEventListener("click", () => toggle("app-prompt", "app-form", false));
$("signout").addEventListener("click", () => signOut().catch(failed));
$("end-all").addEventListener("click", () =>
  confirmThen("Sign out every browser?", "This one too. You'll need a passkey to get back in.", "Sign out all", () => send("DELETE", "/api/sessions")));
// A form action that, if the admin sign-in ran out, shows the sign-in instead.
const guarded = (action) => () => action().catch((err) => {
  if (err.message !== "sign_in_required") throw err;
  showSignIn(false);
});
wire("signin-go", signIn);
wire("add", guarded(addPasskey));
wire("token-create", guarded(createToken));
wire("app-add", guarded(addApp));
refresh().catch((err) => {
  if (err.message === "sign_in_required") showSignIn(true);
  else setStatus(explain(err), true);
});
