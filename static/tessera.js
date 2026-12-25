"use strict";

// WebAuthn sends binary fields; tessera's JSON uses unpadded base64url.
const b64url = {
  encode(buf) {
    let s = "";
    for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  decode(str) {
    const s = atob(str.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(str.length / 4) * 4, "="));
    return Uint8Array.from(s, (c) => c.charCodeAt(0));
  },
};

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
  return data;
}

function credentialToJSON(cred) {
  const r = cred.response;
  const response = { clientDataJSON: b64url.encode(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = b64url.encode(r.attestationObject);
  } else {
    response.authenticatorData = b64url.encode(r.authenticatorData);
    response.signature = b64url.encode(r.signature);
    response.userHandle = r.userHandle ? b64url.encode(r.userHandle) : null;
  }
  return {
    id: cred.id,
    rawId: b64url.encode(cred.rawId),
    type: cred.type,
    extensions: cred.getClientExtensionResults(),
    response,
  };
}

// Ask the browser to use a passkey ("get") or make one ("create"), with the server's
// options. Returns what to send back.
async function passkey(action, options) {
  const pk = options.publicKey;
  pk.challenge = b64url.decode(pk.challenge);
  if (pk.user) pk.user.id = b64url.decode(pk.user.id);
  for (const c of pk.allowCredentials ?? pk.excludeCredentials ?? []) c.id = b64url.decode(c.id);
  return credentialToJSON(await navigator.credentials[action]({ publicKey: pk }));
}

let statusTimer;

// Show a message, for `secs` seconds if given, otherwise until the next one.
function setStatus(msg, isError = false, secs = 0) {
  clearTimeout(statusTimer);
  if (secs) statusTimer = setTimeout(setStatus, secs * 1000, "");
  const el = document.getElementById("status");
  el.textContent = msg;
  el.classList.toggle("error", isError);
}

function requirePasskeys() {
  if (!window.PublicKeyCredential) throw new Error("This browser doesn't support passkeys.");
}

function explain(err) {
  if (err && err.name === "NotAllowedError") return "Cancelled or timed out. Try again.";
  return err && err.message ? err.message : String(err);
}

async function login() {
  requirePasskeys();
  const next = new URLSearchParams(location.search).get("next");
  setStatus("Waiting for your passkey…");
  const { id, options } = await postJSON("/login/start", {});
  const credential = await passkey("get", options);
  setStatus("Checking…");
  const { redirect } = await postJSON("/login/finish", { id, credential, next });
  location.assign(redirect);
}

// The enroll link's token is after the #. Take it out of the address bar (and so out
// of history and anything shared from this tab) as soon as the page loads.
const enrollToken = (() => {
  if (location.pathname !== "/enroll") return null;
  const token = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  return token || null;
})();

async function enroll() {
  requirePasskeys();
  if (!enrollToken) throw new Error("This page needs the whole link that `tessera setup` printed.");
  setStatus("Waiting for your passkey…");
  const { id, options } = await postJSON("/enroll/start", { token: enrollToken });
  const credential = await passkey("create", options);
  setStatus("Saving…");
  await postJSON("/enroll/finish", { id, credential });
  setStatus("");
  document.getElementById("enroll").closest("form").hidden = true;
  document.getElementById("done").hidden = false;
}

function wire(buttonId, action) {
  const button = document.getElementById(buttonId);
  if (!button) return;
  button.closest("form").addEventListener("submit", async (event) => {
    event.preventDefault();
    button.disabled = true;
    try {
      await action();
    } catch (err) {
      setStatus(explain(err), true);
    } finally {
      button.disabled = false;
    }
  });
}

wire("login", login);
wire("enroll", enroll);
