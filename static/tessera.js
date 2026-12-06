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

function decodeCredentialList(list) {
  for (const c of list || []) c.id = b64url.decode(c.id);
}

function setStatus(msg, isError = false) {
  const el = document.getElementById("status");
  el.textContent = msg;
  el.classList.toggle("error", isError);
}

function explain(err) {
  if (err && err.name === "NotAllowedError") return "Cancelled or timed out. Try again.";
  return err && err.message ? err.message : String(err);
}

async function login() {
  const next = new URLSearchParams(location.search).get("next");
  setStatus("Waiting for your passkey…");
  const { id, options } = await postJSON("/login/start", {});
  const pk = options.publicKey;
  pk.challenge = b64url.decode(pk.challenge);
  decodeCredentialList(pk.allowCredentials);
  const cred = await navigator.credentials.get({ publicKey: pk });
  setStatus("Checking…");
  const { redirect } = await postJSON("/login/finish", { id, credential: credentialToJSON(cred), next });
  location.assign(redirect);
}

async function enroll() {
  const code = location.hash.slice(1);
  if (!code) throw new Error("This link has no code. Run `tessera enroll` again.");
  const name = document.getElementById("name").value;
  setStatus("Waiting for your device…");
  const { id, options } = await postJSON("/enroll/start", { code, name });
  const pk = options.publicKey;
  pk.challenge = b64url.decode(pk.challenge);
  pk.user.id = b64url.decode(pk.user.id);
  decodeCredentialList(pk.excludeCredentials);
  const cred = await navigator.credentials.create({ publicKey: pk });
  setStatus("Saving…");
  await postJSON("/enroll/finish", { id, credential: credentialToJSON(cred) });
  history.replaceState(null, "", "/enroll"); // drop the used code from the address bar
  document.getElementById("enroll-form").hidden = true;
  document.getElementById("done").hidden = false;
  setStatus("");
}

function wire(buttonId, action) {
  const button = document.getElementById(buttonId);
  if (!button) return;
  button.closest("form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!window.PublicKeyCredential) {
      setStatus("This browser doesn't support passkeys.", true);
      return;
    }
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
