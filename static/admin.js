"use strict";

// Admin page. Uses helpers from tessera.js. Data is only ever written as text, never as HTML.

const when = (secs) => (secs ? new Date(secs * 1000).toLocaleString() : "never");

function row(cells) {
  const tr = document.createElement("tr");
  for (const cell of cells) {
    const td = document.createElement("td");
    if (cell instanceof Node) td.append(cell);
    else td.textContent = cell ?? "";
    tr.append(td);
  }
  return tr;
}

function fill(id, rows, empty) {
  document.getElementById(id).replaceChildren(...(rows.length ? rows : [row([empty])]));
}

async function send(method, url) {
  const res = await fetch(url, { method, credentials: "same-origin" });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `error ${res.status}`);
  return res.status === 204 ? null : res.json();
}

// A small button that asks first, runs `action`, then reloads the tables.
function actionButton(label, question, action) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "secondary small";
  button.textContent = label;
  button.addEventListener("click", async () => {
    if (!confirm(question)) return;
    try {
      await action();
      await refresh();
    } catch (err) {
      setStatus(explain(err), true);
    }
  });
  return button;
}

async function refresh() {
  const data = await send("GET", "/api/overview");
  document.getElementById("me").textContent = data.me;
  fill(
    "passkeys",
    data.passkeys.map((p) =>
      row([
        p.name,
        when(p.created_at),
        when(p.last_used_at),
        actionButton("Remove", `Remove "${p.name}"? Browsers signed in with it are signed out.`, () =>
          send("DELETE", `/api/passkeys/${p.id}`),
        ),
      ]),
    ),
    "No passkeys yet. Add one below.",
  );
  fill(
    "sessions",
    data.sessions.map((s) =>
      row([
        s.passkey,
        when(s.created_at),
        when(s.last_seen_at),
        s.user_agent,
        actionButton("Sign out", "Sign this browser out?", () => send("DELETE", `/api/sessions/${s.id}`)),
      ]),
    ),
    "Nobody is signed in.",
  );
  fill("audit", data.audit.map((a) => row([when(a.at), a.event, a.detail, a.ip])), "Nothing yet.");
}

async function addPasskey() {
  const input = document.getElementById("name");
  setStatus("Waiting for your device…");
  const { id, options } = await postJSON("/api/passkeys/start", { name: input.value });
  const pk = options.publicKey;
  pk.challenge = b64url.decode(pk.challenge);
  pk.user.id = b64url.decode(pk.user.id);
  decodeCredentialList(pk.excludeCredentials);
  const cred = await navigator.credentials.create({ publicKey: pk });
  setStatus("Saving…");
  await postJSON("/api/passkeys/finish", { id, credential: credentialToJSON(cred) });
  input.value = "";
  setStatus("Passkey added.");
  await refresh();
}

wire("add", addPasskey);
document.getElementById("end-all").addEventListener("click", async () => {
  if (!confirm("Sign out every browser, including this phone and laptop?")) return;
  try {
    await send("DELETE", "/api/sessions");
    await refresh();
  } catch (err) {
    setStatus(explain(err), true);
  }
});
refresh().catch((err) => setStatus(explain(err), true));
